// Makes the push protocol's test vectors, or checks that the files in ../vectors are exactly what it makes.
//
//   node make-vectors.ts write   # writes ../vectors/*.json
//   node make-vectors.ts check   # rebuilds them in memory and compares byte for byte; exits 1 on any difference
//
// Every key, secret, IV, nonce and blob here is derived from a label with SHA-256 ("testBytes").
// They are made for these vectors and are never used anywhere else.

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import * as L from "./lib.ts";
import * as ended from "./ended.ts";
import * as proof from "./proof.ts";
import * as v2 from "./v2.ts";

const { b64url, hex, unhex, testBytes, utf8 } = L;
const here = import.meta.dirname;
const out = join(here, "..", "vectors");
let failures = 0;
function must(cond: unknown, what: string) {
  if (!cond) {
    failures++;
    console.error(`FAIL ${what}`);
  }
}
async function refusedWith(p: Promise<unknown>): Promise<string> {
  try {
    await p;
    return "opened";
  } catch (e) {
    return e instanceof L.SealError ? e.code : e instanceof L.LayoutError ? (e.newer ? "newer_version" : "bad_layout") : `error: ${(e as Error).message}`;
  }
}

// ---------- fixed inputs ----------

const NOW = 1796151700; // 2026-12-01T19:01:40Z. The relay's clock for every vector.
const APP_ID = "ABCDE12345.com.example.pushapp"; // a made-up app ID: team "ABCDE12345", bundle "com.example.pushapp"
const OTHER_APP_ID = "ZYXWV98765.com.example.other";
const PREVIOUS = { id: 1, secret: testBytes("blind-relay test vectors: seal secret, key ID 1") };
const CURRENT = { id: 2, secret: testBytes("blind-relay test vectors: seal secret, key ID 2") };
const STRANGER = { id: 3, secret: testBytes("blind-relay test vectors: seal secret, key ID 3, not in the ring") };
const RETIRED = { id: 4, secret: testBytes("blind-relay test vectors: seal secret, key ID 4, retired") };
const ring: L.Keyring = new Map([[PREVIOUS.id, PREVIOUS.secret], [CURRENT.id, CURRENT.secret]]);
const ringAfterRotation: L.Keyring = new Map([[CURRENT.id, CURRENT.secret]]);
const iv = (label: string) => testBytes(`blind-relay test vectors: IV, ${label}`, 12);
const token = (label: string) => testBytes(`blind-relay test vectors: APNs token, ${label}`, 32);
const HANDLE_LIFE = 60 * 86400, CHALLENGE_LIFE = 120, ATTESTED_KEY_LIFE = 365 * 86400;

const vectors: Record<string, unknown> = {};

// ---------- seal.json ----------

{
  const purposes: L.Purpose[] = ["challenge", "attested-key", "handle"];
  const keys: Record<string, unknown> = {};
  for (const s of [PREVIOUS, CURRENT]) {
    const per: Record<string, string> = {};
    for (const p of purposes) per[p] = hex(await L.sealKeyBytes(s.secret, p));
    keys[`keyId${s.id}`] = { secretHex: hex(s.secret), aes256KeyHexByPurpose: per };
  }
  const plain = utf8("seal test");
  const sealed = await L.seal(CURRENT.secret, CURRENT.id, "handle", plain, iv("seal.json"));
  must(hex((await L.open(ring, "handle", sealed)).plaintext) === hex(plain), "seal opens");
  must(hex(await L.openWithNode(CURRENT.secret, "handle", sealed)) === hex(plain), "seal opens with node:crypto");
  // § 13's check on the two seal settings, through a rotation (§ 2.1).
  const NEXT = { id: 3, secret: testBytes("blind-relay test vectors: seal secret, key ID 3, the next one") };
  type Setting = { id: number; secret: Uint8Array } | null;
  const checkSealConfig = (cur: Setting, prev: Setting) => {
    const ok = (k: NonNullable<Setting>) => k.id >= 1 && k.id <= 255 && k.secret.length >= 32;
    if (!cur || !ok(cur)) return "unavailable";
    if (prev && (!ok(prev) || (prev.id === cur.id && hex(prev.secret) !== hex(cur.secret)))) return "unavailable";
    return "ok";
  };
  const show = (k: Setting) => (k ? `${k.id}:${L.b64(k.secret)}` : null);
  const configCases: Record<string, unknown>[] = [];
  for (const [name, cur, prev, expect] of [
    ["before: current only", CURRENT, null, "ok"],
    ["two-step rotation, middle: previous is a copy of current", CURRENT, CURRENT, "ok"],
    ["two-step rotation, done: a new current", NEXT, CURRENT, "ok"],
    ["one step (wrangler secret bulk)", NEXT, CURRENT, "ok"],
    ["the same key ID with a different secret", NEXT, { id: NEXT.id, secret: CURRENT.secret }, "unavailable"],
    ["key ID 0", { id: 0, secret: CURRENT.secret }, null, "unavailable"],
    ["a secret under 32 bytes", { id: 2, secret: CURRENT.secret.slice(0, 31) }, null, "unavailable"],
    ["no current secret", null, CURRENT, "unavailable"],
  ] as [string, Setting, Setting, string][]) {
    const got = checkSealConfig(cur, prev);
    must(got === expect, `seal config '${name}': ${got}`);
    configCases.push({ name, SEAL_KEY_CURRENT: show(cur), SEAL_KEY_PREVIOUS: show(prev), expect });
  }
  // In the middle state the ring holds one key ID, so a value sealed before still opens.
  must(hex((await L.open(new Map([[CURRENT.id, CURRENT.secret]]), "handle", sealed)).plaintext) === hex(plain), "seal opens in the middle state");

  vectors["seal.json"] = {
    about: "The relay seal (PROTOCOL.md § 2): AES-256-GCM, key = HKDF-SHA256(secret, salt 'blind-relay/seal/v1', info purpose).",
    ring: { current: CURRENT.id, previous: PREVIOUS.id },
    keys,
    example: {
      purpose: "handle",
      keyId: CURRENT.id,
      plaintextHex: hex(plain),
      ivHex: hex(iv("seal.json")),
      aadHex: hex(L.sealAad("handle", new Uint8Array([1, CURRENT.id]))),
      aadText: "blind-relay/seal/v1/handle followed by the bytes 01 02",
      sealedHex: hex(sealed),
      sealedB64url: b64url(sealed),
    },
    configCases: {
      about: "§ 13's check on SEAL_KEY_CURRENT and SEAL_KEY_PREVIOUS (`<key ID>:<base64 secret>`) through a rotation (§ 2.1). `unavailable`: every route answers 503.",
      cases: configCases,
    },
  };
}

// ---------- handle.json ----------

async function makeHandle(fields: L.Handle, keyId: number, secret: Uint8Array, ivLabel: string) {
  const layout = L.packHandle(fields);
  const sealed = await L.seal(secret, keyId, "handle", layout, iv(ivLabel));
  return { layout, sealed };
}
/**
 * What the relay's push route makes of a handle: the handle, or why it is refused.
 * `newer_version` (a seal or layout version byte higher than the relay knows) and `unknown_key` (a key ID it neither
 * holds nor lists as retired) answer `again`; every other refusal `gone`.
 */
async function openHandle(r: L.Keyring, s: string, now: number, listed: string[], retired: readonly number[] = []): Promise<{ handle?: L.Handle; refused?: string }> {
  let sealed: Uint8Array;
  try {
    sealed = L.unb64url(s);
  } catch {
    return { refused: "not_base64url" };
  }
  try {
    const h = L.unpackHandle((await L.open(r, "handle", sealed, retired)).plaintext);
    if (now > h.expiresAt) return { refused: "expired" };
    if (!listed.includes(h.appId)) return { refused: "app_not_listed" };
    return { handle: h };
  } catch (e) {
    return { refused: e instanceof L.SealError ? e.code : e instanceof L.LayoutError && e.newer ? "newer_version" : "bad_layout" };
  }
}
const answersAgain = (refused: string | undefined) => refused === "newer_version" || refused === "unknown_key";
const pushAnswerFor = (refused: string | undefined) => (refused === undefined ? "opens" : answersAgain(refused) ? "again" : "gone");

{
  const fields: L.Handle = { expiresAt: NOW + HANDLE_LIFE, apnsEnv: "production", appId: APP_ID, token: token("phone A") };
  const valid = await makeHandle(fields, CURRENT.id, CURRENT.secret, "handle valid");
  const previous = await makeHandle({ ...fields, token: token("phone B"), apnsEnv: "development" }, PREVIOUS.id, PREVIOUS.secret, "handle previous key");
  const expired = await makeHandle({ ...fields, expiresAt: NOW - 1 }, CURRENT.id, CURRENT.secret, "handle expired");
  const stranger = await makeHandle(fields, STRANGER.id, STRANGER.secret, "handle unknown key ID");
  const retiredKey = await makeHandle(fields, RETIRED.id, RETIRED.secret, "handle retired key ID");
  const wrongSecret = await makeHandle(fields, CURRENT.id, STRANGER.secret, "handle wrong secret");
  const unlisted = await makeHandle({ ...fields, appId: OTHER_APP_ID }, CURRENT.id, CURRENT.secret, "handle unlisted app");
  const flipped = valid.sealed.slice(); flipped[40] ^= 0x01;
  const flippedHeader = valid.sealed.slice(); flippedHeader[1] = PREVIOUS.id;
  const newerSeal = valid.sealed.slice(); newerSeal[0] = 2;
  const zeroSeal = valid.sealed.slice(); zeroSeal[0] = 0;
  // Plaintexts that break the layout, each sealed properly under the current key.
  const sealRaw = (layout: Uint8Array, label: string) => L.seal(CURRENT.secret, CURRENT.id, "handle", layout, iv(label));
  const n = valid.layout[6];
  const layoutV3 = valid.layout.slice(); layoutV3[0] = 3; // 2 is § 14.2's
  const layoutV0 = valid.layout.slice(); layoutV0[0] = 0;
  const env2 = valid.layout.slice(); env2[5] = 2;
  const noToken = L.concat(valid.layout.slice(0, 7 + n), L.u8(0));
  const trailing = L.concat(valid.layout, L.u8(0));
  const challengeAsHandle = await L.seal(CURRENT.secret, CURRENT.id, "challenge", L.packChallenge(NOW + 120, testBytes("x", 16)), iv("challenge as handle"));
  const truncated = valid.sealed.slice(0, 29);
  const listed = [APP_ID];

  const cases: Record<string, unknown>[] = [];
  async function add(name: string, sealed: Uint8Array | string, expect: string, note: string, r = ring, layout?: Uint8Array, retired: number[] = []) {
    const s = typeof sealed === "string" ? sealed : b64url(sealed);
    const got = await openHandle(r, s, NOW, listed, retired);
    const result = got.refused ?? "opens";
    must(result === expect, `handle case ${name}: want ${expect}, got ${result}`);
    cases.push({ name, sealedB64url: s, ...(layout ? { layoutHex: hex(layout) } : {}), ring: r === ring ? "current and previous" : "current only", ...(retired.length ? { retiredKeyIds: retired } : {}), expect, pushAnswer: pushAnswerFor(got.refused), note });
  }
  await add("valid, current key", valid.sealed, "opens", "Answers by its fields below.");
  await add("valid, previous key", previous.sealed, "opens", "A handle sealed before the rotation opens while the previous secret is held.");
  await add("previous key after it is dropped", previous.sealed, "unknown_key", "The same handle once the ring holds only key ID 2, and before key ID 1 is listed as retired. Answers `again`.", ringAfterRotation);
  await add("previous key after it is dropped and retired", previous.sealed, "retired_key", "The same handle once `SEAL_KEYS_RETIRED` lists key ID 1: the rotation's last step.", ringAfterRotation, undefined, [PREVIOUS.id]);
  await add("expired", expired.sealed, "expired", "expiresAt is one second before the relay's clock.");
  await add("key ID the relay doesn't hold", stranger.sealed, "unknown_key", "Sealed under key ID 3. Answers `again`: the relay can't tell why it doesn't hold that key.");
  await add("a retired key ID", retiredKey.sealed, "retired_key", "Sealed under key ID 4, which `SEAL_KEYS_RETIRED` lists.", ring, undefined, [RETIRED.id]);
  await add("wrong secret under a known key ID", wrongSecret.sealed, "does_not_open", "Claims key ID 2, sealed under another secret.");
  await add("one ciphertext bit changed", flipped, "does_not_open", "Byte 40, bit 0.");
  await add("key ID byte changed", flippedHeader, "does_not_open", "Byte 1 changed from 2 to 1: the header is in the AAD and selects the other key.");
  await add("a newer seal version", newerSeal, "newer_version", "Byte 0 changed to 2: higher than any seal version this relay knows. Answers `again`, so a rollback deletes nothing.");
  await add("seal version 0", zeroSeal, "unknown_version", "Byte 0 changed to 0: never a seal version.");
  await add("a newer layout version", await sealRaw(layoutV3, "handle layout v3"), "newer_version", "Opens; the plaintext's byte 0 is 3. Answers `again`.", ring, layoutV3);
  await add("layout version 0", await sealRaw(layoutV0, "handle layout v0"), "bad_layout", "Opens; the plaintext's byte 0 is 0.", ring, layoutV0);
  await add("an environment byte of 2", await sealRaw(env2, "handle env 2"), "bad_layout", "Opens; byte 5 is 2.", ring, env2);
  await add("a token length of 0", await sealRaw(noToken, "handle no token"), "bad_layout", "Opens; the token's length byte is 0 and no token follows.", ring, noToken);
  await add("a trailing byte", await sealRaw(trailing, "handle trailing byte"), "bad_layout", "Opens; one 0x00 byte after the token.", ring, trailing);
  await add("a challenge offered as a handle", challengeAsHandle, "does_not_open", "Sealed for purpose 'challenge'.");
  await add("too short", truncated, "too_short", "29 bytes: under the 30-byte minimum.");
  await add("not base64url", "not+base64/url==", "not_base64url", "Standard base64 with padding is refused too.");
  await add("app no longer listed", unlisted.sealed, "app_not_listed", "Opens, but its app ID is not in the relay's list.");

  must(hex(await L.openWithNode(CURRENT.secret, "handle", valid.sealed)) === hex(valid.layout), "handle opens with node:crypto");
  vectors["handle.json"] = {
    about: "The handle (PROTOCOL.md § 5). The relay's clock is `now`. In the push route, `newer_version` and `unknown_key` answer `again` and every other refusal answers `gone` (each case's `pushAnswer`). `retiredKeyIds` is the case's `SEAL_KEYS_RETIRED`; without it, the relay lists none.",
    now: NOW,
    listedAppIds: listed,
    ring: { current: { keyId: CURRENT.id, secretHex: hex(CURRENT.secret) }, previous: { keyId: PREVIOUS.id, secretHex: hex(PREVIOUS.secret) } },
    valid: {
      fields: { expiresAt: fields.expiresAt, apnsEnvironment: fields.apnsEnv, appId: fields.appId, tokenHex: hex(fields.token) },
      layoutHex: hex(valid.layout),
      keyId: CURRENT.id,
      ivHex: hex(iv("handle valid")),
      sealedHex: hex(valid.sealed),
      sealedB64url: b64url(valid.sealed),
      sealedBytes: valid.sealed.length,
      sealedChars: b64url(valid.sealed).length,
    },
    previousKey: {
      fields: { expiresAt: fields.expiresAt, apnsEnvironment: "development", appId: APP_ID, tokenHex: hex(token("phone B")) },
      layoutHex: hex(previous.layout),
      keyId: PREVIOUS.id,
      ivHex: hex(iv("handle previous key")),
      sealedB64url: b64url(previous.sealed),
    },
    cases,
  };
}

// ---------- challenge.json and client data ----------

const STATUS: Record<string, number> = {
  bad_request: 400, challenge_invalid: 401, challenge_expired: 401, attested_key_invalid: 401, attested_key_expired: 401,
  app_not_allowed: 403, too_large: 413, too_many_pairs: 413, unavailable: 503,
};

/** § 6.4: what the relay answers for client data, after the attestation or assertion over it has verified. */
async function checkClientData(s: string, now: number): Promise<string> {
  if (utf8(s).length > 2048) return "bad_request";
  let d: Record<string, unknown>;
  try { d = JSON.parse(s); } catch { return "bad_request"; }
  if (typeof d !== "object" || d === null || Array.isArray(d)) return "bad_request";
  if (d.v !== 1) return "bad_request";
  if (typeof d.challenge !== "string") return "bad_request";
  if (typeof d.apnsToken !== "string" || !/^(?:[0-9a-f]{2}){1,255}$/.test(d.apnsToken)) return "bad_request";
  if (d.apnsEnvironment !== "development" && d.apnsEnvironment !== "production") return "bad_request";
  if (!Number.isInteger(d.handles) || (d.handles as number) < 1 || (d.handles as number) > 20) return "bad_request";
  let sealed: Uint8Array;
  try { sealed = L.unb64url(d.challenge); } catch { return "challenge_invalid"; }
  try {
    const c = L.unpackChallenge((await L.open(ring, "challenge", sealed)).plaintext);
    if (now > c.expiresAt) return "challenge_expired";
  } catch (e) {
    const newer = (e instanceof L.SealError && e.code === "newer_version") || (e instanceof L.LayoutError && e.newer);
    return newer ? "unavailable" : "challenge_invalid";
  }
  return "ok";
}

{
  const nonce = testBytes("blind-relay test vectors: challenge nonce", 16);
  const layout = L.packChallenge(NOW + CHALLENGE_LIFE, nonce);
  const sealed = await L.seal(CURRENT.secret, CURRENT.id, "challenge", layout, iv("challenge"));
  const challenge = b64url(sealed);
  const opened = L.unpackChallenge((await L.open(ring, "challenge", sealed)).plaintext);
  must(opened.expiresAt === NOW + 120, "challenge opens");
  const expiredAt = NOW + CHALLENGE_LIFE + 1;
  must(expiredAt > opened.expiresAt, "challenge expires");
  must((await refusedWith(L.open(ring, "handle", sealed))) === "does_not_open", "challenge is not a handle");

  // The app always asks for 20 handles (PROTOCOL.md § 6.4), so the relay never learns how many it uses.
  const tokenHex = hex(token("phone A"));
  const cd = (o: Record<string, unknown> = {}) => JSON.stringify({ v: 1, challenge, apnsToken: tokenHex, apnsEnvironment: "production", handles: 20, ...o });
  const attestClientData = cd();
  must(attestClientData === `{"v":1,"challenge":"${challenge}","apnsToken":"${tokenHex}","apnsEnvironment":"production","handles":20}`, "client data key order");
  must((await checkClientData(attestClientData, NOW)) === "ok", "client data passes");

  const newerLayout = L.concat(L.u8(2), layout.subarray(1));
  const newerChallenge = b64url(await L.seal(CURRENT.secret, CURRENT.id, "challenge", newerLayout, iv("challenge layout v2")));
  const handleAsChallenge = b64url(await L.seal(CURRENT.secret, CURRENT.id, "handle", layout, iv("handle as challenge")));
  const big = cd({ note: "x".repeat(2048 - utf8(cd({ note: "" })).length + 1) });
  must(utf8(big).length === 2049, "oversize client data is 2,049 bytes");
  const atLimit = cd({ note: "x".repeat(2048 - utf8(cd({ note: "" })).length) });
  const cases: Record<string, unknown>[] = [];
  async function add(name: string, clientData: string, expect: string, now = NOW) {
    const got = await checkClientData(clientData, now);
    must(got === expect, `client data '${name}': want ${expect}, got ${got}`);
    cases.push({ name, clientData, now, expect, ...(expect === "ok" ? {} : { status: STATUS[expect] }) });
  }
  await add("valid", attestClientData, "ok");
  await add("an unknown field, at 2,048 bytes", atLimit, "ok");
  await add("development", cd({ apnsEnvironment: "development" }), "ok");
  await add("one handle", cd({ handles: 1 }), "ok");
  await add("v 2", cd({ v: 2 }), "bad_request");
  await add("v as a string", cd({ v: "1" }), "bad_request");
  await add("uppercase hex", cd({ apnsToken: tokenHex.toUpperCase() }), "bad_request");
  await add("odd-length hex", cd({ apnsToken: tokenHex.slice(1) }), "bad_request");
  await add("an empty token", cd({ apnsToken: "" }), "bad_request");
  await add("handles 0", cd({ handles: 0 }), "bad_request");
  await add("handles 21", cd({ handles: 21 }), "bad_request");
  await add("handles 2.5", cd({ handles: 2.5 }), "bad_request");
  await add("handles as a string", cd({ handles: "20" }), "bad_request");
  await add("an unknown apnsEnvironment", cd({ apnsEnvironment: "sandbox" }), "bad_request");
  await add("over 2 KB", big, "bad_request");
  await add("not JSON", "v=1", "bad_request");
  await add("a JSON array", "[1]", "bad_request");
  await add("a handle offered as the challenge", cd({ challenge: handleAsChallenge }), "challenge_invalid");
  await add("a challenge that isn't base64url", cd({ challenge: challenge + "=" }), "challenge_invalid");
  await add("expired", attestClientData, "challenge_expired", expiredAt);
  await add("a newer challenge layout", cd({ challenge: newerChallenge }), "unavailable");
  const sealV2 = sealed.slice(); sealV2[0] = 2;
  const sealV0 = sealed.slice(); sealV0[0] = 0;
  await add("a newer seal version on the challenge", cd({ challenge: b64url(sealV2) }), "unavailable");
  await add("seal version 0 on the challenge", cd({ challenge: b64url(sealV0) }), "challenge_invalid");

  vectors["challenge.json"] = {
    about: "A challenge (PROTOCOL.md § 3) and the client data the app signs over it (§ 6.4). The relay's clock is `now`.",
    now: NOW,
    keyId: CURRENT.id,
    nonceHex: hex(nonce),
    layoutHex: hex(layout),
    expiresAt: NOW + CHALLENGE_LIFE,
    ivHex: hex(iv("challenge")),
    sealedHex: hex(sealed),
    challenge,
    challengeChars: challenge.length,
    refusedAt: { now: expiredAt, expect: "challenge_expired" },
    clientData: {
      about: "The exact bytes the app passes to App Attest: clientDataHash = SHA-256(UTF-8 of this string). The relay hashes the string it receives, verifies, and only then parses it. The app always asks for 20 handles. Attest and mint use the same client data shape.",
      clientData: attestClientData,
      clientDataHashHex: hex(L.sha256(utf8(attestClientData))),
    },
    clientDataCases: {
      about: "What the relay answers for each client data string once its signature has verified (§ 6.4). `status` is the HTTP status.",
      cases,
    },
  };
}

// ---------- attested-key.json ----------

type Policy = { listed: string[]; allowedCategories: number[]; allowDevelopment: boolean; allowNoCategory: boolean };
/** § 6.5 step 2: what a mint answers for the attested key it is given. */
async function checkAttestedKey(s: string, now: number, r: L.Keyring, p: Policy): Promise<string> {
  let sealed: Uint8Array;
  try { sealed = L.unb64url(s); } catch { return "attested_key_invalid"; }
  let k: L.AttestedKey;
  try {
    k = L.unpackAttestedKey((await L.open(r, "attested-key", sealed)).plaintext);
  } catch (e) {
    const newer = (e instanceof L.SealError && e.code === "newer_version") || (e instanceof L.LayoutError && e.newer);
    return newer ? "unavailable" : "attested_key_invalid";
  }
  if (now > k.expiresAt) return "attested_key_expired";
  if (!p.listed.includes(k.appId)) return "app_not_allowed";
  if (k.attestEnv === "development" && !p.allowDevelopment) return "app_not_allowed";
  const allowed = k.category === 0 ? p.allowNoCategory : p.allowedCategories.includes(k.category) || (k.category === 3 && p.allowDevelopment);
  return allowed ? "ok" : "app_not_allowed";
}

{
  const scalar = testBytes("blind-relay test vectors: App Attest key (stand-in)");
  const point = L.p256PublicKey(scalar);
  const fields: L.AttestedKey = { expiresAt: NOW + ATTESTED_KEY_LIFE, attestEnv: "production", category: 4, appId: APP_ID, publicKey: point };
  const layout = L.packAttestedKey(fields);
  const sealed = await L.seal(CURRENT.secret, CURRENT.id, "attested-key", layout, iv("attested key"));
  const reopened = L.unpackAttestedKey((await L.open(ring, "attested-key", sealed)).plaintext);
  must(hex(reopened.publicKey) === hex(point) && reopened.appId === APP_ID && reopened.category === 4, "attested key opens");
  // Re-sealed at a mint a day later, under the current key: a new expiry and a new IV.
  const later = NOW + 86400;
  const renewedLayout = L.packAttestedKey({ ...fields, expiresAt: later + ATTESTED_KEY_LIFE });
  const renewedOld = await L.seal(PREVIOUS.secret, PREVIOUS.id, "attested-key", layout, iv("attested key under previous"));
  const renewed = await L.seal(CURRENT.secret, CURRENT.id, "attested-key", renewedLayout, iv("attested key renewed"));
  must((await refusedWith(L.open(ringAfterRotation, "attested-key", renewedOld))) === "unknown_key", "old attested key refused after rotation");

  const policy: Policy = { listed: [APP_ID], allowedCategories: [2, 4], allowDevelopment: false, allowNoCategory: true };
  const variant = async (f: Partial<L.AttestedKey>, label: string) =>
    b64url(await L.seal(CURRENT.secret, CURRENT.id, "attested-key", L.packAttestedKey({ ...fields, ...f }), iv(`attested key ${label}`)));
  const newerLayout = layout.slice(); newerLayout[0] = 2;
  const flipped = sealed.slice(); flipped[50] ^= 0x01;
  const cases: Record<string, unknown>[] = [];
  async function add(name: string, s: string, expect: string, note: string, r = ring) {
    const got = await checkAttestedKey(s, NOW, r, policy);
    must(got === expect, `attested key '${name}': want ${expect}, got ${got}`);
    cases.push({ name, sealedB64url: s, ring: r === ring ? "current and previous" : "current only", expect, ...(expect === "ok" ? {} : { status: STATUS[expect] }), note });
  }
  await add("valid", b64url(sealed), "ok", "Category 4, App Store.");
  await add("TestFlight", await variant({ category: 2 }, "category 2"), "ok", "Category 2.");
  await add("no category", await variant({ category: 0 }, "no category"), "ok", "The attestation carried no extensions map; allowNoCategory is true.");
  await add("expired", await variant({ expiresAt: NOW - 1 }, "expired"), "attested_key_expired", "expiresAt is one second before the relay's clock.");
  await add("an app no longer listed", await variant({ appId: OTHER_APP_ID }, "unlisted"), "app_not_allowed", "Opens; its app ID is not listed.");
  await add("development signing, no longer allowed", await variant({ category: 3 }, "category 3"), "app_not_allowed", "Category 3 with allowDevelopment false.");
  await add("enterprise or ad hoc", await variant({ category: 5 }, "category 5"), "app_not_allowed", "Category 5 is never allowed.");
  await add("App Attest development environment", await variant({ attestEnv: "development", category: 0 }, "development env"), "app_not_allowed", "Byte 5 is 0 with allowDevelopment false.");
  await add("its key ID dropped", b64url(renewedOld), "attested_key_invalid", "Sealed under key ID 1, once the ring holds only key ID 2.", ringAfterRotation);
  await add("a changed byte", b64url(flipped), "attested_key_invalid", "Byte 50, bit 0.");
  await add("a newer layout version", b64url(await L.seal(CURRENT.secret, CURRENT.id, "attested-key", newerLayout, iv("attested key layout v2"))), "unavailable", "Opens; the plaintext's byte 0 is 2. The app keeps its key and tries again later.");
  const sealV2 = sealed.slice(); sealV2[0] = 2;
  const sealV0 = sealed.slice(); sealV0[0] = 0;
  await add("a newer seal version", b64url(sealV2), "unavailable", "Byte 0 changed to 2: read before the tag.");
  await add("seal version 0", b64url(sealV0), "attested_key_invalid", "Byte 0 changed to 0.");

  vectors["attested-key.json"] = {
    about: "The attested key the app keeps (PROTOCOL.md § 4), and what a mint answers for it (§ 6.5 step 2). The public point stands in for an App Attest key: the real one comes from the device.",
    now: NOW,
    fields: { expiresAt: fields.expiresAt, attestEnvironment: "production", validationCategory: 4, appId: APP_ID, publicKeyHex: hex(point) },
    keyIdHex: hex(L.sha256(point)),
    keyIdB64: L.b64(L.sha256(point)),
    keyIdB64url: b64url(L.sha256(point)),
    keyIdNote: "App Attest's generateKey() gives keyIdB64 (standard base64, padded), and attestKey and generateAssertion take that string. The relay's `keyId` field is keyIdB64url: the same 32 bytes, base64url, no padding.",
    layoutHex: hex(layout),
    keyId: CURRENT.id,
    ivHex: hex(iv("attested key")),
    sealedB64url: b64url(sealed),
    sealedBytes: sealed.length,
    underPreviousKey: { keyId: PREVIOUS.id, ivHex: hex(iv("attested key under previous")), sealedB64url: b64url(renewedOld), afterRotationExpect: "attested_key_invalid" },
    renewedAtMint: { now: later, layoutHex: hex(renewedLayout), ivHex: hex(iv("attested key renewed")), sealedB64url: b64url(renewed) },
    policy,
    cases,
  };
}

// ---------- jwt.json ----------

{
  // RFC 6979 § A.2.5: P-256, SHA-256, message "sample". Our signer's raw nonce must give exactly these r and s.
  const rfcX = unhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
  const rfcSig = L.p256Sign(utf8("sample"), rfcX);
  const r = "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716";
  const s = "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8";
  must(hex(rfcSig) === r + s, "RFC 6979 A.2.5 P-256/SHA-256 'sample'");
  must(L.isHighS(rfcSig), "RFC 6979 A.2.5's s is high");
  const n = L.p256N;
  const lowS = (n - BigInt("0x" + s)).toString(16).padStart(64, "0");

  const scalar = testBytes("blind-relay test vectors: APNs signing key");
  const pkcs8 = await L.p256Pkcs8(scalar);
  const pub = L.p256PublicKey(scalar);
  const keyId = "TESTKEY123", teamId = "ABCDE12345";
  const iat = L.windowIat(NOW);
  const t = L.providerToken(scalar, keyId, teamId, iat);
  must(t === L.providerToken(scalar, keyId, teamId, L.windowIat(iat + L.JWT_WINDOW_S - 1)), "the same token for the whole window");
  must(t !== L.providerToken(scalar, keyId, teamId, L.windowIat(iat + L.JWT_WINDOW_S)), "a new token in the next window");
  must(await L.verifyProviderToken(t, pub), "the token verifies with WebCrypto");
  const sigOf = (tok: string) => L.unb64url(tok.split(".")[2]);
  must(!L.isHighS(sigOf(t)), "the token is low-S");

  // The first window from `now` whose raw RFC 6979 signature is high-S: the normalised token differs from the raw one there.
  let k = 0;
  while (!L.isHighS(sigOf(L.providerToken(scalar, keyId, teamId, iat + k * L.JWT_WINDOW_S, false)))) k++;
  const hiIat = iat + k * L.JWT_WINDOW_S;
  const raw = L.providerToken(scalar, keyId, teamId, hiIat, false);
  const norm = L.providerToken(scalar, keyId, teamId, hiIat);
  const rawSig = sigOf(raw), normSig = sigOf(norm);
  must(hex(rawSig.subarray(0, 32)) === hex(normSig.subarray(0, 32)), "normalising keeps r");
  must(BigInt("0x" + hex(normSig.subarray(32))) === n - BigInt("0x" + hex(rawSig.subarray(32))), "normalised s is n - s");
  must((await L.verifyProviderToken(norm, pub)) && !L.isHighS(normSig), "the normalised token verifies and is low-S");

  const pem = `-----BEGIN PRIVATE KEY-----\n${L.b64(pkcs8).match(/.{1,64}/g)!.join("\n")}\n-----END PRIVATE KEY-----\n`;
  vectors["jwt.json"] = {
    about: "The APNs provider token (PROTOCOL.md § 7): ES256, RFC 6979 nonces, then low-S normalisation (s > n/2 becomes n - s); iat at the start of the 20-minute window.",
    rfc6979: {
      source: "RFC 6979 § A.2.5, P-256 with SHA-256, message 'sample'. Checks the signer's nonce: run it before normalising.",
      privateKeyHex: hex(rfcX), rHex: r, sHex: s, lowSHex: lowS,
    },
    key: {
      testOnly: "A test key, derived from a label for these vectors. It was never registered with Apple and is never used anywhere real.",
      p8: pem, scalarHex: hex(scalar), publicKeyHex: hex(pub), keyId, teamId,
    },
    now: NOW,
    iat,
    headerJson: `{"alg":"ES256","kid":"${keyId}"}`,
    claimsJson: `{"iss":"${teamId}","iat":${iat}}`,
    token: t,
    sameTokenUntil: iat + L.JWT_WINDOW_S - 1,
    nextWindow: { iat: iat + L.JWT_WINDOW_S, token: L.providerToken(scalar, keyId, teamId, iat + L.JWT_WINDOW_S) },
    highSWindow: {
      about: "The first window from `iat` whose raw RFC 6979 signature has a high S. The relay sends `token`, never `rawToken`.",
      iat: hiIat,
      rawToken: raw,
      rawSHex: hex(rawSig.subarray(32)),
      token: norm,
      sHex: hex(normSig.subarray(32)),
    },
  };
}

// ---------- push.json ----------

type Answer = "accepted" | "gone" | "again" | "refused";
type Apple = { status: number; reason?: string } | { network: string };
function answerFor(a: Apple): { answer: Answer; retryAfter: number } {
  if ("network" in a) return { answer: "again", retryAfter: 60 };
  if (a.status === 200) return { answer: "accepted", retryAfter: 0 };
  if (a.status === 410) return { answer: "gone", retryAfter: 0 };
  if (a.status === 400 && ["BadDeviceToken", "DeviceTokenNotForTopic", "MissingDeviceToken"].includes(a.reason ?? "")) return { answer: "gone", retryAfter: 0 };
  if (a.status === 413 || (a.status === 400 && a.reason === "PayloadEmpty")) return { answer: "refused", retryAfter: 0 };
  if (a.status === 429 && a.reason === "TooManyRequests") return { answer: "again", retryAfter: 1200 };
  return { answer: "again", retryAfter: 60 };
}

const MAX_BODY = 512 * 1024, MAX_PAIRS = 100;
/** § 8.1: the request's own checks, before any pair is looked at. null when the request is well formed. */
function checkPushRequest(body: string): { status: number; error: string } | null {
  if (utf8(body).length > MAX_BODY) return { status: 413, error: "too_large" };
  let d: { pairs?: unknown };
  try { d = JSON.parse(body); } catch { return { status: 400, error: "bad_request" }; }
  if (typeof d !== "object" || d === null || !Array.isArray(d.pairs) || d.pairs.length === 0) return { status: 400, error: "bad_request" };
  if (d.pairs.length > MAX_PAIRS) return { status: 413, error: "too_many_pairs" };
  for (const p of d.pairs as unknown[]) {
    const q = p as { handle?: unknown; blob?: unknown };
    if (typeof q !== "object" || q === null || typeof q.handle !== "string" || typeof q.blob !== "string") return { status: 400, error: "bad_request" };
  }
  return null;
}

{
  const scalar = testBytes("blind-relay test vectors: APNs signing key");
  const jwt = L.providerToken(scalar, "TESTKEY123", "ABCDE12345", L.windowIat(NOW));
  // A blob is opaque to the relay: it checks only the encoding and the size (§ 8.3). So these are 481 bytes
  // derived from labels, not a real encrypted blob.
  const blobBytes = L.concat(...Array.from({ length: 16 }, (_, i) => testBytes(`blind-relay test vectors: opaque blob, part ${i}`))).slice(0, 481);
  const blob = b64url(blobBytes);
  const big = new Uint8Array(L.MAX_BLOB_BYTES + 1).fill(0x5a);
  const base: L.Handle = { expiresAt: NOW + HANDLE_LIFE, apnsEnv: "production", appId: APP_ID, token: token("phone A") };
  const h = async (label: string, f: Partial<L.Handle>, k = CURRENT) => b64url((await makeHandle({ ...base, ...f }, k.id, k.secret, `push ${label}`)).sealed);
  const phone = (x: string) => ({ token: token(`phone ${x}`) });

  /** The relay's push route, in PROTOCOL.md § 8.3's order. */
  async function pushRoute(pairs: { handle: string; blob: string }[], cfg: { sendBudget: number; maxOpen: number; apple: Record<string, Apple> }) {
    const answers: (Answer | null)[] = pairs.map(() => null);
    let retryAfter = 0;
    const again = (i: number, after: number) => { answers[i] = "again"; retryAfter = Math.max(retryAfter, after); };
    // Steps 1 and 2: open each pair up to maxOpen; past it, `again` without opening.
    const passed: { i: number; handle: L.Handle; blob: Uint8Array }[] = [];
    for (let i = 0; i < pairs.length; i++) {
      if (i >= cfg.maxOpen) { again(i, 0); continue; }
      const o = await openHandle(ring, pairs[i].handle, NOW, [APP_ID], [RETIRED.id]);
      if (!o.handle) { if (answersAgain(o.refused)) again(i, 60); else answers[i] = "gone"; continue; }
      let b: Uint8Array;
      try { b = L.unb64url(pairs[i].blob); } catch { answers[i] = "refused"; continue; }
      if (b.length < 1 || b.length > L.MAX_BLOB_BYTES) { answers[i] = "refused"; continue; }
      passed.push({ i, handle: o.handle, blob: b });
    }
    // Step 3: the window is the first sendBudget pairs that passed, by position. Every later one is `again`, duplicates included.
    const window = passed.slice(0, cfg.sendBudget);
    for (const p of passed.slice(cfg.sendBudget)) again(p.i, 0);
    // Steps 4 to 6: dedupe inside the window, send one push per key, map Apple's answers.
    const firstOf = new Map<string, number>();
    const dupOf = new Map<number, number>();
    const requests: Record<string, unknown>[] = [];
    for (const p of window) {
      const key = `${p.handle.apnsEnv}/${p.handle.appId}/${hex(p.handle.token)}`;
      if (firstOf.has(key)) { dupOf.set(p.i, firstOf.get(key)!); continue; }
      firstOf.set(key, p.i);
      const a = cfg.apple[hex(p.handle.token)];
      if (!a) throw new Error(`no stub for pair ${p.i}`);
      const r = answerFor(a);
      if (r.answer === "again") again(p.i, r.retryAfter); else answers[p.i] = r.answer;
      requests.push({
        pair: p.i,
        url: `https://${L.APNS_HOST[p.handle.apnsEnv]}/3/device/${hex(p.handle.token)}`,
        headers: {
          authorization: `bearer ${jwt}`,
          "apns-push-type": "background",
          "apns-priority": "5",
          "apns-topic": p.handle.appId.slice(p.handle.appId.indexOf(".") + 1),
          "apns-expiration": String(NOW + 3600),
          "content-type": "application/json",
        },
        body: L.apnsPayload(p.blob),
        appleAnswers: a,
      });
    }
    for (const [i, first] of dupOf) answers[i] = answers[first];
    return { answers: answers as Answer[], retryAfter, requests };
  }

  const cases: Record<string, unknown>[] = [];
  async function addCase(name: string, about: string, sendBudget: number, maxOpen: number, apple: Record<string, Apple>,
    list: { note: string; handle: string; blob: string; expect: Answer }[], wantRetryAfter: number) {
    const pairs = list.map(({ handle, blob }) => ({ handle, blob }));
    must(checkPushRequest(JSON.stringify({ pairs })) === null, `push case '${name}' is a well-formed request`);
    const got = await pushRoute(pairs, { sendBudget, maxOpen, apple });
    const want = list.map((p) => p.expect);
    must(JSON.stringify(got.answers) === JSON.stringify(want), `push case '${name}': ${JSON.stringify(got.answers)}`);
    must(got.retryAfter === wantRetryAfter, `push case '${name}' retryAfter ${got.retryAfter}`);
    cases.push({ name, about, sendBudget, maxOpen, request: { pairs }, notes: list.map((p) => p.note), appleStub: apple, appleRequests: got.requests, response: { answers: got.answers, retryAfter: got.retryAfter } });
  }

  // Case 1: a mixed batch, with the window at 5.
  {
    const tampered = L.unb64url(await h("G", phone("G"))); tampered[30] ^= 0x80;
    const newerSeal = L.unb64url(await h("M", phone("M"))); newerSeal[0] = 2;
    const layoutV3 = L.packHandle({ ...base, ...phone("N") }); layoutV3[0] = 3;
    const newerLayout = b64url(await L.seal(CURRENT.secret, CURRENT.id, "handle", layoutV3, iv("push N")));
    const apple: Record<string, Apple> = {
      [hex(token("phone A"))]: { status: 200 },
      [hex(token("phone I"))]: { status: 200 },
      [hex(token("phone D"))]: { status: 410, reason: "Unregistered" },
      [hex(token("phone E"))]: { status: 503, reason: "ServiceUnavailable" },
    };
    await addCase("a mixed batch", "The window is the first 5 pairs that pass steps 1 and 2: pairs 0, 1, 4, 5 and 6.", 5, 100, apple, [
      { note: "phone A: sent", handle: await h("A1", {}), blob, expect: "accepted" },
      { note: "phone A again, another handle, inside the window: a duplicate, answered as the first", handle: await h("A2", {}), blob, expect: "accepted" },
      { note: "an expired handle", handle: await h("B", { ...phone("B"), expiresAt: NOW - 1 }), blob, expect: "gone" },
      { note: "a blob over 3,000 bytes: refused before any send", handle: await h("C", phone("C")), blob: b64url(big), expect: "refused" },
      { note: "phone I, under the previous key: sent", handle: await h("I", { ...phone("I"), apnsEnv: "development" }, PREVIOUS), blob, expect: "accepted" },
      { note: "phone D: Apple says 410", handle: await h("D", phone("D")), blob, expect: "gone" },
      { note: "phone E: Apple says 503. The window is now full", handle: await h("E", phone("E")), blob, expect: "again" },
      { note: "phone F: past the window", handle: await h("F", phone("F")), blob, expect: "again" },
      { note: "not base64url: still opened past the window, so still gone", handle: "%%%", blob, expect: "gone" },
      { note: "a handle with a changed byte", handle: b64url(tampered), blob, expect: "gone" },
      { note: "a handle under a key ID the relay doesn't hold: again, never gone", handle: await h("H", phone("H"), STRANGER), blob, expect: "again" },
      { note: "a handle under a retired key ID", handle: await h("Y", phone("Y"), RETIRED), blob, expect: "gone" },
      { note: "a handle for an app that is no longer listed", handle: await h("J", { ...phone("J"), appId: OTHER_APP_ID }), blob, expect: "gone" },
      { note: "phone A a third time, past the window: again, though phone A was sent. Its answer depends on its position only", handle: await h("A3", {}), blob, expect: "again" },
      { note: "phone K: past the window", handle: await h("K1", phone("K")), blob, expect: "again" },
      { note: "phone K again: past the window too", handle: await h("K2", phone("K")), blob, expect: "again" },
      { note: "an empty blob", handle: await h("L", phone("L")), blob: "", expect: "refused" },
      { note: "a blob in standard base64, padded", handle: await h("O", phone("O")), blob: L.b64(blobBytes), expect: "refused" },
      { note: "a blob in base64url with padding", handle: await h("P", phone("P")), blob: blob + "==", expect: "refused" },
      { note: "a handle whose seal version byte is 2, newer than the relay knows: again, never gone", handle: b64url(newerSeal), blob, expect: "again" },
      { note: "a handle whose layout version byte is 3: again, never gone", handle: newerLayout, blob, expect: "again" },
    ], 60);
  }

  // Case 2: Apple's answer table.
  {
    const table: [string, Apple, Answer][] = [
      ["Q1", { status: 400, reason: "BadDeviceToken" }, "gone"],
      ["Q2", { status: 400, reason: "DeviceTokenNotForTopic" }, "gone"],
      ["Q3", { status: 400, reason: "MissingDeviceToken" }, "gone"],
      ["Q4", { status: 410, reason: "ExpiredToken" }, "gone"],
      ["Q5", { status: 413, reason: "PayloadTooLarge" }, "refused"],
      ["Q6", { status: 400, reason: "PayloadEmpty" }, "refused"],
      ["Q7", { status: 400, reason: "BadTopic" }, "again"],
      ["Q8", { status: 403, reason: "ExpiredProviderToken" }, "again"],
      ["Q9", { status: 429, reason: "TooManyProviderTokenUpdates" }, "again"],
      ["Q10", { status: 500, reason: "InternalServerError" }, "again"],
      ["Q11", { network: "the stream was refused after GOAWAY" }, "again"],
      ["Q12", { status: 429, reason: "TooManyRequests" }, "again"],
      ["Q13", { status: 200 }, "accepted"],
    ];
    const apple: Record<string, Apple> = Object.fromEntries(table.map(([x, a]) => [hex(token(`phone ${x}`)), a]));
    const list = [];
    for (const [x, a, expect] of table) list.push({ note: `phone ${x}: Apple answers ${"network" in a ? a.network : `${a.status}${a.reason ? " " + a.reason : ""}`}`, handle: await h(x, phone(x)), blob, expect });
    list.push({ note: "phone Q8 again, another handle, inside the window: a duplicate whose first pair Apple answered again, so again too. Its blob is never sent", handle: await h("Q8b", phone("Q8")), blob, expect: "again" });
    await addCase("Apple's answers", "One pair per row of § 8.3's table, then a duplicate inside the window. 429 TooManyRequests makes retryAfter 1200, the largest.", 48, 100, apple, list, 1200);
  }

  // Case 3: only the budget and maxOpen hold pairs back, so retryAfter is 0.
  {
    const apple: Record<string, Apple> = { [hex(token("phone R"))]: { status: 200 }, [hex(token("phone S"))]: { status: 200 } };
    await addCase("the window and maxOpen", "sendBudget 2 and maxOpen 5. The relay opens pairs 0 to 4 only; pair 5 is expired but never opened.", 2, 5, apple, [
      { note: "phone R: sent", handle: await h("R", phone("R")), blob, expect: "accepted" },
      { note: "phone S: sent. The window is full", handle: await h("S", phone("S")), blob, expect: "accepted" },
      { note: "an expired handle past the window: opened, so gone", handle: await h("T", { ...phone("T"), expiresAt: NOW - 1 }), blob, expect: "gone" },
      { note: "phone U: past the window", handle: await h("U", phone("U")), blob, expect: "again" },
      { note: "phone R again, past the window", handle: await h("R2", phone("R")), blob, expect: "again" },
      { note: "an expired handle past maxOpen: never opened, so again", handle: await h("V", { ...phone("V"), expiresAt: NOW - 1 }), blob, expect: "again" },
      { note: "phone W: past maxOpen", handle: await h("W", phone("W")), blob, expect: "again" },
    ], 0);
  }

  // The request's own refusals.
  const one = { handle: await h("A1", {}), blob };
  const requestRefusals: Record<string, unknown>[] = [];
  function refuse(name: string, body: string, status: number, error: string, shown?: string) {
    const got = checkPushRequest(body);
    must(got?.status === status && got?.error === error, `push request '${name}': ${JSON.stringify(got)}`);
    requestRefusals.push({ name, ...(shown ? { make: shown } : { body }), status, error });
  }
  refuse("not JSON", "pairs", 400, "bad_request");
  refuse("no pairs field", "{}", 400, "bad_request");
  refuse("pairs is empty", `{"pairs":[]}`, 400, "bad_request");
  refuse("pairs is not an array", `{"pairs":{}}`, 400, "bad_request");
  refuse("a handle that is a number", JSON.stringify({ pairs: [{ handle: 5, blob }] }), 400, "bad_request");
  refuse("a pair with no blob", JSON.stringify({ pairs: [{ handle: one.handle }] }), 400, "bad_request");
  refuse("a pair that is a string", JSON.stringify({ pairs: [one, "x"] }), 400, "bad_request");
  must(checkPushRequest(JSON.stringify({ pairs: Array(100).fill(one) })) === null, "100 pairs are allowed");
  refuse("101 pairs", JSON.stringify({ pairs: Array(101).fill(one) }), 413, "too_many_pairs", "{\"pairs\": [the pair below, 101 times]}");
  const huge = JSON.stringify({ pairs: [{ handle: one.handle, blob: "A".repeat(MAX_BODY) }] });
  refuse("a body over 512 KB", huge, 413, "too_large", "{\"pairs\": [{\"handle\": the pair below's handle, \"blob\": 524,288 × \"A\"}]}: checked before it is parsed");

  vectors["push.json"] = {
    about: "Push requests and their answers (PROTOCOL.md § 8), with Apple stubbed. The relay's clock is `now`. Each case sets its own sendBudget and maxOpen so the window shows.",
    now: NOW,
    listedAppIds: [APP_ID],
    ring: { current: { keyId: CURRENT.id, secretHex: hex(CURRENT.secret) }, previous: { keyId: PREVIOUS.id, secretHex: hex(PREVIOUS.secret) } },
    retiredKeyIds: [RETIRED.id],
    apnsKey: "jwt.json's key; the token is jwt.json's `token`",
    cases,
    requestRefusals: { about: "Requests refused whole, before any pair is opened.", pair: one, cases: requestRefusals },
  };
}

// ---------- v2.json, proof.json and ended.json ----------

vectors["v2.json"] = v2.vector;
vectors["proof.json"] = proof.vector;
vectors["ended.json"] = ended.vector;
failures += v2.failures + proof.failures + ended.failures;

// ---------- write or check ----------

const mode = process.argv[2];
if (failures) {
  console.error(`${failures} self-check(s) failed: nothing written`);
  process.exit(1);
}
let differ = 0;
for (const [file, v] of Object.entries(vectors)) {
  const text = JSON.stringify(v, null, 2) + "\n";
  const path = join(out, file);
  if (mode === "write") {
    writeFileSync(path, text);
    console.log(`wrote vectors/${file} (${text.length} bytes, sha256 ${hex(L.sha256(utf8(text))).slice(0, 16)})`);
  } else if (mode === "check") {
    let old = "";
    try { old = readFileSync(path, "utf8"); } catch {}
    const same = old === text;
    if (!same) differ++;
    console.log(`${same ? "same" : "DIFFERS"} vectors/${file} (sha256 ${hex(L.sha256(utf8(text))).slice(0, 16)})`);
  } else {
    console.error("usage: node make-vectors.ts write|check");
    process.exit(2);
  }
}
console.log("self-checks: RFC 6979 A.2.5, and every round trip and refusal passed");
if (differ) process.exit(1);
