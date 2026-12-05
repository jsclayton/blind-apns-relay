// The protocol's vectors for the challenge (challenge.json) and the attested key (attested-key.json): their
// layouts and seals byte for byte, and every case, both through the modules and through the routes.

import assert from "node:assert/strict";
import { before, test } from "node:test";
import { type AttestedKey, openAttestedKey, packAttestedKey } from "../src/attested-key.ts";
import { openChallenge, packChallenge } from "../src/challenge.ts";
import { parseClientData } from "../src/client-data.ts";
import { SealRing, sealWithIv } from "../src/seal.ts";
import { type Authority, type KeyPair, keyFromLabel, makeAssertion, makeAttestation, makeAuthority, p256FromScalar, sha256, utf8 } from "./attest-kit.ts";
import { APP_ID, ENV, NOW, relay } from "./relay-env.ts";
import { hex, loadVector, toB64, toB64url, unhex } from "./vectors.ts";

type Ring = { current: { keyId: number; secretHex: string }; previous: { keyId: number; secretHex: string } };
type ChallengeVectors = {
  now: number;
  keyId: number;
  nonceHex: string;
  layoutHex: string;
  expiresAt: number;
  ivHex: string;
  sealedHex: string;
  challenge: string;
  challengeChars: number;
  refusedAt: { now: number; expect: string };
  clientData: { clientData: string; clientDataHashHex: string };
  clientDataCases: { cases: { name: string; clientData: string; now: number; expect: string; status?: number }[] };
};
type Fields = { expiresAt: number; attestEnvironment: "development" | "production"; validationCategory: number; appId: string; publicKeyHex: string };
type AttestedKeyVectors = {
  now: number;
  fields: Fields;
  keyIdHex: string;
  keyIdB64: string;
  keyIdB64url: string;
  layoutHex: string;
  keyId: number;
  ivHex: string;
  sealedB64url: string;
  sealedBytes: number;
  underPreviousKey: { keyId: number; ivHex: string; sealedB64url: string; afterRotationExpect: string };
  renewedAtMint: { now: number; layoutHex: string; ivHex: string; sealedB64url: string };
  policy: { listed: string[]; allowedCategories: number[]; allowDevelopment: boolean; allowNoCategory: boolean };
  cases: { name: string; sealedB64url: string; ring: "current and previous" | "current only"; expect: string; status?: number }[];
};

const c = loadVector<ChallengeVectors>("challenge.json");
const ak = loadVector<AttestedKeyVectors>("attested-key.json");
const r = loadVector<{ ring: Ring }>("handle.json").ring;
const current = { keyId: r.current.keyId, secret: unhex(r.current.secretHex) };
const previous = { keyId: r.previous.keyId, secret: unhex(r.previous.secretHex) };
const bothKeys = SealRing.create(current, previous)!;
const currentOnly = SealRing.create(current)!;
const policy = { allowDevelopment: ak.policy.allowDevelopment, allowedCategories: new Set(ak.policy.allowedCategories), allowNoCategory: ak.policy.allowNoCategory };
const keyOf = (f: Fields): AttestedKey => ({ expiresAt: f.expiresAt, attestEnvironment: f.attestEnvironment, category: f.validationCategory, appId: f.appId, publicKey: unhex(f.publicKeyHex) });

/** What § 6.4 and § 3 answer for client data once its signature has verified. */
async function clientDataAnswer(s: string, now: number): Promise<string> {
  const d = parseClientData(s);
  if (!d) return "bad_request";
  const opened = await openChallenge(bothKeys, d.challenge, now);
  return opened.ok ? "ok" : opened.refusal;
}

const STATUS: Record<string, number> = { bad_request: 400, challenge_invalid: 401, challenge_expired: 401, attested_key_invalid: 401, attested_key_expired: 401, app_not_allowed: 403, unavailable: 503 };

// The vectors' own settings: the vectors' policy is the relay's default.
assert.equal(ENV.SEAL_KEY_CURRENT, `${current.keyId}:${toB64(current.secret)}`);
assert.deepEqual(ak.policy, { listed: [APP_ID], allowedCategories: [2, 4], allowDevelopment: false, allowNoCategory: true });
assert.equal(c.now, NOW);
assert.equal(ak.now, NOW);

// ---------- challenge.json ----------

test("challenge.json: the layout, its seal byte for byte, and the string", async () => {
  const layout = packChallenge(c.expiresAt, unhex(c.nonceHex));
  assert.equal(hex(layout), c.layoutHex);
  assert.equal(c.expiresAt, c.now + 120);
  assert.equal(c.keyId, current.keyId);
  const sealed = await sealWithIv(bothKeys, "challenge", layout, unhex(c.ivHex));
  assert.equal(hex(sealed), c.sealedHex);
  assert.equal(toB64url(sealed), c.challenge);
  assert.equal(c.challenge.length, c.challengeChars);
});

test("challenge.json: it opens until expiresAt, and is refused after", async () => {
  assert.deepEqual(await openChallenge(bothKeys, c.challenge, c.now), { ok: true, expiresAt: c.expiresAt });
  assert.deepEqual(await openChallenge(bothKeys, c.challenge, c.expiresAt), { ok: true, expiresAt: c.expiresAt });
  assert.deepEqual(await openChallenge(bothKeys, c.challenge, c.refusedAt.now), { ok: false, refusal: c.refusedAt.expect });
});

test("challenge.json: the client data's hash is SHA-256 of its UTF-8", () => {
  assert.equal(hex(sha256(utf8(c.clientData.clientData))), c.clientData.clientDataHashHex);
});

test("challenge.json: every client data case", async () => {
  assert.ok(c.clientDataCases.cases.length >= 23);
  for (const k of c.clientDataCases.cases) {
    assert.equal(await clientDataAnswer(k.clientData, k.now), k.expect, k.name);
    if (k.expect !== "ok") assert.equal(STATUS[k.expect], k.status, k.name);
  }
});

// ---------- attested-key.json ----------

test("attested-key.json: the key ID in both encodings", () => {
  const point = unhex(ak.fields.publicKeyHex);
  assert.equal(hex(sha256(point)), ak.keyIdHex);
  assert.equal(Buffer.from(sha256(point)).toString("base64"), ak.keyIdB64);
  assert.equal(toB64url(sha256(point)), ak.keyIdB64url);
});

test("attested-key.json: the layout, its seal byte for byte, under the previous key, and re-sealed at a mint", async () => {
  const layout = packAttestedKey(keyOf(ak.fields));
  assert.equal(hex(layout), ak.layoutHex);
  assert.equal(ak.keyId, current.keyId);
  const sealed = await sealWithIv(bothKeys, "attested-key", layout, unhex(ak.ivHex));
  assert.equal(toB64url(sealed), ak.sealedB64url);
  assert.equal(sealed.length, ak.sealedBytes);

  const previousCurrent = SealRing.create(previous)!;
  assert.equal(toB64url(await sealWithIv(previousCurrent, "attested-key", layout, unhex(ak.underPreviousKey.ivHex))), ak.underPreviousKey.sealedB64url);
  const old = await openAttestedKey(currentOnly, ak.underPreviousKey.sealedB64url, { now: NOW, appIds: new Set([APP_ID]), policy });
  assert.deepEqual(old, { ok: false, refusal: ak.underPreviousKey.afterRotationExpect });
  assert.ok((await openAttestedKey(bothKeys, ak.underPreviousKey.sealedB64url, { now: NOW, appIds: new Set([APP_ID]), policy })).ok);

  const renewed = packAttestedKey({ ...keyOf(ak.fields), expiresAt: ak.renewedAtMint.now + 365 * 86400 });
  assert.equal(hex(renewed), ak.renewedAtMint.layoutHex);
  assert.equal(toB64url(await sealWithIv(bothKeys, "attested-key", renewed, unhex(ak.renewedAtMint.ivHex))), ak.renewedAtMint.sealedB64url);
});

test("attested-key.json: every case, as a mint checks it", async () => {
  assert.ok(ak.cases.length >= 13);
  for (const k of ak.cases) {
    const ring = k.ring === "current only" ? currentOnly : bothKeys;
    const got = await openAttestedKey(ring, k.sealedB64url, { now: ak.now, appIds: new Set(ak.policy.listed), policy });
    assert.equal(got.ok ? "ok" : got.refusal, k.expect, k.name);
    if (k.expect !== "ok") assert.equal(STATUS[k.expect], k.status, k.name);
    if (got.ok && k.name === "valid") assert.deepEqual({ ...got.key, publicKey: hex(got.key.publicKey) }, { ...keyOf(ak.fields), publicKey: ak.fields.publicKeyHex });
  }
});

// ---------- the same cases, through the routes ----------

let authority: Authority;
let appKey: KeyPair;
let standIn: KeyPair;
const post = () => relay(authority.anchor);

before(async () => {
  authority = await makeAuthority(NOW);
  appKey = await keyFromLabel("P-256", "blind-relay tests: an App Attest key");
  // The vectors' stand-in App Attest key, whose scalar is derived from its label (docs/protocol/gen/).
  standIn = await p256FromScalar(sha256(utf8("blind-relay test vectors: App Attest key (stand-in)")));
  assert.equal(hex(standIn.point), ak.fields.publicKeyHex);
});

const answerOf = (res: { status: number; body: Record<string, unknown> | null }) => (res.status === 200 ? "ok" : (res.body!.error as string));

test("challenge.json through attest: each client data case, with an attestation that verifies over it", async () => {
  for (const k of c.clientDataCases.cases) {
    const { attestation, keyId } = await makeAttestation({ authority, key: appKey, clientDataHash: sha256(utf8(k.clientData)), appId: APP_ID, now: k.now });
    const body = JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(attestation), clientData: k.clientData });
    const res = await relay(authority.anchor, k.now)("/v1/attest", { body });
    assert.equal(answerOf(res), k.expect, k.name);
    assert.equal(res.status, k.status ?? 200, k.name);
  }
});

test("challenge.json through mint: each client data case, with an assertion that verifies over it", async () => {
  for (const k of c.clientDataCases.cases) {
    const assertion = await makeAssertion({ key: standIn, clientDataHash: sha256(utf8(k.clientData)), appId: APP_ID });
    const body = JSON.stringify({ attestedKey: ak.sealedB64url, assertion: toB64url(assertion), clientData: k.clientData });
    const res = await relay(authority.anchor, k.now)("/v1/mint", { body });
    assert.equal(answerOf(res), k.expect, k.name);
    assert.equal(res.status, k.status ?? 200, k.name);
  }
});

test("attested-key.json through mint: each case, with an assertion by the stand-in key", async () => {
  const { SEAL_KEY_PREVIOUS: _, ...currentOnlyEnv } = ENV;
  for (const k of ak.cases) {
    const assertion = await makeAssertion({ key: standIn, clientDataHash: sha256(utf8(c.clientData.clientData)), appId: APP_ID });
    const body = JSON.stringify({ attestedKey: k.sealedB64url, assertion: toB64url(assertion), clientData: c.clientData.clientData });
    const res = await post()("/v1/mint", { body, env: k.ring === "current only" ? currentOnlyEnv : ENV });
    assert.equal(answerOf(res), k.expect, k.name);
    assert.equal(res.status, k.status ?? 200, k.name);
  }
});

test("attested-key.json through mint: the re-sealed key is the vector's renewed layout", async () => {
  const later = ak.renewedAtMint.now;
  const postLater = relay(authority.anchor, later);
  const challenge = (await postLater("/v1/challenge")).body!.challenge as string;
  const clientData = JSON.stringify({ v: 1, challenge, apnsToken: "d58b60a4", apnsEnvironment: "production", handles: 20 });
  const assertion = await makeAssertion({ key: standIn, clientDataHash: sha256(utf8(clientData)), appId: APP_ID });
  const res = await postLater("/v1/mint", { body: JSON.stringify({ attestedKey: ak.sealedB64url, assertion: toB64url(assertion), clientData }) });
  assert.equal(res.status, 200, res.text);
  const opened = await openAttestedKey(bothKeys, res.body!.attestedKey as string, { now: later, appIds: new Set([APP_ID]), policy });
  assert.ok(opened.ok);
  assert.equal(hex(packAttestedKey(opened.key)), ak.renewedAtMint.layoutHex);
});
