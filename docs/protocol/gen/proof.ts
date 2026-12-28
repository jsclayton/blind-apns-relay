// The vectors of § 18's proof (PROTOCOL.md), which make-vectors.ts writes to ../vectors/proof.json and checks.
// Here too, every key, secret, IV, nonce and token is the first bytes of SHA-256 of a label, made for these vectors alone.

import { ed25519 } from "@noble/curves/ed25519.js";
import * as L from "./lib.ts";
import { isSenderKey, kit, packHandle2, spareBits, vector as v2 } from "./v2.ts";

const { b64url, hex, unhex, testBytes, utf8, concat, u8, u32, unb64url } = L;
const { NOW, LIFE, CURRENT, STRANGER, RETIRED } = kit;
const subtle = globalThis.crypto.subtle;
/** How many of the self-checks below failed. */
export let failures = 0;
const must = (ok: unknown, what: string) => { if (!ok) { failures++; console.error(`FAIL proof: ${what}`); } };
const same = (a: unknown, b: unknown, what: string) => must(JSON.stringify(a) === JSON.stringify(b), `${what}\n  got  ${JSON.stringify(a)}\n  want ${JSON.stringify(b)}`);

const IPHONE = "ABCDE12345.com.example.pushapp", MAC = "ABCDE12345.com.example.macapp", BOTH = "ABCDE12345.com.example.bothapp", GONE = "ABCDE12345.com.example.oldapp";
const APP_IDS = [IPHONE, MAC, BOTH];
const PREVIOUS = { id: 1, secret: testBytes("blind-relay test vectors: seal secret, key ID 1") };
const ring: L.Keyring = new Map([[CURRENT.id, CURRENT.secret], [PREVIOUS.id, PREVIOUS.secret]]);
const iv = (label: string) => testBytes(`blind-relay test vectors: IV, proof, ${label}`, 12);
const TOKEN = testBytes("blind-relay test vectors: APNs token, proof Mac A"), NONCE = testBytes("blind-relay test vectors: proof nonce", 16);
const keys = Array.from({ length: 21 }, (_, i) => ed25519.getPublicKey(testBytes(`blind-relay test vectors: sender signing key, proof ${i}`)));

// ---------- § 20: the two settings ----------

type Env = { APP_PROOFS?: string; PROOF_ALERT?: string };
type Proofs = Map<string, "attest" | "push" | "attest+push">;
/** Null: out of form, `503` on every route. */
function appProofs(s: string | undefined): Proofs | null {
  const out: Proofs = new Map();
  for (const entry of s?.split(",") ?? []) {
    const m = /^([^:]+):(attest|push|attest\+push)$/.exec(entry);
    if (!m || !APP_IDS.includes(m[1]) || out.has(m[1])) return null;
    out.set(m[1], m[2] as "push");
  }
  return out;
}
const mayPush = (p: Proofs, appId: string) => p.get(appId)?.endsWith("push") ?? false;
const wellFormed = (v: unknown): boolean => typeof v === "string" ? (v as any).isWellFormed() : typeof v !== "object" || v === null || Object.entries(v).every(([k, x]) => (k as any).isWellFormed() && !k.includes("\0") && wellFormed(x));
const WORDS = ["title", "subtitle", "body", "title-loc-key", "subtitle-loc-key", "loc-key"];
function proofAlertPasses(s: string | undefined, needed: boolean): boolean {
  if (s === undefined) return !needed;
  if (utf8(s).length > 1024) return false;
  try { const o = JSON.parse(s); return WORDS.some((k) => typeof o[k] === "string" && o[k] !== "") && typeof o === "object" && o !== null && !Array.isArray(o) && JSON.stringify(o) === s && wellFormed(o); } catch { return false; }
}
/** What § 20 makes of the two settings, at an instance whose VERSIONS is `1,2`. */
function check(env: Env): string {
  const p = appProofs(env.APP_PROOFS);
  if (!p) return "503 on every route";
  return proofAlertPasses(env.PROOF_ALERT, APP_IDS.some((a) => mayPush(p, a))) ? "ok" : "503 on the v2 routes";
}
const ALERT = `{"body":"Setting up notifications"}`;
const ENV: Env = { APP_PROOFS: `${MAC}:push,${BOTH}:attest+push`, PROOF_ALERT: ALERT };
const longest = `{"body":"${"x".repeat(1024 - 11)}"}`;
const settingsCases = ([
  ["neither: every app has App Attest alone", {}, "ok"], ["one app by § 18's proof, one by both", ENV, "ok"], ["an app named with `attest`: as if it weren't named", { APP_PROOFS: `${IPHONE}:attest` }, "ok"],
  ["an alert that nothing needs", { PROOF_ALERT: ALERT }, "ok"], ["an alert of 1,024 bytes", { ...ENV, PROOF_ALERT: longest }, "ok"],
  ["empty", { ...ENV, APP_PROOFS: "" }, "503 on every route"], ["an app that isn't in APP_IDS", { ...ENV, APP_PROOFS: `${GONE}:push` }, "503 on every route"], ["an app named twice", { ...ENV, APP_PROOFS: `${MAC}:push,${MAC}:attest` }, "503 on every route"],
  ["an app with no proof", { ...ENV, APP_PROOFS: MAC }, "503 on every route"], ["another word", { ...ENV, APP_PROOFS: `${MAC}:both` }, "503 on every route"], ["the two in the other order", { ...ENV, APP_PROOFS: `${MAC}:push+attest` }, "503 on every route"],
  ["a space", { ...ENV, APP_PROOFS: `${MAC}:push, ${BOTH}:push` }, "503 on every route"], ["a comma at the end", { ...ENV, APP_PROOFS: `${MAC}:push,` }, "503 on every route"],
  ["no alert, and an app needs one", { APP_PROOFS: ENV.APP_PROOFS }, "503 on the v2 routes"], ["an alert that is a string", { ...ENV, PROOF_ALERT: `"Setting up"` }, "503 on the v2 routes"], ["an alert with a space", { ...ENV, PROOF_ALERT: `{"body": "a"}` }, "503 on the v2 routes"],
  ["an alert of 1,025 bytes", { ...ENV, PROOF_ALERT: longest.replace("x", "xx") }, "503 on the v2 routes"],
  ["an alert of 1,025 bytes in fewer characters", { ...ENV, PROOF_ALERT: `{"body":"${"é".repeat(507)}"}` }, "503 on the v2 routes"], ["an alert whose words are a key for the app to look up", { ...ENV, PROOF_ALERT: `{"loc-key":"proof"}` }, "ok"],
  ["an alert with no words", { ...ENV, PROOF_ALERT: "{}" }, "503 on the v2 routes"], ["an alert with empty words", { ...ENV, PROOF_ALERT: `{"title":"","body":""}` }, "503 on the v2 routes"], ["an alert whose words are a number", { ...ENV, PROOF_ALERT: `{"body":5}` }, "503 on the v2 routes"],
  ["an alert with a lone surrogate, escaped", { ...ENV, PROOF_ALERT: `{"body":"\\ud800"}` }, "503 on the v2 routes"], ["an alert with a key U+0000", { ...ENV, PROOF_ALERT: `{"body":"a","\\u0000":"a"}` }, "503 on the v2 routes"],
  ["an alert that nothing needs, out of form", { PROOF_ALERT: "a" }, "503 on the v2 routes"],
] as [string, Env, string][]).map(([name, settings, expect]) => { same(check(settings), expect, `settings '${name}'`); return { name, settings, expect }; });
const proofs = appProofs(ENV.APP_PROOFS)!;

// ---------- § 18.2: the ticket ----------

type Ticket = { expiresAt: number; apnsEnv: L.Env; appId: string; token: Uint8Array; keys: Uint8Array[] };
const packTicket = (t: Ticket) => concat(u8(1), L.packHandle(t).subarray(1), u8(t.keys.length), ...t.keys);
function unpackTicket(p: Uint8Array): Ticket {
  if (p[0] > 1) throw new L.LayoutError("newer ticket", true);
  const bad = new L.LayoutError("bad ticket");
  if (p[0] !== 1 || p.length < 7) throw bad;
  const end = 8 + p[6] + (p[7 + p[6]] ?? 0), k = p[end];
  if (!(k >= 1 && k <= 20) || p.length !== end + 1 + 32 * k) throw bad;
  return { ...L.unpackHandle(p.subarray(0, end)), keys: Array.from({ length: k }, (_, i) => p.slice(end + 1 + 32 * i, end + 33 + 32 * i)) };
}
const sealTicket = async (layout: Uint8Array, label: string, by = CURRENT, purpose: L.Purpose = "ticket") => b64url(await L.seal(by.secret, by.id, purpose, layout, iv(label)));

// ---------- § 18.5: `handles` ----------

type Refused = { status: number; error: string };
const no = (status: number, error: string): Refused => ({ status, error });
async function handlesRoute(body: string): Promise<Refused | { status: 200; handleLayoutsHex: (string | null)[]; handleExpiresAt: number }> {
  if (utf8(body).length > 4096) return no(413, "too_large");
  let ticket: unknown;
  try { ticket = JSON.parse(body)?.ticket; } catch { return no(400, "bad_request"); }
  if (typeof ticket !== "string") return no(400, "bad_request");
  let t: Ticket;
  try { t = unpackTicket((await L.open(ring, "ticket", unb64url(ticket), [RETIRED.id])).plaintext); } catch (e) {
    return (e instanceof L.SealError && e.code === "newer_version") || (e instanceof L.LayoutError && e.newer) ? no(503, "unavailable") : no(401, "ticket_invalid");
  }
  if (NOW > t.expiresAt) return no(401, "ticket_expired");
  if (!APP_IDS.includes(t.appId) || !mayPush(proofs, t.appId)) return no(403, "app_not_allowed");
  return { status: 200, handleLayoutsHex: t.keys.map((key) => (isSenderKey(key) ? hex(packHandle2({ ...t, expiresAt: NOW + LIFE, key })) : null)), handleExpiresAt: NOW + LIFE };
}

const fields: Ticket = { expiresAt: NOW + 3600, apnsEnv: "production", appId: MAC, token: TOKEN, keys: keys.slice(0, 2) };
const layout = packTicket(fields), good = await sealTicket(layout, "good");
must(hex(await L.openWithNode(CURRENT.secret, "ticket", unb64url(good))) === hex(layout), "a ticket opens with node:crypto");
const twenty = packTicket({ ...fields, keys: keys.slice(0, 20) });
must(b64url(await L.seal(CURRENT.secret, CURRENT.id, "ticket", twenty, iv("size"))).length === Math.ceil((twenty.length + 30) * 4 / 3), "20 keys fit");
same([packTicket({ ...fields, appId: IPHONE, keys: keys.slice(0, 20) }).length + 30, Math.ceil(741 * 4 / 3)], [741, 988], "the size that § 18.2 gives");
const largest = packTicket({ ...fields, appId: "A".repeat(255), token: new Uint8Array(255), keys: keys.slice(0, 20) }).length + 30;
same(Math.ceil(largest * 4 / 3), 1586, "the longest ticket's characters");
must(pushBody("A".repeat(1586), longest).length < 3000, "the longest push is under 3,000 bytes");
const change = (s: string, at: number, to: (b: number) => number) => { const b = unb64url(s); b[at] = to(b[at]); return b64url(b); };
const SMALL_ORDER = unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
let NOT_A_POINT = testBytes("blind-relay test vectors: proof, not a point");
const decodes = (k: Uint8Array) => { try { ed25519.Point.fromBytes(k); return true; } catch { return false; } };
for (let i = 0; decodes(NOT_A_POINT); i++) NOT_A_POINT = testBytes(`blind-relay test vectors: proof, not a point ${i}`);
const relaid = (more: Partial<Ticket>) => packTicket({ ...fields, ...more });
const noKeys = concat(layout.subarray(0, layout.length - 65), u8(0));

const ticketCases: Record<string, unknown>[] = [];
async function ticketCase(name: string, ticket: string, want: string, plain?: Uint8Array) {
  const { status, ...answer } = await handlesRoute(JSON.stringify({ ticket }));
  same("error" in answer ? `${status} ${answer.error}` : `${status}`, want, `ticket '${name}'`);
  ticketCases.push({ name, ...(plain && { layoutHex: hex(plain) }), request: { ticket }, status, answer });
}
const sealed = async (name: string, plain: Uint8Array, want: string, by = CURRENT) => ticketCase(name, await sealTicket(plain, name, by), want, plain);
await ticketCase("good", good, "200", layout);
await sealed("good, for an app that may use both proofs, in development", relaid({ appId: BOTH, apnsEnv: "development" }), "200");
await sealed("good, with 20 keys", twenty, "200");
await sealed("good, under the previous seal secret", layout, "200", PREVIOUS);
await sealed("in its last second", relaid({ expiresAt: NOW }), "200");
await sealed("expired", relaid({ expiresAt: NOW - 1 }), "401 ticket_expired");
await ticketCase("changed: one bit of the ciphertext", change(good, 40, (b) => b ^ 1), "401 ticket_invalid");
await ticketCase("changed: the key ID", change(good, 1, () => PREVIOUS.id), "401 ticket_invalid");
await ticketCase("too new: seal version 2", change(good, 0, () => 2), "503 unavailable");
await sealed("too new: layout 2", concat(u8(2), layout.subarray(1)), "503 unavailable");
await ticketCase("seal version 0", change(good, 0, () => 0), "401 ticket_invalid");
await sealed("layout 0", concat(u8(0), layout.subarray(1)), "401 ticket_invalid");
await ticketCase("a handle", kit.H.A, "401 ticket_invalid");
await ticketCase("a ticket's layout, sealed as a challenge", await sealTicket(layout, "as a challenge", CURRENT, "challenge"), "401 ticket_invalid");
await sealed("a key ID the relay doesn't hold: the app asks for a new ticket", layout, "401 ticket_invalid", STRANGER);
await sealed("a retired key ID", layout, "401 ticket_invalid", RETIRED);
await sealed("no key", noKeys, "401 ticket_invalid");
await sealed("21 keys", relaid({ keys }), "401 ticket_invalid");
await sealed("a key one byte short", layout.slice(0, -1), "401 ticket_invalid");
await sealed("a byte too many", concat(layout, u8(0)), "401 ticket_invalid");
await sealed("an environment byte of 2", concat(layout.subarray(0, 5), u8(2), layout.subarray(6)), "401 ticket_invalid");
await ticketCase("not base64url", good + "=", "401 ticket_invalid");
await ticketCase("too short", b64url(unb64url(good).subarray(0, 29)), "401 ticket_invalid");
await sealed("an app that is no longer listed", relaid({ appId: GONE }), "403 app_not_allowed");
await sealed("an app that may use App Attest alone", relaid({ appId: IPHONE }), "403 app_not_allowed");
await sealed("expired, and for an app that isn't listed: the first check that fails", relaid({ appId: GONE, expiresAt: NOW - 1 }), "401 ticket_expired");
const nulls = async (name: string, list: Uint8Array[], want: boolean[]) => {
  await sealed(name, relaid({ keys: list }), "200");
  same((ticketCases.at(-1)!.answer as { handleLayoutsHex: unknown[] }).handleLayoutsHex.map((h) => h === null), want, `the nulls in '${name}'`);
};
await nulls("a sender's key of small order: null in its place, and the others get theirs", [keys[0], SMALL_ORDER, keys[1]], [false, true, false]);
await nulls("a sender's key that decodes to no point: the same", [NOT_A_POINT, keys[0]], [true, false]);
await nulls("no good key at all", [SMALL_ORDER], [true]);
{
  const request = { ticket: good, more: 1 }, { status, ...answer } = await handlesRoute(JSON.stringify(request));
  same(status, 200, "a field that nobody knows is ignored at handles");
  ticketCases.push({ name: "a field that nobody knows is ignored", request, status, answer });
}
const handlesRefusals: Record<string, unknown>[] = [];
for (const [name, body, want, make] of [
  ["not JSON", "x", "400 bad_request"], ["null", "null", "400 bad_request"], ["no ticket", "{}", "400 bad_request"], ["a ticket that is a number", `{"ticket":5}`, "400 bad_request"],
  ["over 4 KB", JSON.stringify({ ticket: "A".repeat(4096) }), "413 too_large", `{"ticket": 4,096 × "A"}`],
]) {
  const got = await handlesRoute(body!) as Refused;
  same(`${got.status} ${got.error}`, want, `handles '${name}'`);
  handlesRefusals.push({ name, ...(make ? { make } : { body }), ...got });
}
// A ticket is nothing at a push route.
await L.open(ring, "handle", unb64url(good)).then(() => must(false, "a ticket opened as a handle"), (e) => same(e.code, "does_not_open", "a ticket as a handle"));

// ---------- § 18.4: the count ----------

const countKey = async (secret: Uint8Array) => new Uint8Array(await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: utf8("blind-relay/count/v1"), info: utf8("ticket") }, await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]), 256));
async function countOf(token: Uint8Array, now: number, secret = CURRENT.secret) {
  const minute = Math.floor(now / 60) * 60;
  const key = await subtle.importKey("raw", await countKey(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return { count: hex(new Uint8Array(await subtle.sign("HMAC", key, concat(u32(minute), token)))), until: minute + 60 };
}
const minute = Math.floor(NOW / 60) * 60, own = await countOf(TOKEN, NOW);
same(await countOf(TOKEN, minute + 59), own, "one count for a whole minute");
must((await countOf(TOKEN, minute + 60)).count !== own.count, "another in the next minute");

// ---------- § 18.1 and § 18.3: `prove` and its push ----------

const JWT = L.providerToken(testBytes("blind-relay test vectors: APNs signing key"), "TESTKEY123", "ABCDE12345", L.windowIat(NOW));
function pushBody(ticket: string, alert: string) { return `{"aps":{"alert":${alert},"interruption-level":"passive","mutable-content":1},"proof":{"v":1,"nonce":"${b64url(NONCE)}","ticket":"${ticket}"}}`; }
type Store = number | "fails";
/** `finishes`: the host lets work go on after the answer. `label` stands for the ticket's random IV. */
async function proveRoute(body: string, store: Store, label: string, finishes = true) {
  const calls: Record<string, unknown>[] = [];
  const end = (status: number, error?: string, afterAnswer: unknown = null) => ({ storeCalls: calls, status, answer: error ? { error } : {}, afterAnswer });
  if (utf8(body).length > 4096) return end(413, "too_large");
  let r: any;
  try { r = JSON.parse(body); } catch { return end(400, "bad_request"); }
  const bytes = (s: unknown, n: number) => { try { return typeof s === "string" && unb64url(s).length === n; } catch { return false; } };
  if (typeof r?.appId !== "string" || typeof r.apnsToken !== "string" || !/^([0-9a-f]{2}){1,255}$/.test(r.apnsToken) || !["development", "production"].includes(r.apnsEnvironment)) return end(400, "bad_request");
  if (!Array.isArray(r.senderKeys) || r.senderKeys.length < 1 || r.senderKeys.length > 20 || new Set(r.senderKeys).size !== r.senderKeys.length || !r.senderKeys.every((k: unknown) => bytes(k, 32)) || !bytes(r.nonce, 16)) return end(400, "bad_request");
  if (!APP_IDS.includes(r.appId) || !mayPush(proofs, r.appId)) return end(403, "app_not_allowed");
  if (!finishes) return end(503, "unavailable");
  const token = unhex(r.apnsToken);
  calls.push({ call: "count", ...(await countOf(token, NOW)), gives: store });
  if (store === "fails") return end(503, "unavailable");
  if (store > 3) return end(200);
  const plain = packTicket({ expiresAt: NOW + 3600, apnsEnv: r.apnsEnvironment, appId: r.appId, token, keys: r.senderKeys.map(unb64url) });
  const ticket = await sealTicket(plain, label);
  return end(200, undefined, {
    ticketLayoutHex: hex(plain), ivHex: hex(iv(label)),
    url: `https://${L.APNS_HOST[r.apnsEnvironment as L.Env]}/3/device/${r.apnsToken}`,
    headers: { authorization: `bearer ${JWT}`, "apns-push-type": "alert", "apns-priority": "10", "apns-topic": r.appId.slice(r.appId.indexOf(".") + 1), "apns-expiration": "0", "apns-collapse-id": "blind-relay-proof", "content-type": "application/json" },
    body: pushBody(ticket, ALERT).replace(b64url(NONCE), r.nonce),
  });
}
const ask = (more: object = {}) => JSON.stringify({ appId: MAC, apnsToken: hex(TOKEN), apnsEnvironment: "production", senderKeys: keys.slice(0, 2).map(b64url), nonce: b64url(NONCE), ...more });
const proveCases: Record<string, unknown>[] = [];
async function prove(name: string, body: string, want: string, more: { store?: Store; sends?: boolean; apple?: object; make?: string; finishes?: boolean } = {}) {
  const got = await proveRoute(body, more.store ?? 1, `prove, ${name}`, more.finishes);
  same("error" in got.answer ? `${got.status} ${got.answer.error}` : `${got.status}`, want, `prove '${name}'`);
  same(got.afterAnswer !== null, more.sends ?? false, `whether '${name}' sends`);
  proveCases.push({ name, ...(more.make ? { make: more.make } : { body }), ...got, ...(more.apple && { appleAnswers: more.apple }) });
  return got;
}
const first = await prove("the first in a minute", ask(), "200", { sends: true });
await prove("the third", ask(), "200", { store: 3, sends: true });
const fourth = await prove("the fourth: the same answer, and nothing is sent", ask(), "200", { store: 4 });
same([first.status, first.answer], [fourth.status, fourth.answer], "an answer says nothing of the limit");
await prove("in development, with 20 keys, for an app that may use both proofs", ask({ appId: BOTH, apnsEnvironment: "development", senderKeys: keys.slice(0, 20).map(b64url) }), "200", { sends: true });
await prove("Apple says the token is dead: the same answer", ask(), "200", { sends: true, apple: { status: 410, reason: "Unregistered" } });
await prove("Apple can't be reached: the same answer, and no second try", ask(), "200", { sends: true, apple: { network: "the connection failed" } });
await prove("a sender's key that § 14 doesn't take: `handles` gives null for it, and `prove` says nothing", ask({ senderKeys: [b64url(SMALL_ORDER)] }), "200", { sends: true });
await prove("a field that nobody knows is ignored", ask({ more: 1 }), "200", { sends: true });
await prove("the store fails", ask(), "503 unavailable", { store: "fails" });
await prove("a host that can't let work go on after the answer", ask(), "503 unavailable", { finishes: false });
await prove("an app that may use App Attest alone", ask({ appId: IPHONE }), "403 app_not_allowed");
await prove("an app that isn't listed", ask({ appId: GONE }), "403 app_not_allowed");
await prove("an app that may not, and the store fails: the store isn't asked", ask({ appId: IPHONE }), "403 app_not_allowed", { store: "fails" });
await prove("a bad nonce, for an app that may not: the form comes first", ask({ appId: IPHONE, nonce: "" }), "400 bad_request");
for (const [name, more] of [
  ["no app ID", { appId: undefined }], ["a token in capitals", { apnsToken: hex(TOKEN).toUpperCase() }], ["an empty token", { apnsToken: "" }], ["a token of 256 bytes", { apnsToken: "ab".repeat(256) }], ["another environment", { apnsEnvironment: "sandbox" }],
  ["no senders' keys", { senderKeys: undefined }], ["an empty list of keys", { senderKeys: [] }], ["21 keys", { senderKeys: keys.map(b64url) }], ["a key twice", { senderKeys: [b64url(keys[0]), b64url(keys[0])] }], ["a key of 31 bytes", { senderKeys: [b64url(keys[0].slice(1))] }], ["a key with padding", { senderKeys: [b64url(keys[0]) + "="] }], ["a key with spare bits set", { senderKeys: [spareBits(b64url(keys[0]))] }], ["a key that is a number", { senderKeys: [5] }],
  ["no nonce", { nonce: undefined }], ["a nonce of 15 bytes", { nonce: b64url(NONCE.slice(1)) }], ["a nonce of 17 bytes", { nonce: b64url(concat(NONCE, u8(0))) }], ["a nonce with padding", { nonce: b64url(NONCE) + "==" }],
] as [string, object][]) await prove(name, ask(more), "400 bad_request");
await prove("not JSON", "x", "400 bad_request"); await prove("null", "null", "400 bad_request");
await prove("over 4 KB", ask({ more: "x".repeat(4096) }), "413 too_large", { make: "the first case's body with \"more\": 4,096 × \"x\"" });

// The ticket that the first case sends, given back.
const given = JSON.parse((first.afterAnswer as { body: string }).body).proof.ticket;
const back = await handlesRoute(JSON.stringify({ ticket: given }));
same(back.status, 200, "the ticket that prove sends is good at handles");

export const vector = {
  about: "A second proof of a token (PROTOCOL.md § 18), with Apple and the store stubbed. The relay's clock is `now`.",
  now: NOW, listedAppIds: APP_IDS, settings: ENV,
  ring: { current: { keyId: CURRENT.id, secretHex: hex(CURRENT.secret) }, previous: { keyId: PREVIOUS.id, secretHex: hex(PREVIOUS.secret) } }, retiredKeyIds: [RETIRED.id],
  ticket: {
    aes256KeyHex: hex(await L.sealKeyBytes(CURRENT.secret, "ticket")), aadHex: hex(L.sealAad("ticket", new Uint8Array([1, CURRENT.id]))),
    fields: { expiresAt: fields.expiresAt, apnsEnvironment: fields.apnsEnv, appId: MAC, apnsToken: hex(TOKEN), senderKeys: fields.keys.map(b64url) }, layoutHex: hex(layout), ivHex: hex(iv("good")), ticket: good,
  },
  count: { about: "§ 18.4. The minute in which `now` falls, and the next.", keyHex: hex(await countKey(CURRENT.secret)), apnsToken: hex(TOKEN), minute, ...own, next: await countOf(TOKEN, NOW + 60) },
  prove: { about: "`storeCalls`: what the relay asks the store, and what the store gives. `afterAnswer`: what goes to Apple once the answer is out, byte for byte, or null. The authorization is jwt.json's `token`.", cases: proveCases },
  handles: { about: "`handleLayoutsHex`: what each handle in the answer's `handles` opens to, in order, since a handle's IV is random. A `null` is a `null` there too.", cases: ticketCases, ofTheFirstProve: { request: { ticket: given }, ...back }, requestRefusals: handlesRefusals },
  settingsCases: { about: "§ 20, where VERSIONS is `1,2`. While it is `1`, the v2 routes answer `404 unknown_version` in place of a `503` of their own.", cases: settingsCases },
  attestRefused: { about: "§ 20: an app whose proof is `push` alone has no App Attest here. The settings are these, and each request is one that is good without them (v2.json).", settings: { APP_PROOFS: `${IPHONE}:push`, PROOF_ALERT: ALERT }, requests: v2.routes.mints.slice(0, 2).map(({ route, request }) => ({ route, request })), status: 403, error: "app_not_allowed" },
  notServed: { about: "An instance with VERSIONS `1,2` where no app may use this proof.", settings: {}, routes: ["/v2/prove", "/v2/handles"], status: 404, error: "not_found" },
};
