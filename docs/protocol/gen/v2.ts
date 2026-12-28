// The vectors of the v2 route (PROTOCOL.md § 14 to § 20), which make-vectors.ts writes to ../vectors/v2.json and checks.
// Here too, every key, secret, IV and token is the first bytes of SHA-256 of a label, made for these vectors alone.

import { createHash } from "node:crypto";
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import * as L from "./lib.ts";

const { b64url, hex, unhex, testBytes, utf8, concat, u8, unb64url } = L;
const subtle = globalThis.crypto.subtle;
/** How many of the self-checks below failed. */
export let failures = 0;
const must = (ok: unknown, what: string) => { if (!ok) { failures++; console.error(`FAIL ${what}`); } };
const same = (a: unknown, b: unknown, what: string) => must(JSON.stringify(a) === JSON.stringify(b), `${what}\n  got  ${JSON.stringify(a)}\n  want ${JSON.stringify(b)}`);

const NOW = 1796151700;
const APP_ID = "ABCDE12345.com.example.pushapp", OTHER_APP_ID = "ZYXWV98765.com.example.other", BUNDLE = "com.example.pushapp";
const secretOf = (id: number, more = "") => ({ id, secret: testBytes(`blind-relay test vectors: seal secret, key ID ${id}${more}`) });
const CURRENT = secretOf(2), STRANGER = secretOf(3, ", not in the ring"), RETIRED = secretOf(4, ", retired");
const ring: L.Keyring = new Map([[CURRENT.id, CURRENT.secret]]);
const LIFE = 60 * 86400;
const iv = (label: string) => testBytes(`blind-relay test vectors: IV, v2, ${label}`, 12);
const token = (label: string) => testBytes(`blind-relay test vectors: APNs token, ${label}`);
const signer = (label: string) => { const seed = testBytes(`blind-relay test vectors: sender signing key, ${label}`); return { seed, pub: ed25519.getPublicKey(seed) }; };

// ---------- § 14.2: the handle, layouts 1 and 2 ----------

export type Handle = L.Handle & { key: Uint8Array | null };
export const packHandle2 = (h: Handle) => { const one = L.packHandle(h); return h.key ? concat(u8(2), one.subarray(1), h.key) : one; };
function unpackHandle(p: Uint8Array): Handle {
  if (p[0] === 1) return { ...L.unpackHandle(p), key: null };
  if (p[0] > 2) throw new L.LayoutError("newer handle", true);
  if (p[0] !== 2 || p.length < 40) throw new L.LayoutError("bad handle");
  return { ...L.unpackHandle(concat(u8(1), p.subarray(1, p.length - 32))), key: p.slice(p.length - 32) };
}
const sealHandle = async (h: Handle, label: string, by = CURRENT, layout = packHandle2(h)) => b64url(await L.seal(by.secret, by.id, "handle", layout, iv(label)));
type Err = "handle_dead" | "try_again" | "signature" | "not_allowed" | "bad_notification";
export async function openHandle(s: string): Promise<Handle | Err> {
  let sealed: Uint8Array;
  try { sealed = unb64url(s); } catch { return "handle_dead"; }
  try {
    const h = unpackHandle((await L.open(ring, "handle", sealed, [RETIRED.id])).plaintext);
    return NOW > h.expiresAt || h.appId !== APP_ID ? "handle_dead" : h;
  } catch (e) {
    if (e instanceof L.SealError) return e.code === "newer_version" || e.code === "unknown_key" ? "try_again" : "handle_dead";
    if (e instanceof L.LayoutError) return e.newer ? "try_again" : "handle_dead";
    throw e;
  }
}

// ---------- § 14: client data v2 ----------

const isPoint = (k: Uint8Array) => { try { ed25519.Point.fromBytes(k); return true; } catch { return false; } };
/** § 14: a point as RFC 8032 decodes it, and none of the eight of small order, for which anyone can sign. */
export const isSenderKey = (k: Uint8Array) => isPoint(k) && !ed25519.Point.fromBytes(k).isSmallOrder();
/** The fields that v2 adds or changes; the challenge itself is challenge.json's to check. */
function checkClientData(s: string): "ok" | "bad_request" {
  if (utf8(s).length > 2048) return "bad_request";
  let d: any;
  try { d = JSON.parse(s); } catch { return "bad_request"; }
  if (typeof d !== "object" || d === null || Array.isArray(d) || d.v !== 2 || typeof d.challenge !== "string") return "bad_request";
  if (typeof d.apnsToken !== "string" || !/^([0-9a-f]{2}){1,255}$/.test(d.apnsToken) || !["development", "production"].includes(d.apnsEnvironment)) return "bad_request";
  if (!Array.isArray(d.senderKeys) || d.senderKeys.length < 1 || d.senderKeys.length > 20 || new Set(d.senderKeys).size !== d.senderKeys.length) return "bad_request";
  for (const k of d.senderKeys) {
    if (typeof k !== "string") return "bad_request";
    try { const b = unb64url(k); if (b.length !== 32) return "bad_request"; } catch { return "bad_request"; }
  }
  return "ok";
}

// ---------- § 15: the push ----------

export type Settings = { PUSH_TYPES: string; SEALED_ONLY: boolean; OUTER_ALERT: string | null; sendBudget: number; maxOpen: number };
export type Note = { handle: string; headers: Record<string, string>; payload: string; signature?: string | null };
export type Request = { notifications: Note[]; onePerDevice?: boolean | null };
export type Apple = { status: number; reason?: string };
const HEADERS = ["apns-collapse-id", "apns-expiration", "apns-id", "apns-priority", "apns-push-type", "apns-topic"];

const signingInput = (at: number | string, n: Note) =>
  `blind-relay/push/v2\n${at}\n${n.handle}\n${Object.keys(n.headers).sort().map((k) => `${k}:${n.headers[k]}\n`).join("")}\n${n.payload}`;
const sign = (n: Note, seed: Uint8Array, at: number | string = NOW): Note => ({ ...n, signature: `${at}.${b64url(ed25519.sign(utf8(signingInput(at, n)), seed))}` });

/** § 15.1: what refuses a request whole. */
function checkRequest(body: string): { status: number; error: string } | null {
  const bad = { status: 400, error: "bad_request" };
  if (utf8(body).length > 1024 * 1024) return { status: 413, error: "too_large" };
  let r: any;
  try { r = JSON.parse(body); } catch { return bad; }
  if (typeof r !== "object" || r === null || !Array.isArray(r.notifications) || !r.notifications.length) return bad;
  if (r.notifications.length > 100) return { status: 413, error: "too_many" };
  if (typeof (r.onePerDevice ?? false) !== "boolean") return bad;
  for (const n of r.notifications) {
    if (typeof n !== "object" || n === null || typeof n.handle !== "string" || typeof n.payload !== "string" || typeof (n.signature ?? "") !== "string") return bad;
    if (typeof n.headers !== "object" || n.headers === null || Array.isArray(n.headers) || Object.values(n.headers).some((v) => typeof v !== "string")) return bad;
    if (r.onePerDevice && n.headers["apns-push-type"] !== "background") return bad;
  }
  return null;
}
function formOf(n: Note): Err | null {
  const { headers: h, payload } = n;
  if (Object.keys(h).some((k) => !HEADERS.includes(k)) || Object.values(h).some((v) => !/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(v)) || !h["apns-push-type"]) return "bad_notification";
  if (!payload || !(payload as any).isWellFormed() || utf8(payload).length > 5120) return "bad_notification";
  try { const p = JSON.parse(payload); if (typeof p !== "object" || p === null || Array.isArray(p)) return "bad_notification"; } catch { return "bad_notification"; }
  return null;
}
/** By WebCrypto, whose rule is § 15.2's: noble takes some signatures that it refuses. */
async function signatureOf(n: Note, key: Uint8Array): Promise<Err | null> {
  const m = /^(0|[1-9]\d{0,11})\.([\w-]{86})$/.exec(n.signature ?? "");
  if (!m || Math.abs(NOW - Number(m[1])) > 300) return "signature";
  try { return (await subtle.verify("Ed25519", await subtle.importKey("raw", key, "Ed25519", false, ["verify"]), unb64url(m[2]), utf8(signingInput(m[1], n)))) ? null : "signature"; } catch { return "signature"; }
}
/** After the signature, or a stolen handle would tell which app it is for. */
function topicOf(n: Note): Err | null {
  const topic = n.headers["apns-topic"];
  return topic === undefined || topic === BUNDLE || topic.startsWith(`${BUNDLE}.`) ? null : "bad_notification";
}
function sealedForm(s: unknown): boolean {
  if (typeof s !== "string") return false;
  try { const b = unb64url(s); return b.length >= 50 && b[0] >= 1 && b[0] <= 0x1f; } catch { return false; }
}
/** § 15.1: nothing in a checked payload that another JSON parser might read otherwise. */
const plain = (v: unknown): boolean =>
  typeof v === "string" ? (v as any).isWellFormed() : typeof v !== "object" || v === null || Object.entries(v).every(([k, x]) => (k as any).isWellFormed() && !k.includes("\0") && plain(x));
function allowedOf(n: Note, h: Handle, s: Settings): Err | null {
  const type = n.headers["apns-push-type"], types = s.PUSH_TYPES.split(",");
  if (!types.includes("*") && !types.includes(type)) return "not_allowed";
  if (!h.key && type !== "background") return "not_allowed";
  if (type === "background" && (n.headers["apns-topic"] ?? BUNDLE) !== BUNDLE) return "not_allowed";
  if (type !== "background" && !s.SEALED_ONLY) return null;
  const p = JSON.parse(n.payload);
  if (JSON.stringify(p) !== n.payload || !plain(p)) return "not_allowed";
  if (type === "background" && JSON.stringify(p.aps) !== `{"content-available":1}`) return "not_allowed";
  if (!s.SEALED_ONLY) return null;
  if (Object.keys(p).some((k) => k !== "aps" && k !== "sealed") || ("sealed" in p && !sealedForm(p.sealed))) return "not_allowed";
  if (type === "background") return null;
  if (typeof p.aps !== "object" || p.aps === null || Object.keys(p.aps).some((k) => !["alert", "mutable-content", "sound"].includes(k))) return "not_allowed";
  if (JSON.stringify(p.aps.alert) !== s.OUTER_ALERT || ("mutable-content" in p.aps && p.aps["mutable-content"] !== 1) || ("sound" in p.aps && p.aps.sound !== "default")) return "not_allowed";
  return null;
}
/** § 15.3: the seconds until this one is sent again; undefined: it isn't. */
const waitFor = ({ status, reason }: Apple): number | undefined =>
  status === 200 || status === 410 || status === 413 || (status === 400 && reason !== "IdleTimeout") ? undefined : status === 429 && reason === "TooManyRequests" ? 1200 : 60;

/** § 21.3: looks up the handles that opened, all at once. Gives back those that were ended, or null when the store fails. */
export type LookUp = (handles: string[]) => Set<string> | null;
export async function relay(r: Request, s: Settings, stub: Record<string, Apple>, lookUp: LookUp = () => new Set()) {
  const opened = await Promise.all(r.notifications.slice(0, s.maxOpen).map((n) => openHandle(n.handle)));
  const live = r.notifications.filter((_, i) => typeof opened[i] === "object").map((n) => n.handle);
  const ended = live.length ? lookUp(live) : new Set<string>();
  const results: Record<string, unknown>[] = [], apple: Record<string, unknown>[] = [], first = new Map<string, number>();
  let passed = 0;
  const no = (error: Err, retryAfter = 0) => results.push({ error, ...(error === "try_again" && { retryAfter }) });
  for (const [i, n] of r.notifications.entries()) {
    if (i >= s.maxOpen) { no("try_again"); continue; }
    const h = opened[i];
    if (typeof h === "string") { no(h, 60); continue; }
    if (!ended) { no("try_again", 60); continue; }
    if (ended.has(n.handle)) { no("handle_dead"); continue; }
    const why = formOf(n) ?? (h.key && (await signatureOf(n, h.key))) ?? topicOf(n) ?? allowedOf(n, h, s);
    if (why) { no(why); continue; }
    if (++passed > s.sendBudget) { no("try_again"); continue; }
    const device = `${h.apnsEnv}/${hex(h.token)}`, stands = r.onePerDevice ? first.get(device) : undefined;
    if (stands !== undefined) { results.push(results[stands]); continue; }
    first.set(device, i);
    const a = stub[hex(h.token)] ?? { status: 200 }, wait = waitFor(a);
    apple.push({ notification: i, url: `https://${L.APNS_HOST[h.apnsEnv]}/3/device/${hex(h.token)}`, headers: { ...n.headers, "apns-topic": n.headers["apns-topic"] ?? BUNDLE }, body: n.payload, appleAnswers: a });
    results.push({ status: a.status, ...(!r.onePerDevice && { "apns-id": "<Apple's>" }), ...(a.reason && { reason: a.reason }), ...(wait !== undefined && { retryAfter: wait }) });
  }
  return { apple, answer: { results } };
}

// ---------- § 17: the sealed payload (HPKE Auth mode, with a fixed ephemeral key) ----------

const INFO = "blind-relay/sealed/v1";
const hmac = async (k: Uint8Array, d: Uint8Array) => new Uint8Array(await subtle.sign("HMAC", await subtle.importKey("raw", k.length ? k : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]), d));
const extract = (id: Uint8Array, salt: Uint8Array, label: string, ikm: Uint8Array) => hmac(salt, concat(utf8("HPKE-v1"), id, utf8(label), ikm));
const expand = async (id: Uint8Array, prk: Uint8Array, label: string, info: Uint8Array, n: number) => (await hmac(prk, concat(L.u16(n), utf8("HPKE-v1"), id, utf8(label), info, u8(1)))).slice(0, n);
async function schedule(dh: Uint8Array, enc: Uint8Array, to: Uint8Array, from: Uint8Array) {
  const kem = concat(utf8("KEM"), L.u16(0x20)), id = concat(utf8("HPKE"), L.u16(0x20), L.u16(1), L.u16(2)), none = new Uint8Array();
  const shared = await expand(kem, await extract(kem, none, "eae_prk", dh), "shared_secret", concat(enc, to, from), 32);
  const ctx = concat(u8(2), await extract(id, none, "psk_id_hash", none), await extract(id, none, "info_hash", utf8(INFO)));
  const secret = await extract(id, shared, "secret", none);
  return { key: await expand(id, secret, "key", ctx, 32), nonce: await expand(id, secret, "base_nonce", ctx, 12) };
}
const aes = (k: Uint8Array, use: KeyUsage) => subtle.importKey("raw", k, "AES-GCM", false, [use]);
async function sealWords(words: string, to: Uint8Array, from: Uint8Array, eph: Uint8Array): Promise<Uint8Array> {
  const enc = x25519.getPublicKey(eph);
  const { key, nonce } = await schedule(concat(x25519.getSharedSecret(eph, to), x25519.getSharedSecret(from, to)), enc, to, x25519.getPublicKey(from));
  return concat(u8(1), enc, new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: u8(1) }, await aes(key, "encrypt"), utf8(words))));
}
async function openWords(b: Uint8Array, app: Uint8Array, from: Uint8Array): Promise<string | null> {
  if (b[0] !== 1) return null;
  const enc = b.slice(1, 33);
  const { key, nonce } = await schedule(concat(x25519.getSharedSecret(app, enc), x25519.getSharedSecret(app, from)), enc, x25519.getPublicKey(app), from);
  try { return new TextDecoder().decode(await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: u8(1) }, await aes(key, "decrypt"), b.slice(33))); } catch { return null; }
}
const padded = (json: string) => json + " ".repeat((256 - (utf8(json).length % 256)) % 256);

const appKey = testBytes("blind-relay test vectors: app sealing key"), senderSeal = testBytes("blind-relay test vectors: sender sealing key"), otherSeal = testBytes("blind-relay test vectors: another sender's sealing key");
const eph = testBytes("blind-relay test vectors: ephemeral key, v2");
const inner = padded(JSON.stringify({ id: b64url(testBytes("blind-relay test vectors: message id", 16)), at: NOW, aps: { alert: { title: "Åsa · 😀", body: "The words." }, badge: 3, sound: "default", "thread-id": "t1" } }));
const sealedBytes = await sealWords(inner, x25519.getPublicKey(appKey), senderSeal, eph), SEALED = b64url(sealedBytes);
const flipped = sealedBytes.slice(); flipped[40] ^= 1;
const versioned = concat(u8(2), sealedBytes.subarray(1));
must((await openWords(sealedBytes, appKey, x25519.getPublicKey(senderSeal))) === inner, "the words open");
must((await openWords(sealedBytes, appKey, x25519.getPublicKey(otherSeal))) === null, "another sender's key is refused");
must((await openWords(sealedBytes, otherSeal, x25519.getPublicKey(senderSeal))) === null, "another app's key is refused");
must((await openWords(flipped, appKey, x25519.getPublicKey(senderSeal))) === null, "a changed byte is refused");
must((await openWords(versioned, appKey, x25519.getPublicKey(senderSeal))) === null, "another version byte is refused");
const biggest = b64url(await sealWords("x".repeat(2816), x25519.getPublicKey(appKey), senderSeal, eph));
must(biggest.length === 3820, `2,816 bytes make ${biggest.length} characters`);

// ---------- the handles of the vectors ----------

const K = { A: signer("A"), A2: signer("A, a second sign-in"), B: signer("B") };
const base = { expiresAt: NOW + LIFE, apnsEnv: "production" as const, appId: APP_ID };
const fields = { A: { ...base, token: token("v2 phone A"), key: K.A.pub }, A2: { ...base, token: token("v2 phone A"), key: K.A2.pub }, B: { ...base, apnsEnv: "development" as const, token: token("v2 phone B"), key: K.B.pub }, old: { ...base, token: token("v2 phone C"), key: null } } satisfies Record<string, Handle>;
const H = { A: await sealHandle(fields.A, "A"), A2: await sealHandle(fields.A2, "A2"), B: await sealHandle(fields.B, "B"), old: await sealHandle(fields.old, "old") };
const layoutA = packHandle2(fields.A);
same(hex((await openHandle(H.A) as Handle).key!), hex(K.A.pub), "a keyed handle opens with its key");
same((await openHandle(H.old) as Handle).key, null, "a keyless handle opens with none");

const handleCases: Record<string, unknown>[] = [];
async function handleCase(name: string, handle: string, want: string) {
  const got = await openHandle(handle);
  same(typeof got === "string" ? got : "opens", want, `handle '${name}'`);
  handleCases.push({ name, handle, expect: want });
}
await handleCase("keyed", H.A, "opens");
await handleCase("keyless, layout 1", H.old, "opens");
await handleCase("in its last second", await sealHandle({ ...fields.A, expiresAt: NOW }, "last second"), "opens");
await handleCase("expired", await sealHandle({ ...fields.A, expiresAt: NOW - 1 }, "expired"), "handle_dead");
await handleCase("an app that isn't listed", await sealHandle({ ...fields.A, appId: OTHER_APP_ID }, "unlisted"), "handle_dead");
await handleCase("a key ID the relay doesn't hold", await sealHandle(fields.A, "stranger", STRANGER), "try_again");
await handleCase("a retired key ID", await sealHandle(fields.A, "retired", RETIRED), "handle_dead");
await handleCase("layout 3", await sealHandle(fields.A, "layout 3", CURRENT, concat(u8(3), layoutA.subarray(1))), "try_again");
await handleCase("layout 2, a key one byte short", await sealHandle(fields.A, "short key", CURRENT, layoutA.slice(0, -1)), "handle_dead");
await handleCase("layout 2, a byte too many", await sealHandle(fields.A, "long key", CURRENT, concat(layoutA, u8(0))), "handle_dead");
await handleCase("layout 2 with no key", await sealHandle(fields.old, "no key", CURRENT, concat(u8(2), L.packHandle(fields.old).subarray(1))), "handle_dead");
await handleCase("not base64url", H.A + "=", "handle_dead");

// ---------- client data ----------

const cd = (more: object = {}) => JSON.stringify({ v: 2, challenge: "<a challenge in date>", apnsToken: hex(token("v2 phone A")), apnsEnvironment: "production", senderKeys: [b64url(K.A.pub), b64url(K.A2.pub)], ...more });
const twenty = Array.from({ length: 21 }, (_, i) => b64url(signer(`made up ${i}`).pub));
let notPoint = testBytes("blind-relay test vectors: not a point"); for (let i = 0; isPoint(notPoint); i++) notPoint = testBytes(`blind-relay test vectors: not a point ${i}`);
const NEUTRAL = concat(u8(1), new Uint8Array(31)), ORDER_8 = unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");
must(isPoint(NEUTRAL) && isPoint(ORDER_8), "a point of small order is a point of the curve");
/** The same 32 bytes to a decoder that is too kind: the last character's two spare bits are set. */
export const spareBits = (s: string) => { const abc = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"; return s.slice(0, -1) + abc[abc.indexOf(s.at(-1)!) | 3]; };
const clientCases = ([
  ["two keys", cd(), "ok"], ["20 keys", cd({ senderKeys: twenty.slice(0, 20) }), "ok"],
  ["v is 1", cd({ v: 1 }), "bad_request"], ["no senderKeys", cd({ senderKeys: undefined, handles: 20 }), "bad_request"], ["none", cd({ senderKeys: [] }), "bad_request"],
  ["21 keys", cd({ senderKeys: twenty }), "bad_request"], ["a repeated key", cd({ senderKeys: [twenty[0], twenty[1], twenty[0]] }), "bad_request"],
  ["a key of 31 bytes", cd({ senderKeys: [b64url(K.A.pub.slice(1))] }), "bad_request"], ["a key that isn't a point: `null` in its place", cd({ senderKeys: [b64url(notPoint)] }), "ok"],
  ["a key of small order, the neutral point: `null`", cd({ senderKeys: [b64url(NEUTRAL)] }), "ok"], ["a key of small order, order 8: `null`", cd({ senderKeys: [b64url(ORDER_8)] }), "ok"],
  ["the neutral point, not in its one form (y is p + 1): `null`", cd({ senderKeys: [b64url(unhex("ee" + "ff".repeat(30) + "7f"))] }), "ok"],
  ["a key with padding", cd({ senderKeys: [b64url(K.A.pub) + "="] }), "bad_request"], ["a key with spare bits set", cd({ senderKeys: [spareBits(b64url(K.A.pub))] }), "bad_request"], ["a key that is a number", cd({ senderKeys: [5] }), "bad_request"],
] as [string, string, string][]).map(([name, clientData, expect]) => { same(checkClientData(clientData), expect, `client data '${name}'`); return { name, clientData, expect }; });

// ---------- attest and mint at v2 ----------

// The App Attest key and the assertions are a stand-in's: attested-key.json's key, and signatures with RFC 6979's nonce.
const attestScalar = testBytes("blind-relay test vectors: App Attest key (stand-in)"), attestPoint = L.p256PublicKey(attestScalar);
const keyLayout = (expiresAt: number) => L.packAttestedKey({ expiresAt, attestEnv: "production", category: 4, appId: APP_ID, publicKey: attestPoint });
const YEAR = 365 * 86400;
const attestedKey = async (from: string, expiresAt: number) => b64url(await L.seal(CURRENT.secret, CURRENT.id, "attested-key", keyLayout(expiresAt), iv(`attested key, ${from}`)));
const challenge = b64url(await L.seal(CURRENT.secret, CURRENT.id, "challenge", L.packChallenge(NOW + 120, testBytes("blind-relay test vectors: challenge nonce, v2", 16)), iv("challenge")));
const cd2 = JSON.stringify({ v: 2, challenge, apnsToken: hex(token("v2 phone A")), apnsEnvironment: "production", senderKeys: twenty.slice(0, 20) });
const cd1 = JSON.stringify({ v: 1, challenge, apnsToken: hex(token("v2 phone A")), apnsEnvironment: "production", handles: 2 });
/** CBOR {signature, authenticatorData}, as generateAssertion gives it (§ 6.5). */
function assertion(clientData: string): string {
  const data = concat(L.sha256(utf8(APP_ID)), u8(0x40), L.u32(1)), nonce = L.sha256(concat(data, L.sha256(utf8(clientData))));
  const der = p256.sign(nonce, attestScalar, { prehash: true, lowS: false, format: "der" });
  must(p256.verify(der, nonce, attestPoint, { prehash: true, lowS: false, format: "der" }), "an assertion verifies");
  const bytes = (b: Uint8Array) => concat(u8(0x58), u8(b.length), b), text = (t: string) => concat(u8(0x60 + t.length), utf8(t));
  return b64url(concat(u8(0xa2), text("signature"), bytes(der), text("authenticatorData"), bytes(data)));
}
/** What a mint at `version` seals: a handle for each sender key in order at v2 (`null` for one that isn't good), `handles` keyless ones at v1. Null: `400`. */
function handleLayouts(version: number, clientData: string): (string | null)[] | null {
  const d = JSON.parse(clientData);
  if (d.v !== version || (version === 2 && checkClientData(clientData) !== "ok")) return null;
  const keys: (Uint8Array | null)[] = version === 2 ? d.senderKeys.map(unb64url) : Array(d.handles).fill(null);
  return keys.map((key) => key && !isSenderKey(key) ? null : hex(packHandle2({ expiresAt: NOW + LIFE, apnsEnv: d.apnsEnvironment, appId: APP_ID, token: unhex(d.apnsToken), key })));
}
const mintCases: Record<string, unknown>[] = [];
async function mint(name: string, version: number, from: string, keyExpiresAt: number, clientData: string, want: "ok" | "bad_request") {
  const layouts = handleLayouts(version, clientData);
  same(layouts ? "ok" : "bad_request", want, `mint '${name}'`);
  mintCases.push({ name, route: `/v${version}/mint`, request: { attestedKey: await attestedKey(from, keyExpiresAt), assertion: assertion(clientData), clientData }, status: layouts ? 200 : 400, ...(layouts ? { handleLayoutsHex: layouts } : { error: want }) });
}
// A key that a v1 attest sealed a day ago, and the one that a v2 mint sealed again just now.
await mint("at v2, by an attested key from v1", 2, "from v1", NOW - 86400 + YEAR, cd2, "ok");
await mint("at v1, by an attested key from v2", 1, "from v2", NOW + YEAR, cd1, "ok");
const mixed = JSON.stringify({ ...JSON.parse(cd2), senderKeys: [twenty[0], b64url(ORDER_8), twenty[1], b64url(notPoint)] });
same(handleLayouts(2, mixed)?.map((h) => h === null), [false, true, false, true], "a mint's nulls");
await mint("at v2, with a key of small order and one that is no point: `null` for each, and the others get theirs", 2, "from v1", NOW - 86400 + YEAR, mixed, "ok");
await mint("client data v1 at v2", 2, "from v1", NOW - 86400 + YEAR, cd1, "bad_request");
await mint("client data v2 at v1", 1, "from v2", NOW + YEAR, cd2, "bad_request");
const routes = {
  about: "`attest` and `mint` at v2 (§ 14). An answer's handles and attested key carry random IVs, so each is given as the layout it opens to: `handleLayoutsHex` in the answer's order, which is `senderKeys`' at v2, with a `null` where the answer has one, and `attestedKeyLayoutHex`, the same at both versions.",
  attestPrivateHex: hex(attestScalar), attestPublicHex: hex(attestPoint), challenge, attestedKeyLayoutHex: hex(keyLayout(NOW + YEAR)),
  attest: { about: "The attestation over it is Apple's to make, so it isn't here (§ 12).", route: "/v2/attest", clientData: cd2, clientDataHashHex: hex(L.sha256(utf8(cd2))), handleLayoutsHex: handleLayouts(2, cd2) },
  mints: mintCases,
};

// ---------- pushes ----------

const OUTER = `{"title":"Example","body":"New message"}`;
const open: Settings = { PUSH_TYPES: "*", SEALED_ONLY: false, OUTER_ALERT: null, sendBudget: 100, maxOpen: 100 };
const strict: Settings = { ...open, PUSH_TYPES: "background,alert", SEALED_ONLY: true, OUTER_ALERT: OUTER };
const alert = { "apns-push-type": "alert", "apns-priority": "10" }, quiet = { "apns-push-type": "background", "apns-priority": "5" };
const shown = `{"aps":{"alert":${OUTER},"mutable-content":1,"sound":"default"},"sealed":"${SEALED}"}`, silent = `{"aps":{"content-available":1},"sealed":"${SEALED}"}`;
const byA = (payload: string, headers: Record<string, string> = alert, at: number | string = NOW) => sign({ handle: H.A, headers, payload }, K.A.seed, at);
const byA2 = (payload: string, headers: Record<string, string> = quiet) => sign({ handle: H.A2, headers, payload }, K.A2.seed);
const byB = (payload: string, headers: Record<string, string> = alert) => sign({ handle: H.B, headers, payload }, K.B.seed);
const byOld = (payload: string, headers: Record<string, string> = quiet): Note => ({ handle: H.old, headers, payload });

const pushCases: Record<string, unknown>[] = [];
type Want = Err | number;
async function push(name: string, about: string, settings: Settings, list: [name: string, note: Note, want: Want, retryAfter?: number][], more: { onePerDevice?: boolean | null; stub?: Record<string, Apple>; sent?: number[] } = {}) {
  const request: Request = { notifications: list.map(([, n]) => n), ...(more.onePerDevice !== undefined && { onePerDevice: more.onePerDevice }) };
  must(checkRequest(JSON.stringify(request)) === null, `'${name}' has the right shape`);
  const { apple, answer } = await relay(request, settings, more.stub ?? {});
  same(answer.results.map((r) => r.error ?? r.status), list.map(([, , w]) => w), `push '${name}'`);
  same(answer.results.map((r) => r.retryAfter), list.map(([, , , w]) => w), `retryAfter in '${name}'`);
  if (more.sent) same(apple.map((a) => a.notification), more.sent, `what '${name}' sends`);
  pushCases.push({ name, about, settings, request, notes: list.map(([n]) => n), ...(more.stub && { appleStub: more.stub }), appleRequests: apple, response: answer });
}
const tok = (h: Handle) => hex(h.token);
const [first, last] = [`"aps":{"alert":"mine"}`, `"aps":{"content-available":1}`];

await push("passed on as given", "`appleRequests` leaves out the provider token and the content type (v1 § 8.4). A body is the payload's exact bytes.", open, [
  ["an alert, sealed", byA(shown, { ...alert, "apns-collapse-id": "c1", "apns-expiration": "0", "apns-id": "123e4567-e89b-12d3-a456-4266554400a0" }), 200],
  ["the same device again: both are sent", byA(shown), 200],
  ["another device, in development", byB(shown), 200],
  ["plain words: this instance takes them", byA(`{"aps":{"alert":"Plain"}}`), 200],
  ["odd but valid JSON: these bytes go to Apple", byA(`{ "aps" : {"alert":"\\u0041", "badge": 1.0} }`), 200],
  ["a push type with a topic of its own", byA(`{"aps":{"event":"update","content-state":{},"timestamp":1}}`, { "apns-push-type": "liveactivity", "apns-topic": `${BUNDLE}.push-type.liveactivity` }), 200],
  ["a push type the relay has never heard of", byA(`{"aps":{}}`, { "apns-push-type": "next-year" }), 200],
  ["a keyless handle, background", byOld(silent), 200],
], { sent: [0, 1, 2, 3, 4, 5, 6, 7] });

// Two signatures by A's own key that § 15.2's rule refuses and other rules may take.
const honest = byA(shown), honestSig = unb64url(honest.signature!.split(".")[1]), order = ed25519.Point.Fn.ORDER;
const number = (b: Uint8Array) => BigInt("0x" + hex(b.slice().reverse())), bytes32 = (n: bigint) => unhex(n.toString(16).padStart(64, "0")).reverse();
const sPlusL = concat(honestSig.subarray(0, 32), bytes32(number(honestSig.subarray(32)) + order));
const mixedR = (() => {
  const { prefix, scalar } = ed25519.utils.getExtendedPublicKey(K.A.seed), words = utf8(signingInput(NOW, honest));
  const sha512 = (...parts: Uint8Array[]) => number(new Uint8Array(createHash("sha512").update(concat(...parts)).digest())) % order;
  const r = sha512(prefix, words), R = ed25519.Point.BASE.multiply(r).add(ed25519.Point.fromBytes(ORDER_8)).toBytes();
  return concat(R, bytes32((r + sha512(R, K.A.pub, words) * scalar) % order));
})();
must(ed25519.verify(mixedR, utf8(signingInput(NOW, honest)), K.A.pub), "a rule with the cofactor takes the R with a part of order 8");

await push("signatures", "Each is of the handle A but the last three. The window is 300 seconds either way.", open, [
  ["none", { ...byA(shown), signature: undefined }, "signature"],
  ["by another key", sign({ handle: H.A, headers: alert, payload: shown }, K.B.seed), "signature"],
  ["for another payload", { ...byA(shown), payload: shown + " " }, "signature"],
  ["for other headers", { ...byA(shown), headers: { ...alert, "apns-priority": "5" } }, "signature"],
  ["for another handle of the same device", { ...byA(shown), handle: H.A2 }, "signature"],
  ["300 seconds behind", byA(shown, alert, NOW - 300), 200], ["301 seconds behind", byA(shown, alert, NOW - 301), "signature"],
  ["300 seconds ahead", byA(shown, alert, NOW + 300), 200], ["301 seconds ahead", byA(shown, alert, NOW + 301), "signature"],
  ["a time changed after signing", { ...byA(shown), signature: byA(shown).signature!.replace(String(NOW), String(NOW + 1)) }, "signature"],
  ["not of the form", { ...byA(shown), signature: "abc" }, "signature"],
  ["the seconds with a leading zero, signed as given", byA(shown, alert, `0${NOW}`), "signature"],
  ["S plus the group order", { ...honest, signature: `${NOW}.${b64url(sPlusL)}` }, "signature"], ["R with a part of order 8", { ...honest, signature: `${NOW}.${b64url(mixedR)}` }, "signature"],
  ["null", { ...honest, signature: null }, "signature"],
  ["a keyless handle needs none", byOld(silent), 200],
  ["one on a keyless handle isn't looked at", { ...byOld(silent), signature: "abc" }, 200], ["null on a keyless handle", { ...byOld(silent), signature: null }, 200],
], { sent: [5, 7, 15, 16, 17] });

const unsigned = (n: Note): Note => ({ ...n, signature: "abc" });
await push("the order of the checks", "Two faults in one notification. The first check that fails gives the answer.", { ...open, PUSH_TYPES: "background" }, [
  ["the form before the signature", unsigned(byA("{")), "bad_notification"], ["the signature before the topic", unsigned(byA(silent, { ...quiet, "apns-topic": "com.example.other" })), "signature"],
  ["the signature before what is allowed", unsigned(byA(shown)), "signature"], ["the topic before what is allowed", byA(shown, { ...alert, "apns-topic": "com.example.other" }), "bad_notification"],
  ["the handle before the form", { ...byA("{"), handle: H.A + "=" }, "handle_dead"],
], { sent: [] });

await push("what a background push may hold", "Any handle, on any instance.", { ...open, PUSH_TYPES: "background" }, [
  ["content-available alone", byOld(silent), 200], ["with fields of the app's own", byOld(`{"aps":{"content-available":1},"v":1,"blob":"AA"}`), 200],
  ["an alert in it", byOld(`{"aps":{"content-available":1,"alert":"mine"}}`), "not_allowed"], ["a sound", byOld(`{"aps":{"content-available":1,"sound":"default"}}`), "not_allowed"], ["a badge", byOld(`{"aps":{"content-available":1,"badge":1}}`), "not_allowed"],
  ["a keyed handle is held to the same", byA(`{"aps":{"content-available":1,"alert":"mine"}}`, quiet), "not_allowed"],
  ["no aps", byOld(`{"sealed":"${SEALED}"}`), "not_allowed"], ["content-available as true", byOld(`{"aps":{"content-available":true}}`), "not_allowed"],
  ["aps twice, the good one last", byOld(`{${first},${last}}`), "not_allowed"], ["aps twice, the good one first", byOld(`{${last},${first}}`), "not_allowed"],
  ["aps twice, one with an escaped name", byOld(`{"\\u0061ps":{"alert":"mine"},${last}}`), "not_allowed"], ["an escaped name alone", byOld(`{"\\u0061ps":{"content-available":1}}`), "not_allowed"],
  ["a space", byOld(`{"aps": {"content-available":1}}`), "not_allowed"], ["1.0 for 1", byOld(`{"aps":{"content-available":1.0}}`), "not_allowed"],
  ["a letter escaped that needn't be", byOld(`{"aps":{"content-available":1},"v":"\\u00c5"}`), "not_allowed"], ["the same letter as itself", byOld(`{"aps":{"content-available":1},"v":"Å"}`), 200],
  ["a key that is a whole number, not first", byOld(`{"aps":{"content-available":1},"1":"a"}`), "not_allowed"], ["the same key first", byOld(`{"1":"a","aps":{"content-available":1}}`), 200],
  ["a lone surrogate, escaped", byOld(`{"aps":{"content-available":1},"v":"\\ud800"}`), "not_allowed"], ["a key with a NUL in it", byOld(`{"aps\\u0000":{"alert":"mine"},"aps":{"content-available":1}}`), "not_allowed"],
  ["the bundle ID as the topic", byOld(silent, { ...quiet, "apns-topic": BUNDLE }), 200], ["another push type's topic", byOld(silent, { ...quiet, "apns-topic": `${BUNDLE}.voip` }), "not_allowed"],
  ["another push type's topic, by a keyed handle", byA(silent, { ...quiet, "apns-topic": `${BUNDLE}.push-type.liveactivity` }), "not_allowed"],
  ["alert, which this instance doesn't take", byA(shown), "not_allowed"], ["alert with a keyless handle", byOld(shown, alert), "not_allowed"],
  ["a lone surrogate in a key, escaped", byOld(`{"aps":{"content-available":1},"\\ud800":"a"}`), "not_allowed"], ["a lone surrogate below the first level", byOld(`{"aps":{"content-available":1},"v":{"w":["\\udc00"]}}`), "not_allowed"],
  ["a key with a NUL in it below the first level", byOld(`{"aps":{"content-available":1},"v":[{"w\\u0000":1}]}`), "not_allowed"], ["a NUL in a value", byOld(`{"aps":{"content-available":1},"v":"\\u0000"}`), 200],
], { sent: [0, 1, 15, 17, 20, 28] });
await push("a keyless handle where every push type is taken", "", open, [["alert", byOld(shown, alert), "not_allowed"], ["liveactivity", byOld(`{"aps":{}}`, { "apns-push-type": "liveactivity" }), "not_allowed"], ["background", byOld(silent), 200]], { sent: [2] });

const s2 = (aps: string, more = `,"sealed":"${SEALED}"`) => byA(`{"aps":${aps}${more}}`);
await push("SEALED_ONLY", "OUTER_ALERT is the alert that passes.", strict, [
  ["the outer alert and sealed words", byA(shown), 200], ["the outer alert alone", s2(`{"alert":${OUTER}}`, ""), 200], ["background, sealed", byA(silent, quiet), 200], ["background with a field of its own", byA(`{"aps":{"content-available":1},"blob":"AA"}`, quiet), "not_allowed"],
  ["other words", s2(`{"alert":{"title":"Example","body":"Mine"}}`), "not_allowed"], ["the alert's fields in another order", s2(`{"alert":{"body":"New message","title":"Example"}}`), "not_allowed"], ["no alert", s2(`{"mutable-content":1}`), "not_allowed"],
  ["an alert twice", s2(`{"alert":"mine","alert":${OUTER}}`), "not_allowed"], ["a badge", s2(`{"alert":${OUTER},"badge":1}`), "not_allowed"], ["another sound", s2(`{"alert":${OUTER},"sound":"words.caf"}`), "not_allowed"], ["mutable-content as 2", s2(`{"alert":${OUTER},"mutable-content":2}`), "not_allowed"], ["a thread-id", s2(`{"alert":${OUTER},"thread-id":"x"}`), "not_allowed"],
  ["a third field at the top", s2(`{"alert":${OUTER}}`, `,"sealed":"${SEALED}","more":"words"`), "not_allowed"],
  ["plain words as sealed", s2(`{"alert":${OUTER}}`, `,"sealed":"The words, plain"`), "not_allowed"], ["plain words in base64url as sealed", s2(`{"alert":${OUTER}}`, `,"sealed":"${b64url(utf8("These are plain words that somebody forgot to seal before."))}"`), "not_allowed"], ["sealed too short", s2(`{"alert":${OUTER}}`, `,"sealed":"${b64url(sealedBytes.subarray(0, 49))}"`), "not_allowed"],
  ["an app's own form, first byte 0x02", s2(`{"alert":${OUTER}}`, `,"sealed":"${b64url(versioned)}"`), 200],
], { sent: [0, 1, 2, 16] });

await push("the form of a notification", "", open, [
  ["a header that isn't Apple's", byA(shown, { ...alert, authorization: "bearer x" }), "bad_notification"], ["no push type", byA(shown, { "apns-priority": "10" }), "bad_notification"], ["a line feed in a header", byA(shown, { ...alert, "apns-collapse-id": "a\nb" }), "bad_notification"], ["an empty header", byA(shown, { ...alert, "apns-collapse-id": "" }), "bad_notification"],
  ["a header of one space", byA(shown, { ...alert, "apns-collapse-id": " " }), "bad_notification"], ["a space at a header's end", byA(shown, { ...alert, "apns-collapse-id": "a " }), "bad_notification"], ["a space at its beginning", byA(shown, { ...alert, "apns-collapse-id": " a" }), "bad_notification"], ["a header's name in capitals", byA(shown, { "apns-push-type": "alert", "Apns-Priority": "10" }), "bad_notification"],
  ["another app's topic", byA(shown, { ...alert, "apns-topic": "com.example.other" }), "bad_notification"], ["a topic that only begins alike", byA(shown, { ...alert, "apns-topic": `${BUNDLE}2` }), "bad_notification"],
  ["an empty payload", byA(""), "bad_notification"], ["not JSON", byA("{"), "bad_notification"], ["an array", byA("[]"), "bad_notification"],
  ["5,121 bytes in fewer characters", byA(`{"a":"${"é".repeat(2556)}x"}`), "bad_notification"], ["5,121 bytes", byA(`{"a":"${"x".repeat(5121 - 8)}"}`), "bad_notification"], ["5,120 bytes: Apple judges it", byA(`{"a":"${"x".repeat(5120 - 8)}"}`), 413],
  ["a space inside a header", byB(shown, { ...alert, "apns-collapse-id": "a b" }), 200],
], { stub: { [tok(fields.A)]: { status: 413, reason: "PayloadTooLarge" } }, sent: [15, 16] });
// Told in words: a file that holds a lone surrogate, even escaped, can't be read by every JSON reader (Apple's refuses it).
const lone = await relay({ notifications: [byA(`{"aps":{"alert":"\ud800"}}`)] }, open, {});
same(lone.answer.results, [{ error: "bad_notification" }], "a lone surrogate");

const apples: [string, Apple][] = [["ok", { status: 200 }], ["gone", { status: 410, reason: "Unregistered" }], ["bad token", { status: 400, reason: "BadDeviceToken" }], ["the instance's key is at fault", { status: 403, reason: "InvalidProviderToken" }], ["too many", { status: 429, reason: "TooManyRequests" }], ["Apple's fault", { status: 503, reason: "ServiceUnavailable" }],
  ["a 429 of another reason", { status: 429, reason: "TooManyProviderTokenUpdates" }], ["the connection was idle", { status: 400, reason: "IdleTimeout" }], ["a path Apple doesn't know", { status: 404, reason: "BadPath" }], ["a method Apple doesn't take", { status: 405, reason: "MethodNotAllowed" }], ["another 400", { status: 400, reason: "BadCollapseId" }]];
const phones = await Promise.all(apples.map(async ([l]) => { const k = signer(`apple ${l}`), f: Handle = { ...base, token: token(`v2 ${l}`), key: k.pub }; return { f, note: sign({ handle: await sealHandle(f, l), headers: alert, payload: shown }, k.seed) }; }));
const stub = Object.fromEntries(phones.map((p, i) => [tok(p.f), apples[i][1]]));
const waits: Record<string, number> = { "the instance's key is at fault": 60, "too many": 1200, "Apple's fault": 60, "a 429 of another reason": 60, "the connection was idle": 60, "a path Apple doesn't know": 60, "a method Apple doesn't take": 60 };
const phone = (name: string): [string, Note, Want, number?] => { const i = apples.findIndex(([l]) => l === name); return [name, phones[i].note, apples[i][1].status, waits[name]]; };
await push("Apple's answers", "Passed on as they are. A 410's `timestamp` is left out.", open, apples.map(([l]) => phone(l)), { stub });
await push("one phone's wait is its own", "The window is 2.", { ...open, sendBudget: 2 }, [phone("too many"), phone("ok"), ["past the window: sent again at once", byB(shown), "try_again", 0]], { stub, sent: [0, 1] });
const stranger = { ...byA(shown), handle: await sealHandle(fields.A, "stranger", STRANGER) }, newer = { ...byA(shown), handle: await sealHandle(fields.A, "layout 3", CURRENT, concat(u8(3), layoutA.subarray(1))) };
await push("a handle this relay can't open yet", "", open, [["under a key ID the relay doesn't hold", stranger, "try_again", 60], ["of a newer layout", newer, "try_again", 60], ["under a retired key ID", { ...byA(shown), handle: await sealHandle(fields.A, "retired", RETIRED) }, "handle_dead"]], { sent: [] });

await push("the window and MAX_OPEN", "The window is 2 and MAX_OPEN 6. One that fails a check takes no place in the window.", { ...open, sendBudget: 2, maxOpen: 6 }, [
  ["refused: no place taken", { ...byA(shown), signature: undefined }, "signature"], ["sent", byA(shown), 200], ["sent", byB(shown), 200], ["past the window", byA(shown), "try_again", 0],
  ["past the window, but its handle is dead", { ...byA(shown), handle: H.A + "=" }, "handle_dead"], ["past the window, but its signature is wrong", { ...byA(shown), signature: "abc" }, "signature"], ["past MAX_OPEN: never opened", { ...byA(shown), handle: H.A + "=" }, "try_again", 0],
], { sent: [1, 2] });

const bq = (n: (p: string, h: Record<string, string>) => Note) => n(silent, quiet);
await push("one push for each device", "`onePerDevice`. A and A2 are two handles of one device. No result has an `apns-id`.", { ...open, sendBudget: 3 }, [
  ["phone A: sent", bq(byA), 200], ["phone A by its other handle: takes the first one's answer", bq(byA2), 200], ["phone B", bq(byB), 410], ["phone A again, past the window: it doesn't say that it is a duplicate", bq(byA), "try_again", 0],
], { onePerDevice: true, stub: { [tok(fields.B)]: { status: 410, reason: "Unregistered" } }, sent: [0, 2] });
await push("one push for each device, and Apple says wait", "`onePerDevice`. The one that stands for the others gives them its `retryAfter` too.", open, [
  ["phone A: sent", bq(byA), 429, 1200], ["phone B: sent", bq(byB), 503, 60], ["phone A by its other handle: takes the first one's answer, `retryAfter` and all", bq(byA2), 429, 1200],
], { onePerDevice: true, stub: { [tok(fields.A)]: { status: 429, reason: "TooManyRequests" }, [tok(fields.B)]: { status: 503, reason: "ServiceUnavailable" } }, sent: [0, 1] });
await push("the same without onePerDevice", "`null` is the same as left out. Every one is sent, and has an `apns-id`.", open, [["phone A", bq(byA), 200], ["phone A by its other handle", bq(byA2), 200]], { onePerDevice: null, sent: [0, 1] });

const oneNote = byA(shown), refusals: Record<string, unknown>[] = [];
function refuse(name: string, body: string, status: number, error: string, make?: string) { same(checkRequest(body), { status, error }, `request '${name}'`); refusals.push({ name, ...(make ? { make } : { body }), status, error }); }
refuse("not JSON", "x", 400, "bad_request"); refuse("no notifications", "{}", 400, "bad_request"); refuse("an empty list", `{"notifications":[]}`, 400, "bad_request");
refuse("a payload that is an object", JSON.stringify({ notifications: [{ ...oneNote, payload: {} }] }), 400, "bad_request"); refuse("a header that is a number", JSON.stringify({ notifications: [{ ...oneNote, headers: { ...alert, "apns-priority": 10 } }] }), 400, "bad_request");
refuse("no headers", JSON.stringify({ notifications: [{ ...oneNote, headers: undefined }] }), 400, "bad_request"); refuse("a signature that is a number, on a keyless handle", JSON.stringify({ notifications: [{ ...byOld(silent), signature: 5 }] }), 400, "bad_request");
refuse("onePerDevice with no push type", JSON.stringify({ notifications: [byOld(silent, {})], onePerDevice: true }), 400, "bad_request");
refuse("onePerDevice as a string", JSON.stringify({ notifications: [byOld(silent)], onePerDevice: "true" }), 400, "bad_request");
refuse("onePerDevice with one alert in it", JSON.stringify({ notifications: [byOld(silent), oneNote], onePerDevice: true }), 400, "bad_request");
must(checkRequest(JSON.stringify({ notifications: Array(100).fill(oneNote) })) === null, "100 are allowed");
refuse("101 notifications", JSON.stringify({ notifications: Array(101).fill(oneNote) }), 413, "too_many", "the notification below, 101 times");
refuse("101 notifications, and a onePerDevice that is a string: the first check that fails", JSON.stringify({ notifications: Array(101).fill(oneNote), onePerDevice: "true" }), 413, "too_many", "the notification below, 101 times, with \"onePerDevice\": \"true\"");
refuse("a body over 1 MB", JSON.stringify({ notifications: [{ ...oneNote, payload: "x".repeat(1024 * 1024) }] }), 413, "too_large", "the notification below with a payload of 1,048,576 × \"x\"");

const sig = /^(\d+)\.(.+)$/.exec(oneNote.signature!)!;
must(ed25519.verify(unb64url(sig[2]), utf8(signingInput(sig[1], oneNote)), K.A.pub), "another library verifies the signature");

/** What ended.ts builds on. */
export const kit = { NOW, APP_ID, BUNDLE, LIFE, CURRENT, STRANGER, RETIRED, ring, token, signer, sealHandle, sign, fields, H, K, open, alert, quiet, shown, silent };

export const vector = {
  about: "The v2 route (PROTOCOL.md § 14 to § 20), with Apple stubbed. The relay's clock is `now`.",
  now: NOW, listedAppIds: [APP_ID], ring: { current: { keyId: CURRENT.id, secretHex: hex(CURRENT.secret) } }, retiredKeyIds: [RETIRED.id],
  handle: { fields: { ...fields.A, token: tok(fields.A), key: b64url(K.A.pub) }, layoutHex: hex(layoutA), ivHex: hex(iv("A")), handle: H.A, cases: handleCases },
  clientData: { about: "`challenge` stands for a challenge in date (challenge.json).", cases: clientCases },
  routes,
  signature: { privateSeedHex: hex(K.A.seed), publicKey: b64url(K.A.pub), notification: oneNote, signedText: signingInput(sig[1], oneNote), signedSha256: hex(L.sha256(utf8(signingInput(sig[1], oneNote)))) },
  sealed: {
    about: "§ 17.1's version 0x01. The ephemeral key is fixed for this vector alone.", info: INFO, aadHex: "01",
    appPrivateHex: hex(appKey), appPublic: b64url(x25519.getPublicKey(appKey)), senderPrivateHex: hex(senderSeal), senderPublic: b64url(x25519.getPublicKey(senderSeal)), ephemeralPrivateHex: hex(eph),
    plaintext: inner, plaintextBytes: utf8(inner).length, sealed: SEALED,
    refusals: [{ name: "another sender's public key", senderPublic: b64url(x25519.getPublicKey(otherSeal)), sealed: SEALED }, { name: "a changed byte", sealed: b64url(flipped) }, { name: "another version byte", sealed: b64url(versioned) }],
  },
  pushes: pushCases,
  inWords: [{ name: "a lone surrogate", make: "a notification whose payload is {\"aps\":{\"alert\":S}}, S being a string of the one UTF-16 unit D800", expect: "bad_notification" }],
  requestRefusals: { about: "Refused whole, before any handle is opened.", notification: oneNote, cases: refusals },
};
