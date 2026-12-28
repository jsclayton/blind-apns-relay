// `attest` and `mint` at v2 (PROTOCOL.md § 14): client data v2, a keyed handle for each sender's key, and an attested
// key that works at both versions. End to end, with test/attest-kit.ts in Apple's place.

import assert from "node:assert/strict";
import { before, test } from "node:test";
import { ed25519 } from "@noble/curves/ed25519.js";
import { openAttestedKey, packAttestedKey } from "../src/attested-key.ts";
import { openHandle, packHandle } from "../src/handle.ts";
import { readSealConfig } from "../src/seal.ts";
import { type Authority, type KeyPair, makeAssertion, makeAttestation, makeAuthority, p256FromScalar, sha256, utf8 } from "./attest-kit.ts";
import { APP_ID, ENV, NOW, relay } from "./relay-env.ts";
import { senderKey } from "./v2-kit.ts";
import { fromB64url, hex, loadVector, toB64url, unhex } from "./vectors.ts";

type Routes = {
  attestPrivateHex: string;
  attestPublicHex: string;
  challenge: string;
  attestedKeyLayoutHex: string;
  attest: { route: string; clientData: string; clientDataHashHex: string; handleLayoutsHex: string[] };
  mints: { name: string; route: string; request: { attestedKey: string; assertion: string; clientData: string }; status: number; error?: string; handleLayoutsHex?: (string | null)[] }[];
};
const v = loadVector<{ now: number; clientData: { cases: { name: string; clientData: string; expect: string }[] }; routes: Routes }>("v2.json");

const env = { ...ENV, VERSIONS: "1,2" };
const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!;
const TOKEN = "d58b60a4aff8e64b532400d91ebdf12435e21287e3d1b7d55e6856752304e633";
const KEYS = Array.from({ length: 20 }, (_, i) => toB64url(senderKey(`mint ${i}`).publicKey));

let authority: Authority;
let appKey: KeyPair;
let post: ReturnType<typeof relay>;
before(async () => {
  authority = await makeAuthority(NOW);
  appKey = await p256FromScalar(unhex(v.routes.attestPrivateHex));
  assert.equal(hex(appKey.point), v.routes.attestPublicHex);
  post = relay(authority.anchor);
});

const challenge = async () => (await post("/v2/challenge", { env })).body!.challenge as string;
const clientDataOf = async (o: Record<string, unknown> = {}) => JSON.stringify({ v: 2, challenge: await challenge(), apnsToken: TOKEN, apnsEnvironment: "production", senderKeys: KEYS, ...o });
async function attest(clientData: string, route = "/v2/attest") {
  const { attestation, keyId } = await makeAttestation({ authority, key: appKey, clientDataHash: sha256(utf8(clientData)), appId: APP_ID, now: NOW });
  return post(route, { env, body: JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(attestation), clientData }) });
}
async function mint(clientData: string, attestedKey: string, route = "/v2/mint") {
  const assertion = await makeAssertion({ key: appKey, clientDataHash: sha256(utf8(clientData)), appId: APP_ID });
  return post(route, { env, body: JSON.stringify({ attestedKey, assertion: toB64url(assertion), clientData }) });
}
const refusal = (r: { status: number; body: Record<string, unknown> | null }) => ({ status: r.status, ...r.body });
/** The layout each handle of an answer opens to, in the answer's order, and null for a null. */
const layoutsOf = (r: { body: Record<string, unknown> | null }) =>
  Promise.all(
    (r.body!.handles as (string | null)[]).map(async (h) => {
      if (h === null) return null;
      const opened = await openHandle(ring, h, { now: NOW, appIds: new Set([APP_ID]) });
      assert.ok(opened.ok);
      return hex(packHandle(opened.handle));
    }),
  );
async function attestedKeyLayoutOf(r: { body: Record<string, unknown> | null }) {
  const opened = await openAttestedKey(ring, r.body!.attestedKey as string, { now: NOW, appIds: new Set([APP_ID]), policy: { allowDevelopment: false, allowedCategories: new Set([2, 4]), allowNoCategory: true } });
  assert.ok(opened.ok);
  return hex(packAttestedKey(opened.key));
}

// ---------- the vectors ----------

test("v2.json: attest seals the attested key, and a handle for each sender's key in order", async () => {
  const a = v.routes.attest;
  assert.equal(hex(sha256(utf8(a.clientData))), a.clientDataHashHex);
  const r = await attest(a.clientData, a.route);
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(Object.keys(r.body!).sort(), ["attestEnvironment", "attestedKey", "attestedKeyExpiresAt", "handleExpiresAt", "handles", "validationCategory"], "v1's answer");
  assert.deepEqual(await layoutsOf(r), a.handleLayoutsHex);
  assert.equal(await attestedKeyLayoutOf(r), v.routes.attestedKeyLayoutHex);
});

for (const m of v.routes.mints) {
  test(`v2.json: mint: ${m.name}`, async () => {
    const r = await post(m.route, { env, body: JSON.stringify(m.request) });
    assert.equal(r.status, m.status, r.text);
    if (m.error) return assert.deepEqual(r.body, { error: m.error });
    assert.deepEqual(Object.keys(r.body!).sort(), ["attestedKey", "attestedKeyExpiresAt", "handleExpiresAt", "handles"], "v1's answer");
    assert.deepEqual(await layoutsOf(r), m.handleLayoutsHex);
    assert.equal(await attestedKeyLayoutOf(r), v.routes.attestedKeyLayoutHex);
  });
}

test("v2.json: every client data case, through attest and mint", async () => {
  const attestedKey = v.routes.mints[0].request.attestedKey;
  const c = await challenge();
  for (const k of v.clientData.cases) {
    const clientData = k.clientData.replace("<a challenge in date>", c);
    const want = k.expect === "ok" ? 200 : 400;
    for (const r of [await attest(clientData), await mint(clientData, attestedKey)]) {
      assert.equal(r.status, want, `${k.name}: ${r.text}`);
      if (want === 400) assert.deepEqual(r.body, { error: k.expect }, k.name);
    }
  }
});

// ---------- beyond the vectors ----------

test("an attested key from either version's attest mints at the other, and is good there again", async () => {
  const v1 = async (o = {}) => JSON.stringify({ v: 1, challenge: await challenge(), apnsToken: TOKEN, apnsEnvironment: "production", handles: 3, ...o });
  let key = (await attest(await v1(), "/v1/attest")).body!.attestedKey as string;
  for (const version of [2, 1, 2]) {
    const r = await mint(version === 2 ? await clientDataOf() : await v1(), key, `/v${version}/mint`);
    assert.equal(r.status, 200, r.text);
    const layouts = await layoutsOf(r);
    assert.deepEqual(layouts.map((l) => l!.slice(0, 2)), version === 2 ? Array(20).fill("02") : Array(3).fill("01"));
    key = r.body!.attestedKey as string;
  }
});

test("a minted handle carries its own sender's key: the answer's order is senderKeys'", async () => {
  const some = [KEYS[7], KEYS[2], KEYS[11]];
  const r = await attest(await clientDataOf({ senderKeys: some, apnsEnvironment: "development" }));
  const handles = r.body!.handles as string[];
  assert.equal(new Set(handles).size, 3);
  for (const [i, h] of handles.entries()) {
    const opened = await openHandle(ring, h, { now: NOW, appIds: new Set([APP_ID]) });
    assert.ok(opened.ok);
    assert.equal(toB64url(opened.handle.senderKey!), some[i]);
    assert.equal(opened.handle.apnsEnvironment, "development");
    assert.equal(hex(opened.handle.token), TOKEN);
    assert.equal(opened.handle.expiresAt, NOW + 60 * 86400);
  }
});

test("senderKeys: all eight points of small order, and what doesn't decode to a point, get null, and a good key beside it its handle", async () => {
  // A generator of the eight: each multiple of a point of order 8.
  const g = ed25519.Point.fromBytes(unhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"));
  const small = [ed25519.Point.ZERO];
  for (let i = 1; i < 8; i++) small.push(small[i - 1].add(g));
  assert.ok(small[7].add(g).is0());
  const encoded = small.map((p) => hex(p.toBytes()));
  assert.equal(new Set(encoded).size, 8);
  const ff = "ff".repeat(30);
  const cases: [string, string][] = [
    ...encoded.map((e, i): [string, string] => [`${i} times a point of order 8`, e]),
    // The same points, not in their one form: x is 0 with its sign bit set, or y is p or more.
    ["the neutral point with a sign bit", `01${"00".repeat(30)}80`],
    ["the point of order 2 with a sign bit", `ec${ff}ff`],
    ["y is p", `ed${ff}7f`],
    ["y is p, with a sign bit", `ed${ff}ff`],
    ["y is p + 1", `ee${ff}7f`],
    ["y is 2^255 - 1", `ff${ff}7f`],
    // y = 2: no x fits it.
    ["no point has this y", `02${"00".repeat(31)}`],
  ];
  const attestedKey = v.routes.mints[0].request.attestedKey;
  for (const [name, bytes] of cases) {
    // Between two good keys: one sender's fault, and nobody else's.
    const clientData = await clientDataOf({ senderKeys: [KEYS[0], toB64url(unhex(bytes)), KEYS[1]] });
    for (const r of [await attest(clientData), await mint(clientData, attestedKey)]) {
      assert.equal(r.status, 200, `${name}: ${r.text}`);
      const [first, bad, last] = await layoutsOf(r);
      assert.equal(bad, null, name);
      assert.deepEqual([first, last].map((l) => toB64url(unhex(l!.slice(-64)))), [KEYS[0], KEYS[1]], name);
    }
  }
});

test("client data v2 keeps v1's rules for the other fields, and v1's order of the checks", async () => {
  const cases: [string, Record<string, unknown>][] = [
    ["v as a string", { v: "2" }],
    ["v is 3", { v: 3 }],
    ["uppercase hex", { apnsToken: TOKEN.toUpperCase() }],
    ["an unknown environment", { apnsEnvironment: "sandbox" }],
    ["a challenge that is a number", { challenge: 5 }],
    ["senderKeys as a string", { senderKeys: KEYS[0] }],
    ["senderKeys as an object", { senderKeys: { 0: KEYS[0], length: 1 } }],
    ["over 2 KB", { note: "x".repeat(2048) }],
  ];
  for (const [name, o] of cases) assert.deepEqual(refusal(await attest(await clientDataOf(o))), { status: 400, error: "bad_request" }, name);
  // `handles` means nothing at v2: it is an unknown field, and ignored.
  assert.equal(((await attest(await clientDataOf({ handles: 1 }))).body!.handles as string[]).length, 20);
  // The challenge is opened after the fields pass, and a mint judges the assertion first.
  assert.deepEqual(refusal(await attest(await clientDataOf({ challenge: "AAAA" }))), { status: 401, error: "challenge_invalid" });
  const attestedKey = v.routes.mints[0].request.attestedKey;
  const forged = JSON.stringify({ attestedKey, assertion: v.routes.mints[0].request.assertion, clientData: await clientDataOf({ senderKeys: [] }) });
  assert.deepEqual(refusal(await post("/v2/mint", { env, body: forged })), { status: 401, error: "assertion_invalid", step: "signature" });
});

test("v2's limits are v1's: 16 KB for attest and 4 KB for mint, where a mint with 20 keys fits", async () => {
  const pad = (body: string, n: number) => `${body.slice(0, -1)},"pad":"${"x".repeat(n - body.length - 9)}"}`;
  const m = JSON.stringify(v.routes.mints[0].request);
  assert.equal((await post("/v2/mint", { env, body: pad(m, 4096) })).status, 200);
  assert.deepEqual(refusal(await post("/v2/mint", { env, body: pad(m, 4097) })), { status: 413, error: "too_large" });
  assert.deepEqual(refusal(await post("/v2/attest", { env, body: pad("{}", 16385).replace("{,", "{") + " " })), { status: 413, error: "too_large" });
  assert.deepEqual(refusal(await post("/v2/challenge", { env, body: `{"pad":"${"x".repeat(4096)}"}` })), { status: 413, error: "too_large" });
  assert.equal(fromB64url(v.routes.challenge).length, 51);
});
