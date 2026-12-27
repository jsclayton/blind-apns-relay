// The relay's routes, end to end: challenge, attest and mint (PROTOCOL.md § 6), with a stand-in for Apple's
// App Attest (test/attest-kit.ts) so each check can be passed and refused on its own.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { openAttestedKey } from "../src/attested-key.ts";
import { openChallenge } from "../src/challenge.ts";
import type { Env } from "../src/config.ts";
import { openHandle } from "../src/handle.ts";
import { readSealConfig } from "../src/seal.ts";
import {
  AAGUID,
  type Authority,
  buildAuthData,
  cbor,
  concat,
  extensionsMap,
  type KeyPair,
  keyFromLabel,
  makeAssertion,
  makeAttestation,
  makeAuthority,
  sha256,
  utf8,
} from "./attest-kit.ts";
import { APP_ID, ENV, NOW, OTHER_LISTED_APP_ID, relay, SEAL_KEY_CURRENT } from "./relay-env.ts";
import { fromB64url, hex, toB64url } from "./vectors.ts";

const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string, SEAL_KEY_PREVIOUS: ENV.SEAL_KEY_PREVIOUS as string })!;
const TOKEN = "d58b60a4aff8e64b532400d91ebdf12435e21287e3d1b7d55e6856752304e633";
const DEFAULT_POLICY = { allowDevelopment: false, allowedCategories: new Set([2, 4]), allowNoCategory: true };

let authority: Authority;
let appKey: KeyPair;
let post: ReturnType<typeof relay>;

// Nothing the relay does is written to the console (§ 11). Every test in this file runs with the console
// watched, and the last test checks it stayed silent.
const consoleCalls: string[] = [];
const originals = new Map<string, unknown>();
before(async () => {
  for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) {
    originals.set(m, console[m]);
    console[m] = (..._args: unknown[]) => {
      consoleCalls.push(m);
    };
  }
  authority = await makeAuthority(NOW);
  appKey = await keyFromLabel("P-256", "blind-relay tests: an App Attest key");
  post = relay(authority.anchor);
});
after(() => {
  for (const [m, f] of originals) (console as unknown as Record<string, unknown>)[m] = f;
});

async function challenge(): Promise<string> {
  const r = await post("/v1/challenge");
  assert.equal(r.status, 200);
  return r.body!.challenge as string;
}

const clientDataOf = (c: string, o: Record<string, unknown> = {}) =>
  JSON.stringify({ v: 1, challenge: c, apnsToken: TOKEN, apnsEnvironment: "production", handles: 20, ...o });

type AttestOptions = Partial<Parameters<typeof makeAttestation>[0]> & { clientData?: string; keyIdOverride?: Uint8Array };

async function attestBody(o: AttestOptions = {}) {
  const clientData = o.clientData ?? clientDataOf(await challenge());
  const { attestation, keyId } = await makeAttestation({ authority, key: appKey, clientDataHash: sha256(utf8(clientData)), appId: APP_ID, now: NOW, ...o });
  return JSON.stringify({ keyId: toB64url(o.keyIdOverride ?? keyId), attestation: toB64url(attestation), clientData });
}

async function attest(o: AttestOptions = {}, env: Env = ENV) {
  return post("/v1/attest", { body: await attestBody(o), env });
}

async function attestedKey(o: AttestOptions = {}): Promise<string> {
  const r = await attest(o);
  assert.equal(r.status, 200, r.text);
  return r.body!.attestedKey as string;
}

type MintOptions = { key?: KeyPair; appId?: string; clientData?: string; extra?: Uint8Array; authenticatorData?: Uint8Array; sealedKey?: string };

async function mintBody(o: MintOptions = {}) {
  const clientData = o.clientData ?? clientDataOf(await challenge());
  const assertion = await makeAssertion({ key: o.key ?? appKey, clientDataHash: sha256(utf8(clientData)), appId: o.appId ?? APP_ID, extra: o.extra, authenticatorData: o.authenticatorData });
  return JSON.stringify({ attestedKey: o.sealedKey ?? (await attestedKey()), assertion: toB64url(assertion), clientData });
}

async function mint(o: MintOptions = {}, env: Env = ENV) {
  return post("/v1/mint", { body: await mintBody(o), env });
}

const refusal = (r: { status: number; body: Record<string, unknown> | null }) => ({ status: r.status, ...r.body });

// ---------- challenge ----------

test("challenge: a sealed challenge, good for 120 seconds", async () => {
  for (const body of [undefined, "", "{}", '{"later":"fields are ignored"}']) {
    const r = await post("/v1/challenge", { body });
    assert.equal(r.status, 200, String(body));
    assert.deepEqual(Object.keys(r.body!).sort(), ["challenge", "expiresAt"]);
    assert.equal(r.body!.expiresAt, NOW + 120);
    assert.equal((r.body!.challenge as string).length, 68);
    assert.deepEqual(await openChallenge(ring, r.body!.challenge as string, NOW + 120), { ok: true, expiresAt: NOW + 120 });
    assert.deepEqual(await openChallenge(ring, r.body!.challenge as string, NOW + 121), { ok: false, refusal: "challenge_expired" });
    assert.equal(r.headers.get("content-type"), "application/json");
    assert.equal(r.headers.get("cache-control"), "no-store");
  }
});

test("challenge: two challenges never match", async () => {
  assert.notEqual(await challenge(), await challenge());
});

test("challenge: a body that isn't empty or a JSON object is bad_request", async () => {
  for (const body of ["[]", "null", "1", "not json", '"{}"']) {
    assert.deepEqual(refusal(await post("/v1/challenge", { body })), { status: 400, error: "bad_request" }, body);
  }
});

// ---------- every route: method, content type, paths ----------

test("routes: POST with application/json only, else 405 method_not_allowed", async () => {
  for (const path of ["/v1/challenge", "/v1/attest", "/v1/mint"]) {
    for (const method of ["GET", "PUT", "DELETE", "PATCH"]) {
      const r = await post(path, { method, body: method === "GET" ? undefined : "{}" });
      assert.deepEqual(refusal(r), { status: 405, error: "method_not_allowed" }, `${method} ${path}`);
    }
    for (const contentType of [null, "text/plain", "application/x-www-form-urlencoded", "application/jsonp"]) {
      assert.deepEqual(refusal(await post(path, { body: "{}", contentType })), { status: 405, error: "method_not_allowed" }, `${contentType} ${path}`);
    }
  }
  // A charset parameter and the media type's case don't matter.
  assert.equal((await post("/v1/challenge", { contentType: "Application/JSON; charset=utf-8" })).status, 200);
});

test("routes: an unknown version is 404 unknown_version with the versions served; any other path 404 not_found", async () => {
  for (const path of ["/v9/mint", "/v2/challenge", "/v0/attest", "/v01/challenge"]) {
    assert.deepEqual(refusal(await post(path)), { status: 404, error: "unknown_version", supported: [1] }, path);
  }
  for (const path of ["/v1/nothing", "/v1/pushes", "/v1/push/", "/v1/", "/v1", "/", "", "/challenge", "/v1/challenge/", "/v1/challenge/more", "/vx/challenge"]) {
    assert.deepEqual(refusal(await post(path)), { status: 404, error: "not_found" }, path);
  }
  // Outside the mount.
  const handlerAt = relay(authority.anchor);
  const r = await handlerAt("/../v1/challenge");
  assert.equal(r.status, 404);
});

test("routes: the mount comes from BASE_PATH, and the relay serves at the root without one", async () => {
  const { BASE_PATH: _, ...atRoot } = ENV;
  const r = await post("/v1/challenge", { env: atRoot });
  assert.deepEqual(refusal(r), { status: 404, error: "not_found" }, "/apns/v1/challenge with no mount");
});

// ---------- attest ----------

test("attest: verifies, seals the attested key, and mints 20 handles for the client data's token", async () => {
  const r = await attest();
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(Object.keys(r.body!).sort(), ["attestEnvironment", "attestedKey", "attestedKeyExpiresAt", "handleExpiresAt", "handles", "validationCategory"]);
  assert.equal(r.body!.attestEnvironment, "production");
  assert.equal(r.body!.validationCategory, 4);
  assert.equal(r.body!.attestedKeyExpiresAt, NOW + 365 * 86400);
  assert.equal(r.body!.handleExpiresAt, NOW + 60 * 86400);

  const k = await openAttestedKey(ring, r.body!.attestedKey as string, { now: NOW, appIds: new Set([APP_ID]), policy: DEFAULT_POLICY });
  assert.ok(k.ok);
  assert.deepEqual({ ...k.key, publicKey: hex(k.key.publicKey) }, { expiresAt: NOW + 365 * 86400, attestEnvironment: "production", category: 4, appId: APP_ID, publicKey: hex(appKey.point) });
  assert.equal(fromB64url(r.body!.attestedKey as string)[1], 2, "sealed under the current key ID");

  const handles = r.body!.handles as string[];
  assert.equal(handles.length, 20);
  assert.equal(new Set(handles).size, 20, "every handle has its own IV");
  for (const h of handles) {
    const opened = await openHandle(ring, h, { now: NOW, appIds: new Set([APP_ID]) });
    assert.ok(opened.ok);
    assert.deepEqual({ ...opened.handle, token: hex(opened.handle.token) }, { expiresAt: NOW + 60 * 86400, apnsEnvironment: "production", appId: APP_ID, token: TOKEN });
  }
});

test("attest: the handle count, the APNs environment and the token come from the client data", async () => {
  const c = await challenge();
  const r = await attest({ clientData: clientDataOf(c, { handles: 1, apnsEnvironment: "development", apnsToken: "ab" }) });
  assert.equal(r.status, 200, r.text);
  const handles = r.body!.handles as string[];
  assert.equal(handles.length, 1);
  const opened = await openHandle(ring, handles[0], { now: NOW, appIds: new Set([APP_ID]) });
  assert.ok(opened.ok);
  assert.equal(opened.handle.apnsEnvironment, "development");
  assert.equal(hex(opened.handle.token), "ab");
});

test("attest: an attestation with no extensions map has validationCategory null", async () => {
  const r = await attest({ category: null });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body!.validationCategory, null);
  const k = await openAttestedKey(ring, r.body!.attestedKey as string, { now: NOW, appIds: new Set([APP_ID]), policy: DEFAULT_POLICY });
  assert.ok(k.ok && k.key.category === 0);
});

test("attest: TestFlight is accepted; the app's second listed ID is found by its rpIdHash", async () => {
  assert.equal((await attest({ category: 2 })).body!.validationCategory, 2);
  const env = { ...ENV, APP_IDS: `${APP_ID}, ${OTHER_LISTED_APP_ID}` };
  const c = (await post("/v1/challenge", { env })).body!.challenge as string;
  const r = await attest({ appId: OTHER_LISTED_APP_ID, clientData: clientDataOf(c) }, env);
  assert.equal(r.status, 200, r.text);
  const h = await openHandle(ring, (r.body!.handles as string[])[0], { now: NOW, appIds: new Set([OTHER_LISTED_APP_ID]) });
  assert.ok(h.ok && h.handle.appId === OTHER_LISTED_APP_ID);
});

test("attest: the development environment and category 3 only with ALLOW_DEVELOPMENT", async () => {
  assert.deepEqual(refusal(await attest({ environment: "development", category: 3 })), { status: 403, error: "app_not_allowed" });
  assert.deepEqual(refusal(await attest({ environment: "production", category: 3 })), { status: 403, error: "app_not_allowed" });
  const env = { ...ENV, ALLOW_DEVELOPMENT: "true" };
  const c = (await post("/v1/challenge", { env })).body!.challenge as string;
  const r = await attest({ environment: "development", category: 3, clientData: clientDataOf(c) }, env);
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body!.attestEnvironment, "development");
  assert.equal(r.body!.validationCategory, 3);
});

test("attest: the allowed categories come from ALLOWED_CATEGORIES and ALLOW_NO_CATEGORY", async () => {
  assert.deepEqual(refusal(await attest({ category: 5 })), { status: 403, error: "app_not_allowed" }, "enterprise isn't in the default");
  const noNone = { ...ENV, ALLOW_NO_CATEGORY: "false" };
  let c = (await post("/v1/challenge", { env: noNone })).body!.challenge as string;
  assert.deepEqual(refusal(await attest({ category: null, clientData: clientDataOf(c) }, noNone)), { status: 403, error: "app_not_allowed" });
  const onlyStore = { ...ENV, ALLOWED_CATEGORIES: "4" };
  c = (await post("/v1/challenge", { env: onlyStore })).body!.challenge as string;
  assert.deepEqual(refusal(await attest({ category: 2, clientData: clientDataOf(c) }, onlyStore)), { status: 403, error: "app_not_allowed" });
});

test("attest: each of § 6.3's checks refuses on its own, naming its step", async () => {
  const other = await keyFromLabel("P-256", "blind-relay tests: another App Attest key");
  const elsewhere = await makeAuthority(NOW, "blind-relay tests: a root the relay doesn't trust");
  const notCA = await makeAuthority(NOW, "blind-relay tests: App Attest root", { intermediateIsCA: false });
  const misnamed = await makeAuthority(NOW, "blind-relay tests: App Attest root", { intermediateIssuer: "Another Root CA" });
  const midExpired = await makeAuthority(NOW, "blind-relay tests: App Attest root", { intermediateNotAfter: NOW - 1 });
  const midNotYet = await makeAuthority(NOW, "blind-relay tests: App Attest root", { intermediateNotBefore: NOW + 1 });
  const flip = (b: Uint8Array, i: number) => {
    const c = b.slice();
    c[i] ^= 1;
    return c;
  };
  const cases: [string, AttestOptions, string, number?][] = [
    ["x5c: one certificate", { x5c: (leaf) => [leaf] }, "x5c"],
    ["x5c: three certificates", { x5c: (leaf, mid) => [leaf, mid, mid] }, "x5c"],
    ["x5c: in the wrong order", { x5c: (leaf, mid) => [mid, leaf] }, "x5c"],
    ["x5c: a chain to another root", { authority: elsewhere }, "x5c"],
    ["x5c: an intermediate that isn't a CA", { authority: notCA }, "x5c"],
    ["x5c: an intermediate that names another issuer", { authority: misnamed }, "x5c"],
    ["x5c: a leaf that names another issuer, signed by the intermediate", { leafIssuer: "Another App Attestation CA" }, "x5c"],
    ["x5c: the intermediate has expired", { authority: midExpired }, "x5c"],
    ["x5c: the intermediate isn't valid yet", { authority: midNotYet }, "x5c"],
    ["x5c: the leaf's signature changed", { x5c: (leaf, mid) => [flip(leaf, leaf.length - 3), mid] }, "x5c"],
    ["x5c: the leaf has expired", { leafNotAfter: NOW - 1 }, "x5c"],
    ["x5c: the leaf isn't valid yet", { leafNotBefore: NOW + 1 }, "x5c"],
    ["x5c: the leaf's key is P-384", { leafKeyCurve: "P-384" }, "x5c"],
    ["x5c: a leaf that isn't DER", { x5c: (_leaf, mid) => [utf8("not a certificate"), mid] }, "x5c"],
    ["x5c: another fmt", { fmt: "packed" }, "x5c"],
    ["nonce: made for other client data", { nonce: sha256(utf8("other client data")) }, "nonce"],
    ["keyId: another key's ID", { keyIdOverride: sha256(other.point) }, "keyId"],
    ["keyId: 31 bytes", { keyIdOverride: sha256(appKey.point).subarray(0, 31) }, "keyId"],
    ["rpIdHash: authData too short to hold one", { authData: new Uint8Array(31) }, "rpIdHash"],
    ["counter: not 0", { counter: 1 }, "counter"],
    ["aaguid: neither value", { aaguid: utf8("appattestfutures") }, "aaguid"],
    ["credentialId: another key's ID", { credentialId: sha256(other.point) }, "credentialId"],
    ["credentialId: 33 bytes, the first 32 the key ID", { credentialId: concat(sha256(appKey.point), Uint8Array.of(0)) }, "credentialId"],
    ["coseKey: another point", { cosePoint: other.point }, "coseKey"],
    ["coseKey: another algorithm", { coseAlg: -8 }, "coseKey"],
    ["coseKey: another curve (crv 2)", { coseCrv: 2 }, "coseKey"],
    ["coseKey: not CBOR", { authData: concat(buildAuthData({ key: appKey, appId: APP_ID, category: null }).subarray(0, 87), Uint8Array.of(0xff)) }, "coseKey"],
    ["category: Apple's invalid 7", { category: 7 }, "category"],
    ["category: 0 in the map", { category: 0 }, "category"],
    ["category: 256", { category: 256 }, "category"],
    ["category: not a map", { afterKey: cbor([1, 2]) }, "category"],
    ["category: two items after the key", { afterKey: concat(cbor(extensionsMap(4)), cbor(1)) }, "category"],
    ["category: the wrong width", { afterKey: cbor(new Map([["apple_validation_category_01", Uint8Array.of(4, 0)]])) }, "category"],
  ];
  for (const [label, o, step] of cases) {
    assert.deepEqual(refusal(await attest(o)), { status: 401, error: "attestation_invalid", step }, label);
  }
  // An attestation for an app that isn't listed.
  assert.deepEqual(refusal(await attest({ appId: "ABCDE12345.com.example.unlisted" })), { status: 403, error: "app_not_allowed" });
  // An extensions map with no category is an attestation with none.
  const r = await attest({ afterKey: cbor(new Map([["apple_bundle_version_01", "1"]])) });
  assert.equal(r.status, 200, r.text);
  assert.equal(r.body!.validationCategory, null);
  // An AAGUID for the development environment, refused while development isn't allowed.
  assert.deepEqual(refusal(await attest({ aaguid: AAGUID.development })), { status: 403, error: "app_not_allowed" });
});

test("attest: the client data is hashed as the exact string received", async () => {
  const c = await challenge();
  const signed = clientDataOf(c);
  const respaced = signed.replace('"v":1', '"v": 1');
  const { attestation, keyId } = await makeAttestation({ authority, key: appKey, clientDataHash: sha256(utf8(signed)), appId: APP_ID, now: NOW });
  const body = (clientData: string) => JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(attestation), clientData });
  assert.equal((await post("/v1/attest", { body: body(signed) })).status, 200);
  assert.deepEqual(refusal(await post("/v1/attest", { body: body(respaced) })), { status: 401, error: "attestation_invalid", step: "nonce" });
});

test("attest: the request's own refusals", async () => {
  const good = JSON.parse(await attestBody());
  const cases: [string, string, number, string][] = [
    ["not JSON", "{", 400, "bad_request"],
    ["an array", "[]", 400, "bad_request"],
    ["no keyId", JSON.stringify({ ...good, keyId: undefined }), 400, "bad_request"],
    ["keyId a number", JSON.stringify({ ...good, keyId: 1 }), 400, "bad_request"],
    ["attestation null", JSON.stringify({ ...good, attestation: null }), 400, "bad_request"],
    ["clientData an object", JSON.stringify({ ...good, clientData: JSON.parse(good.clientData) }), 400, "bad_request"],
    ["keyId standard base64", JSON.stringify({ ...good, keyId: Buffer.from(fromB64url(good.keyId)).toString("base64") }), 400, "bad_request"],
    ["attestation padded", JSON.stringify({ ...good, attestation: `${good.attestation}=` }), 400, "bad_request"],
    ["client data v 2", JSON.stringify({ ...good, clientData: good.clientData.replace('"v":1', '"v":2') }), 400, "bad_request"],
  ];
  for (const [label, body, status, error] of cases) assert.deepEqual(refusal(await post("/v1/attest", { body })), { status, error }, label);
  // Unknown fields are ignored.
  assert.equal((await post("/v1/attest", { body: JSON.stringify({ ...good, receipt: "later" }) })).status, 200);
});

test("attest: the body is at most 16 KB", async () => {
  const good = await attestBody();
  const pad = (n: number) => `${good.slice(0, -1)},"pad":"${"x".repeat(n - good.length - 9)}"}`;
  assert.equal(pad(16384).length, 16384);
  assert.equal((await post("/v1/attest", { body: pad(16384) })).status, 200);
  assert.deepEqual(refusal(await post("/v1/attest", { body: pad(16385) })), { status: 413, error: "too_large" });
});

// ---------- mint ----------

test("mint: checks the assertion, mints 20 handles, and re-seals the attested key for another 365 days", async () => {
  const later = NOW + 86400;
  const sealedKey = await attestedKey();
  const postLater = relay(authority.anchor, later);
  const c = (await postLater("/v1/challenge")).body!.challenge as string;
  const r = await postLater("/v1/mint", { body: await mintBody({ sealedKey, clientData: clientDataOf(c) }) });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(Object.keys(r.body!).sort(), ["attestedKey", "attestedKeyExpiresAt", "handleExpiresAt", "handles"]);
  assert.equal(r.body!.attestedKeyExpiresAt, later + 365 * 86400);
  assert.equal(r.body!.handleExpiresAt, later + 60 * 86400);
  assert.notEqual(r.body!.attestedKey, sealedKey);
  const k = await openAttestedKey(ring, r.body!.attestedKey as string, { now: later, appIds: new Set([APP_ID]), policy: DEFAULT_POLICY });
  assert.ok(k.ok);
  assert.deepEqual({ ...k.key, publicKey: hex(k.key.publicKey) }, { expiresAt: later + 365 * 86400, attestEnvironment: "production", category: 4, appId: APP_ID, publicKey: hex(appKey.point) });
  const handles = r.body!.handles as string[];
  assert.equal(handles.length, 20);
  for (const h of handles) {
    const opened = await openHandle(ring, h, { now: later, appIds: new Set([APP_ID]) });
    assert.ok(opened.ok && hex(opened.handle.token) === TOKEN && opened.handle.expiresAt === later + 60 * 86400);
  }
});

test("mint: an assertion with Apple's extensions map after the header verifies, and a replay inside the challenge's life is accepted", async () => {
  const body = await mintBody({ extra: cbor(extensionsMap(4)) });
  assert.equal((await post("/v1/mint", { body })).status, 200);
  assert.equal((await post("/v1/mint", { body })).status, 200, "the relay keeps no list of used challenges (§ 3)");
});

test("mint: each of § 6.5's assertion checks refuses on its own, naming its step", async () => {
  const other = await keyFromLabel("P-256", "blind-relay tests: another App Attest key");
  const sealedKey = await attestedKey();
  const c = await challenge();
  const cd = clientDataOf(c);
  const signedOver = async (clientData: string) => toB64url(await makeAssertion({ key: appKey, clientDataHash: sha256(utf8(clientData)), appId: APP_ID }));
  const cases: [string, MintOptions, string][] = [
    ["signature: another key", { key: other }, "signature"],
    ["rpIdHash: another app", { appId: OTHER_LISTED_APP_ID }, "rpIdHash"],
    ["authenticatorData: 36 bytes", { authenticatorData: concat(sha256(utf8(APP_ID)), Uint8Array.of(0x40, 0, 0, 0)) }, "authenticatorData"],
  ];
  for (const [label, o, step] of cases) {
    assert.deepEqual(refusal(await mint({ ...o, sealedKey })), { status: 401, error: "assertion_invalid", step }, label);
  }
  // Made over other client data: the signature fails.
  const moved = JSON.stringify({ attestedKey: sealedKey, assertion: await signedOver(clientDataOf(c, { handles: 1 })), clientData: cd });
  assert.deepEqual(refusal(await post("/v1/mint", { body: moved })), { status: 401, error: "assertion_invalid", step: "signature" });
  // Not CBOR, or CBOR of the wrong shape.
  for (const [label, a, step] of [
    ["not CBOR", utf8("nope"), "signature"],
    ["an array", cbor([1]), "signature"],
    ["no signature", cbor(new Map([["authenticatorData", new Uint8Array(37)]])), "signature"],
    ["no authenticatorData", cbor(new Map([["signature", new Uint8Array(8)]])), "authenticatorData"],
  ] as const) {
    const body = JSON.stringify({ attestedKey: sealedKey, assertion: toB64url(a), clientData: cd });
    assert.deepEqual(refusal(await post("/v1/mint", { body })), { status: 401, error: "assertion_invalid", step }, label);
  }
});

test("mint: the assertion is checked before the client data", async () => {
  // Client data that breaks § 6.4 but whose assertion doesn't verify is refused at the assertion.
  const sealedKey = await attestedKey();
  const other = await keyFromLabel("P-256", "blind-relay tests: another App Attest key");
  const bad = clientDataOf(await challenge(), { v: 2 });
  assert.deepEqual(refusal(await mint({ sealedKey, key: other, clientData: bad })), { status: 401, error: "assertion_invalid", step: "signature" });
  assert.deepEqual(refusal(await mint({ sealedKey, clientData: bad })), { status: 400, error: "bad_request" });
});

test("mint: the request's own refusals, and the body is at most 4 KB", async () => {
  const good = JSON.parse(await mintBody());
  const cases: [string, string, number, string][] = [
    ["not JSON", "nope", 400, "bad_request"],
    ["no assertion", JSON.stringify({ ...good, assertion: undefined }), 400, "bad_request"],
    ["attestedKey a number", JSON.stringify({ ...good, attestedKey: 5 }), 400, "bad_request"],
    ["assertion not base64url", JSON.stringify({ ...good, assertion: `${good.assertion}!` }), 400, "bad_request"],
    ["attestedKey not base64url", JSON.stringify({ ...good, attestedKey: `${good.attestedKey}=` }), 401, "attested_key_invalid"],
  ];
  for (const [label, body, status, error] of cases) assert.deepEqual(refusal(await post("/v1/mint", { body })), { status, error }, label);
  const text = JSON.stringify(good);
  const pad = (n: number) => `${text.slice(0, -1)},"pad":"${"x".repeat(n - text.length - 9)}"}`;
  assert.equal((await post("/v1/mint", { body: pad(4096) })).status, 200);
  assert.deepEqual(refusal(await post("/v1/mint", { body: pad(4097) })), { status: 413, error: "too_large" });
});

test("mint: an attested key under the previous secret is re-sealed under the current one", async () => {
  const current = SEAL_KEY_CURRENT.split(":");
  // The relay before the rotation sealed it under key ID 1 (the vectors' previous secret).
  const before = { ...ENV, SEAL_KEY_CURRENT: ENV.SEAL_KEY_PREVIOUS, SEAL_KEY_PREVIOUS: undefined };
  const c0 = (await post("/v1/challenge", { env: before })).body!.challenge as string;
  const r0 = await attest({ clientData: clientDataOf(c0) }, before);
  assert.equal(r0.status, 200, r0.text);
  assert.equal(fromB64url(r0.body!.attestedKey as string)[1], 1);
  const r = await mint({ sealedKey: r0.body!.attestedKey as string });
  assert.equal(r.status, 200, r.text);
  assert.equal(fromB64url(r.body!.attestedKey as string)[1], Number(current[0]));
  // Once the previous secret is dropped, the old one is refused and the re-sealed one still opens.
  const after = { ...ENV, SEAL_KEY_PREVIOUS: undefined };
  assert.deepEqual(refusal(await mint({ sealedKey: r0.body!.attestedKey as string }, after)), { status: 401, error: "attested_key_invalid" });
  assert.equal((await mint({ sealedKey: r.body!.attestedKey as string }, after)).status, 200);
});

test("mint: a minted handle is pushed on day 59 and on day 60's last second, and is gone after it", async () => {
  const r = await mint();
  assert.equal(r.status, 200, r.text);
  const body = JSON.stringify({ pairs: [{ handle: (r.body!.handles as string[])[0], blob: toB64url(utf8("a blob")) }] });
  const at = async (now: number) => (await relay(authority.anchor, now, { fetch: () => Promise.resolve(new Response(null, { status: 200 })) })("/v1/push", { body })).body;
  assert.deepEqual(await at(NOW + 59 * 86400), { answers: ["accepted"], retryAfter: 0 });
  assert.deepEqual(await at(NOW + 60 * 86400), { answers: ["accepted"], retryAfter: 0 });
  assert.deepEqual(await at(NOW + 60 * 86400 + 1), { answers: ["gone"], retryAfter: 0 });
});

test("a challenge and an attested key under a retired key are refused as under an unknown one", async () => {
  // A relay with another seal key makes both. ENV's relay holds that key in neither setting.
  const other = { ...ENV, SEAL_KEY_CURRENT: `9:${Buffer.alloc(32, 9).toString("base64")}`, SEAL_KEY_PREVIOUS: undefined };
  const c = (await post("/v1/challenge", { env: other })).body!.challenge as string;
  const made = await attest({ clientData: clientDataOf(c) }, other);
  assert.equal(made.status, 200, made.text);
  const sealedKey = made.body!.attestedKey as string;
  const own = await attestedKey();
  for (const [label, env] of [["unknown", ENV], ["retired", { ...ENV, SEAL_KEYS_RETIRED: "9" }]] as [string, Env][]) {
    assert.deepEqual(refusal(await attest({ clientData: clientDataOf(c) }, env)), { status: 401, error: "challenge_invalid" }, `attest: ${label}`);
    assert.deepEqual(refusal(await mint({ sealedKey: own, clientData: clientDataOf(c) }, env)), { status: 401, error: "challenge_invalid" }, `mint: ${label}`);
    assert.deepEqual(refusal(await mint({ sealedKey }, env)), { status: 401, error: "attested_key_invalid" }, label);
  }
});

// ---------- configuration (§ 13) ----------

test("configuration: any bad setting answers 503 unavailable on every route, and nothing is sealed", async () => {
  const { SEAL_KEY_CURRENT: _c, ...noCurrent } = ENV;
  const { APP_IDS: _a, ...noApps } = ENV;
  const { APNS_KEY: _k, ...noApnsKey } = ENV;
  const { APNS_TEAM_ID: _t, ...noTeam } = ENV;
  const { APNS_KEY_ID: _i, ...noKeyId } = ENV;
  const cases: [string, Env][] = [
    ["no current seal secret", noCurrent],
    ["a current seal key ID of 0", { ...ENV, SEAL_KEY_CURRENT: `0:${SEAL_KEY_CURRENT.split(":")[1]}` }],
    ["a short seal secret", { ...ENV, SEAL_KEY_CURRENT: `2:${Buffer.alloc(31, 1).toString("base64")}` }],
    ["the same key ID with another secret", { ...ENV, SEAL_KEY_PREVIOUS: `2:${Buffer.alloc(32, 1).toString("base64")}` }],
    ["an empty previous setting", { ...ENV, SEAL_KEY_PREVIOUS: "" }],
    ["no APP_IDS", noApps],
    ["an empty APP_IDS", { ...ENV, APP_IDS: "" }],
    ["an app of another team", { ...ENV, APP_IDS: `${APP_ID},ZYXWV98765.com.example.other` }],
    ["an app ID with no bundle", { ...ENV, APP_IDS: "ABCDE12345." }],
    ["an app ID that is only a team", { ...ENV, APP_IDS: "ABCDE12345" }],
    ["no APNs key", noApnsKey],
    ["an APNs key that isn't base64", { ...ENV, APNS_KEY: "not a key" }],
    ["an APNs key that isn't P-256", { ...ENV, APNS_KEY: Buffer.alloc(64, 7).toString("base64") }],
    ["no team ID", noTeam],
    ["a lowercase team ID", { ...ENV, APNS_TEAM_ID: "abcde12345", APP_IDS: "abcde12345.com.example.pushapp" }],
    ["no APNs key ID", noKeyId],
    ["ALLOW_DEVELOPMENT yes", { ...ENV, ALLOW_DEVELOPMENT: "yes" }],
    ["ALLOW_NO_CATEGORY 1", { ...ENV, ALLOW_NO_CATEGORY: "1" }],
    ["ALLOWED_CATEGORIES with Apple's invalid 7", { ...ENV, ALLOWED_CATEGORIES: "2,4,7" }],
    ["ALLOWED_CATEGORIES with 0", { ...ENV, ALLOWED_CATEGORIES: "0,4" }],
    ["ALLOWED_CATEGORIES 256", { ...ENV, ALLOWED_CATEGORIES: "256" }],
    ["ALLOWED_CATEGORIES empty", { ...ENV, ALLOWED_CATEGORIES: "" }],
    ["ALLOWED_CATEGORIES words", { ...ENV, ALLOWED_CATEGORIES: "TestFlight" }],
    ["SEAL_KEYS_RETIRED with the current key's ID", { ...ENV, SEAL_KEYS_RETIRED: "2" }],
    ["SEAL_KEYS_RETIRED with the previous key's ID", { ...ENV, SEAL_KEYS_RETIRED: "1" }],
    ["SEAL_KEYS_RETIRED with a held key's ID among others", { ...ENV, SEAL_KEYS_RETIRED: "7,1,9" }],
    ["SEAL_KEYS_RETIRED with 0", { ...ENV, SEAL_KEYS_RETIRED: "0" }],
    ["SEAL_KEYS_RETIRED 256", { ...ENV, SEAL_KEYS_RETIRED: "256" }],
    ["SEAL_KEYS_RETIRED with a gap", { ...ENV, SEAL_KEYS_RETIRED: "7,,9" }],
    ["SEAL_KEYS_RETIRED with a trailing comma", { ...ENV, SEAL_KEYS_RETIRED: "7," }],
    ["SEAL_KEYS_RETIRED empty", { ...ENV, SEAL_KEYS_RETIRED: "" }],
    ["SEAL_KEYS_RETIRED a letter", { ...ENV, SEAL_KEYS_RETIRED: "a" }],
    ["SEAL_KEYS_RETIRED with a leading zero", { ...ENV, SEAL_KEYS_RETIRED: "07" }],
    ["SEAL_KEYS_RETIRED -1", { ...ENV, SEAL_KEYS_RETIRED: -1 }],
    ["SEND_BUDGET 0", { ...ENV, SEND_BUDGET: "0" }],
    ["SEND_BUDGET -1", { ...ENV, SEND_BUDGET: -1 }],
    ["MAX_OPEN 1.5", { ...ENV, MAX_OPEN: "1.5" }],
    ["a BASE_PATH with a trailing slash", { ...ENV, BASE_PATH: "/apns/" }],
    ["a BASE_PATH with no leading slash", { ...ENV, BASE_PATH: "apns" }],
  ];
  const body = await attestBody();
  for (const [label, env] of cases) {
    for (const [path, b] of [["/v1/challenge", undefined], ["/v1/attest", body], ["/v1/mint", "{}"], ["/v9/mint", "{}"], ["/elsewhere", undefined]] as const) {
      assert.deepEqual(refusal(await post(path, { body: b, env })), { status: 503, error: "unavailable" }, `${label}: ${path}`);
    }
  }
});

test("configuration: settings given as JSON values in vars, and the defaults", async () => {
  const env = { ...ENV, ALLOW_DEVELOPMENT: false, ALLOW_NO_CATEGORY: true, SEND_BUDGET: 48, MAX_OPEN: 100, APP_IDS: ` ${APP_ID} , ${APP_ID} ` };
  assert.equal((await post("/v1/challenge", { env })).status, 200);
  // A two-step rotation's middle state: the same key ID and the same secret in both settings.
  assert.equal((await post("/v1/challenge", { env: { ...ENV, SEAL_KEY_PREVIOUS: SEAL_KEY_CURRENT } })).status, 200);
  // Retired seal keys: a list, a list with spaces and repeats, and one JSON number. ENV has none: absent is fine.
  for (const retired of ["7", " 7 , 9 , 7 ", "3,255", 9]) {
    assert.equal((await post("/v1/challenge", { env: { ...ENV, SEAL_KEYS_RETIRED: retired } })).status, 200, String(retired));
  }
  // With no previous secret, that key's ID can be listed: the last step of a rotation.
  assert.equal((await post("/v1/challenge", { env: { ...ENV, SEAL_KEY_PREVIOUS: undefined, SEAL_KEYS_RETIRED: "1" } })).status, 200);
  // The APNs key may keep its line breaks.
  const wrapped = (ENV.APNS_KEY as string).replace(/(.{64})/g, "$1\n");
  assert.equal((await post("/v1/challenge", { env: { ...ENV, APNS_KEY: wrapped } })).status, 200);
});

// ---------- what an answer never holds ----------

test("errors never echo the request, and nothing is written to the console", async () => {
  const answers = [
    await post("/v1/attest", { body: JSON.stringify({ keyId: "SECRET-keyid", attestation: "SECRET-att", clientData: "SECRET-cd" }) }),
    await post("/v1/mint", { body: JSON.stringify({ attestedKey: "SECRETkey", assertion: "SECRETassertion", clientData: clientDataOf(await challenge()) }) }),
    await post("/v1/nothing-SECRET"),
    await post("/v1/challenge", { body: "SECRET" }),
    await attest({ clientData: clientDataOf(await challenge(), { apnsToken: "5ec2e7" }), nonce: sha256(utf8("x")) }),
  ];
  for (const a of answers) {
    assert.ok(a.status >= 400);
    assert.ok(!/SECRET|5ec2e7/i.test(a.text), a.text);
    assert.deepEqual(Object.keys(a.body!).filter((k) => !["error", "step", "supported"].includes(k)), []);
  }
  assert.deepEqual(consoleCalls, []);
});

test("an unexpected failure answers 500 internal, and says nothing more", async () => {
  const broken = relay({ subject: authority.anchor.subject, curve: "P-384", key: () => Promise.reject(new Error("SECRET")) } as never);
  const r = await broken("/v1/attest", { body: await attestBody() });
  assert.deepEqual(refusal(r), { status: 500, error: "internal" });
  assert.deepEqual(consoleCalls, []);
});
