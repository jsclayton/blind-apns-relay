// The App Attest verifier against real attestations and an assertion (test/fixtures/app-attest/), and
// Apple's pinned root.

import assert from "node:assert/strict";
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { APPLE_APP_ATTEST_ROOT_PEM, APPLE_ROOT, type AttestPolicy, verifyAssertion, verifyAttestation } from "../src/appattest.ts";
import { pemToDer } from "../src/x509.ts";
import { sha256, utf8 } from "./attest-kit.ts";

const dir = join(import.meta.dirname, "fixtures/app-attest");
const fixture = <T>(name: string): T => JSON.parse(readFileSync(join(dir, name), "utf8")) as T;
const b64 = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

type AttestationFixture = { attestation: string; challenge: string; keyId: string };

const ALL: AttestPolicy = { allowDevelopment: true, allowedCategories: new Set([1, 2, 3, 4, 5]), allowNoCategory: true };
const DEFAULT: AttestPolicy = { allowDevelopment: false, allowedCategories: new Set([2, 4]), allowNoCategory: true };

const cases = [
  {
    name: "node-app-attest, development",
    file: "attestation-development.json",
    appId: "V8H6LQ9448.io.uebelacker.AppAttestExample",
    at: "2024-02-04T00:00:00Z",
    leafExpires: "2025-01-08T06:21:06Z",
    clientDataHash: (f: AttestationFixture) => sha256(b64(f.challenge)),
    expect: { environment: "development", category: 0 },
  },
  {
    name: "node-app-attest, production",
    file: "attestation-production.json",
    appId: "V8H6LQ9448.io.uebelacker.AppAttestExample",
    at: "2024-02-07T00:00:00Z",
    leafExpires: "2024-12-21T12:42:56Z",
    clientDataHash: (f: AttestationFixture) => sha256(b64(f.challenge)),
    expect: { environment: "production", category: 0 },
  },
] as const;

const seconds = (iso: string) => Date.parse(iso) / 1000;

async function check(c: (typeof cases)[number], o: { now?: number; policy?: AttestPolicy; appIds?: string[]; keyId?: Uint8Array; clientDataHash?: Uint8Array; attestation?: Uint8Array } = {}) {
  const f = fixture<AttestationFixture>(c.file);
  const appIds = o.appIds ?? [c.appId];
  return verifyAttestation({
    attestation: o.attestation ?? b64(f.attestation),
    clientDataHash: o.clientDataHash ?? c.clientDataHash(f),
    keyId: o.keyId ?? b64(f.keyId),
    apps: appIds.map((appId) => ({ appId, rpIdHash: sha256(utf8(appId)) })),
    policy: o.policy ?? ALL,
    now: o.now ?? seconds(c.at),
    anchor: APPLE_ROOT,
  });
}

test("Apple's root is the one Apple publishes", () => {
  const der = pemToDer(APPLE_APP_ATTEST_ROOT_PEM);
  assert.equal(createHash("sha256").update(der).digest("hex").toUpperCase(), "1CB9823BA28BA6AD2D33A006941DE2AE4F513EF1D4E831B9F7E0FA7B6242C932");
  assert.equal(APPLE_ROOT.curve, "P-384");
});

for (const c of cases) {
  test(`attestation verifies: ${c.name}`, async () => {
    const f = fixture<AttestationFixture>(c.file);
    const r = await check(c);
    assert.ok(r.ok, JSON.stringify(r));
    assert.equal(r.attested.appId, c.appId);
    assert.equal(r.attested.environment, c.expect.environment);
    assert.equal(r.attested.category, c.expect.category);
    assert.deepEqual(sha256(r.attested.publicKey), b64(f.keyId));
  });

  test(`attestation refused: ${c.name}`, async () => {
    const f = fixture<AttestationFixture>(c.file);
    const at = seconds(c.at);
    const flipped = b64(f.attestation);
    flipped[600] ^= 1; // inside the leaf certificate
    const refusals: [string, Awaited<ReturnType<typeof check>>, unknown][] = [
      ["today, long after the leaf expired", await check(c, { now: seconds("2026-12-01T00:00:00Z") }), { step: "x5c" }],
      ["a second after the leaf expired", await check(c, { now: seconds(c.leafExpires) + 1 }), { step: "x5c" }],
      ["a changed byte in the leaf", await check(c, { attestation: flipped }), { step: "x5c" }],
      ["another challenge", await check(c, { clientDataHash: sha256(utf8("another challenge")) }), { step: "nonce" }],
      ["another key ID", await check(c, { keyId: sha256(utf8("another key")) }), { step: "keyId" }],
      ["an unlisted app", await check(c, { appIds: ["ABCDE12345.com.example.pushapp"] }), "app_not_allowed"],
      ["the relay's default policy", await check(c, { policy: DEFAULT }), c.expect.environment === "development" ? "app_not_allowed" : "ok"],
      ["no category refused", await check(c, { policy: { ...ALL, allowNoCategory: false } }), c.expect.category === 0 ? "app_not_allowed" : "ok"],
    ];
    assert.ok((await check(c, { now: seconds(c.leafExpires) })).ok, "valid up to and including its last second");
    assert.ok((await check(c, { now: at, appIds: ["ABCDE12345.com.example.pushapp", c.appId] })).ok, "found among several listed apps");
    for (const [label, r, want] of refusals) {
      const got = r.ok ? "ok" : r.refusal === "app_not_allowed" ? "app_not_allowed" : { step: r.step };
      assert.deepEqual(got, want, label);
    }
  });
}

type AssertionFixture = { assertion: string; publicKeyPem: string; clientData: string; appId: string; counter: number };

test("assertion verifies: node-app-attest", async () => {
  const f = fixture<AssertionFixture>("assertion.json");
  const jwk = createPublicKey(f.publicKeyPem).export({ format: "jwk" });
  const point = Uint8Array.of(4, ...Buffer.from(jwk.x!, "base64url"), ...Buffer.from(jwk.y!, "base64url"));
  const verify = (o: { clientData?: string; appId?: string; publicKey?: Uint8Array; assertion?: Uint8Array } = {}) =>
    verifyAssertion({
      assertion: o.assertion ?? b64(f.assertion),
      clientDataHash: sha256(utf8(o.clientData ?? f.clientData)),
      publicKey: o.publicKey ?? point,
      rpIdHash: sha256(utf8(o.appId ?? f.appId)),
    });
  assert.deepEqual(await verify(), { ok: true, counter: f.counter });
  assert.equal(b64(f.assertion).length, 141);
  assert.deepEqual(await verify({ clientData: `${f.clientData} ` }), { ok: false, step: "signature" });
  assert.deepEqual(await verify({ appId: "ABCDE12345.com.example.pushapp" }), { ok: false, step: "rpIdHash" });
  const other = Uint8Array.from(point);
  other[64] ^= 1; // a point that isn't on the curve
  assert.deepEqual(await verify({ publicKey: other }), { ok: false, step: "signature" });
});
