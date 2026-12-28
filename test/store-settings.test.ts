// The settings of the two parts with a store (PROTOCOL.md § 20): every case of proof.json and ended.json, at both
// versions, and what each setting changes at `attest`, `mint` and `handles`.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { Env } from "../src/config.ts";
import { openHandle } from "../src/handle.ts";
import { readSealConfig } from "../src/seal.ts";
import { keyFromLabel, makeAttestation, makeAuthority, sha256, utf8 } from "./attest-kit.ts";
import { APP_ID, ENV, NOW, OTHER_LISTED_APP_ID } from "./relay-env.ts";
import { host, vectorEnv } from "./store-kit.ts";
import { senderKey } from "./v2-kit.ts";
import { loadVector, toB64url } from "./vectors.ts";

type Refusal = { settings: Env; status: number; error: string };
type Shared = {
  listedAppIds: string[];
  ring: Record<"current" | "previous", { keyId: number; secretHex: string }>;
  retiredKeyIds: number[];
  settingsCases: { cases: { name: string; settings: Env; expect: string; handleExpiresAt?: number }[] };
  notServed: Refusal & { routes: string[] };
};
type Mint = { route: string; request: object };
const proof = loadVector<Shared & { settings: Env; ticket: { ticket: string }; attestRefused: Refusal & { requests: Mint[] } }>("proof.json");
const ended = loadVector<Shared & { versions1: Refusal & { routes: string[]; supported: number[] } }>("ended.json");
const mints = loadVector<{ routes: { mints: Mint[] } }>("v2.json").routes.mints.slice(0, 2);

const UNAVAILABLE = { status: 503, error: "unavailable" };
const V1 = ["/v1/challenge", "/v1/attest", "/v1/mint", "/v1/push"];
const V2 = ["/v2/challenge", "/v2/attest", "/v2/mint", "/v2/push", "/v2/prove", "/v2/handles", "/v2/end", "/v2/nothing"];

for (const [file, v] of [["proof.json", proof], ["ended.json", ended]] as const) {
  test(`${file}: every settings case`, async () => {
    const h = host();
    for (const c of v.settingsCases.cases) {
      const env = { ...vectorEnv(v), ...c.settings };
      const says = async (path: string, e = env) => (await h.post(path, "{}", e)).says;
      for (const path of V1) {
        if (c.expect === "503 on every route") for (const e of [env, { ...env, VERSIONS: "1" }]) assert.deepEqual(await says(path, e), UNAVAILABLE, `${c.name}: ${path}`);
        else assert.notEqual((await says(path)).status, 503, `${c.name}: ${path}`);
      }
      for (const path of V2) {
        if (c.expect === "ok") assert.notEqual((await says(path)).status, 503, `${c.name}: ${path}`);
        else assert.deepEqual(await says(path), UNAVAILABLE, `${c.name}: ${path}`);
        if (c.expect !== "503 on every route") assert.deepEqual(await says(path, { ...env, VERSIONS: "1" }), { status: 404, error: "unknown_version", supported: [1] }, `${c.name}, VERSIONS 1: ${path}`);
      }
    }
  });

  test(`${file}: the routes of a part that is off are unknown`, async () => {
    const h = host();
    for (const path of v.notServed.routes) assert.deepEqual((await h.post(path, "{}", { ...vectorEnv(v), ...v.notServed.settings })).says, { status: v.notServed.status, error: v.notServed.error }, path);
    assert.deepEqual([h.calls, h.events.filter((e) => e !== "answer")], [[], []]);
  });
}

test("each part's routes come with its own setting alone", async () => {
  const h = host();
  const served = async (env: Env) => {
    const out = [];
    for (const path of ["/v2/prove", "/v2/handles", "/v2/end"]) out.push((await h.post(path, "{}", { ...vectorEnv(proof), ...env })).status);
    return out;
  };
  assert.deepEqual(await served(proof.settings), [400, 400, 404]);
  assert.deepEqual(await served({ ENDED_HANDLES: "true" }), [404, 404, 400]);
  assert.deepEqual(await served({ ...proof.settings, ENDED_HANDLES: true }), [400, 400, 400]);
  assert.deepEqual(await served({ APP_PROOFS: `${APP_ID}:attest` }), [404, 404, 404]);
});

test("ended.json: VERSIONS 1 with the list on serves no end", async () => {
  const { settings, routes, about: _, ...want } = ended.versions1 as typeof ended.versions1 & { about: string };
  for (const path of routes) assert.deepEqual((await host().post(path, "{}", { ...vectorEnv(ended), ...settings })).says, want);
});

/** The clock at which a handle that is good runs out, by the relay's own reading. */
async function expiryOf(handle: string) {
  const opened = await openHandle(readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!, handle, { now: NOW, appIds: null });
  assert.ok(opened.ok);
  return opened.handle.expiresAt;
}

test("ended.json: HANDLE_DAYS is the life of a handle from mint, at both versions, and from handles", async () => {
  for (const c of ended.settingsCases.cases.filter((c) => c.expect === "ok")) {
    const h = host();
    const asks: [string, object, Env][] = [
      ...mints.map((m): [string, object, Env] => [m.route, m.request, vectorEnv(ended)]),
      ["/v2/handles", { ticket: proof.ticket.ticket }, { ...vectorEnv(proof), ...proof.settings }],
    ];
    for (const [path, body, env] of asks) {
      const r = await h.post(path, body, { ...env, ...c.settings });
      assert.equal(r.status, 200, r.text);
      assert.equal(r.body!.handleExpiresAt, c.handleExpiresAt, `${c.name}: ${path}`);
      for (const handle of r.body!.handles as string[]) assert.equal(await expiryOf(handle), c.handleExpiresAt);
    }
  }
});

test("proof.json: an app whose proof is push alone has no mint, at either version", async () => {
  const { requests, settings, status, error } = proof.attestRefused;
  assert.deepEqual(requests.map((r) => r.route), ["/v2/mint", "/v1/mint"]);
  const h = host();
  for (const { route, request } of requests) {
    assert.deepEqual((await h.post(route, request, { ...vectorEnv(proof), ...settings })).says, { status, error }, route);
    for (const both of ["attest", "attest+push"]) assert.equal((await h.post(route, request, { ...vectorEnv(proof), ...settings, APP_PROOFS: `${APP_ID}:${both}` })).status, 200, `${route}: ${both}`);
  }
});

test("and no attest: it is refused where an app that isn't listed is, after x5c and the nonce", async () => {
  const authority = await makeAuthority(NOW);
  const key = await keyFromLabel("P-256", "blind-relay tests: an App Attest key, push alone");
  const h = host({ anchor: authority.anchor });
  const env: Env = { ...ENV, VERSIONS: "1,2", APP_IDS: `${APP_ID},${OTHER_LISTED_APP_ID}`, PROOF_ALERT: `{"body":"a"}` };
  const attest = async (version: 1 | 2, more: Env, o: { nonce?: Uint8Array; appId?: string } = {}) => {
    const { challenge } = (await h.post(`/v${version}/challenge`, "{}", env)).body as { challenge: string };
    const clientData = JSON.stringify({ v: version, challenge, apnsToken: "ab".repeat(32), apnsEnvironment: "production", ...(version === 1 ? { handles: 1 } : { senderKeys: [toB64url(senderKey("push alone").publicKey)] }) });
    const { attestation, keyId } = await makeAttestation({ authority, key, clientDataHash: sha256(utf8(clientData)), appId: o.appId ?? APP_ID, now: NOW, nonce: o.nonce });
    const r = await h.post(`/v${version}/attest`, { keyId: toB64url(keyId), attestation: toB64url(attestation), clientData }, { ...env, ...more });
    return r.status === 200 ? 200 : r.says;
  };
  const alone = { APP_PROOFS: `${APP_ID}:push` };
  for (const version of [1, 2] as const) {
    assert.deepEqual(await attest(version, alone), { status: 403, error: "app_not_allowed" });
    assert.deepEqual(await attest(version, alone, { nonce: new Uint8Array(32) }), { status: 401, error: "attestation_invalid", step: "nonce" }, "two faults: the first check that fails");
    assert.equal(await attest(version, alone, { appId: OTHER_LISTED_APP_ID }), 200, "another app isn't touched");
    assert.equal(await attest(version, { APP_PROOFS: `${APP_ID}:attest+push` }), 200);
    // And with no app at all that may attest.
    assert.deepEqual(await attest(version, { APP_PROOFS: `${APP_ID}:push,${OTHER_LISTED_APP_ID}:push` }), { status: 403, error: "app_not_allowed" });
  }
});
