// Ending a handle (PROTOCOL.md § 21), end to end over all of ended.json: `end`, and both push routes with the list.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { Env } from "../src/config.ts";
import { fingerprintOf, untilOf } from "../src/ended.ts";
import { readSealConfig, seal } from "../src/seal.ts";
import { ENV, NOW, relay } from "./relay-env.ts";
import { host, vectorEnv } from "./store-kit.ts";
import { apple, handleOf, QUIET, SILENT, tokenHex, V2 } from "./v2-kit.ts";
import { APPLE_ROOT } from "../src/appattest.ts";
import { hex, loadVector, unhex } from "./vectors.ts";

type End = { name: string; request: { handle: string; apnsToken: string }; storeFails?: true; storeCalls: object[]; status: number; answer: object };
type Push = {
  name: string;
  route: string;
  settings: { PUSH_TYPES?: string; SEALED_ONLY?: boolean; OUTER_ALERT?: string | null; sendBudget: number; maxOpen: number };
  storeFails?: true;
  request: object;
  looks: string[][];
  appleRequests: { url: string; body: string }[];
  response: { results?: Record<string, unknown>[]; answers?: string[]; retryAfter?: number };
};
const v = loadVector<{
  listedAppIds: string[];
  ring: Record<"current" | "previous", { keyId: number; secretHex: string }>;
  retiredKeyIds: number[];
  fingerprint: { handle: string; fingerprint: string; untils: { expiresAt: number; until: number }[] };
  end: { cases: End[]; requestRefusals: { name: string; body?: string; status: number; answer: object }[] };
  pushes: { list: string[]; cases: Push[] };
}>("ended.json");
const env: Env = { ...vectorEnv(v), ENDED_HANDLES: "true" };
const good = v.end.cases[0].request;
const ON = { ...V2, ENDED_HANDLES: "true" };

// ---------- end ----------

test("ended.json: the fingerprint and until", async () => {
  assert.equal(hex(await fingerprintOf(v.fingerprint.handle)), v.fingerprint.fingerprint);
  for (const { expiresAt, until } of v.fingerprint.untils) assert.equal(untilOf(expiresAt), until);
});

for (const c of v.end.cases) {
  test(`ended.json: end: ${c.name}`, async () => {
    for (const store of c.storeFails ? (["throws", "hangs", "none"] as const) : (["works"] as const)) {
      const h = host({ store });
      const r = await h.post("/v2/end", c.request, env);
      assert.deepEqual(r.says, { status: c.status, ...c.answer }, store);
      if (store !== "none") assert.deepEqual(h.asked(), c.storeCalls, store);
      await h.settle();
      assert.deepEqual(h.sent, []);
    }
  });
}

test("ended.json: end: what refuses the request", async () => {
  for (const c of v.end.requestRefusals) {
    const h = host();
    assert.deepEqual((await h.post("/v2/end", c.body ?? { ...good, handle: "A".repeat(4096) }, env)).says, { status: c.status, ...c.answer }, c.name);
    assert.deepEqual(h.calls, []);
  }
});

test("a wrong token ends nothing, and the right one ends the handle at both push routes, and no other", async () => {
  const h = host();
  const [one, two] = [await handleOf("end"), await handleOf("end")];
  const push = async (handle: string) => {
    const a = (await h.post("/v1/push", { pairs: [{ handle, blob: "AA" }] }, ON)).body!.answers as string[];
    const b = (await h.post("/v2/push", { notifications: [{ handle, headers: QUIET, payload: SILENT }] }, ON)).body!.results as Record<string, unknown>[];
    return [a[0], b[0].error ?? b[0].status];
  };
  const end = async (apnsToken: string) => (await h.post("/v2/end", { handle: one, apnsToken }, ON)).says;
  assert.deepEqual(await end(tokenHex("another")), { status: 200 });
  assert.deepEqual(await push(one), ["accepted", 200]);
  assert.equal(h.memory.ended.size, 0);
  assert.deepEqual(await end(tokenHex("end")), { status: 200 });
  assert.deepEqual(await push(one), ["gone", "handle_dead"]);
  assert.deepEqual(await push(two), ["accepted", 200]);
});

test("the store forgets after an add alone, and an answer never waits for it", async () => {
  for (const finishes of [true, false]) {
    const h = host({ finishes, store: { forget: () => new Promise(() => {}) } });
    assert.equal((await h.post("/v2/end", { ...good, apnsToken: "00" }, env)).status, 200);
    assert.equal((await h.post("/v2/end", good, env)).status, 200);
    await h.settle();
    await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(h.calls.map((c) => c.call), ["look up", "add", "forget"]);
    assert.ok(h.events.lastIndexOf("answer") < h.events.indexOf("forget"));
  }
});

// ---------- a push, with the list ----------

/** What a vector's case gives, at VERSIONS `versions`. */
async function pushed(c: Push, versions: string, store?: "throws" | "hangs" | "none") {
  const h = host({ store });
  for (const f of v.pushes.list) h.memory.ended.set(f, Number.MAX_SAFE_INTEGER);
  const { sendBudget, maxOpen, OUTER_ALERT, ...rest } = c.settings;
  const r = await h.post(c.route, c.request, { ...env, ...rest, ...(OUTER_ALERT && { OUTER_ALERT }), SEND_BUDGET: sendBudget, MAX_OPEN: maxOpen, VERSIONS: versions });
  return { h, r };
}

for (const c of v.pushes.cases) {
  test(`ended.json: ${c.route}: ${c.name}`, async () => {
    for (const versions of c.route === "/v1/push" ? ["1", "1,2"] : ["1,2"]) {
      for (const store of c.storeFails ? (["throws", "hangs", "none"] as const) : [undefined]) {
        const { h, r } = await pushed(c, versions, store);
        assert.equal(r.status, 200, r.text);
        const { results, ...v1 } = r.body as Push["response"];
        // Apple's `apns-id` is the stand-in's own, so it is compared in test/v2-push.test.ts.
        const bare = (list?: Record<string, unknown>[]) => list?.map(({ "apns-id": _, ...x }) => x);
        assert.deepEqual(bare(results), bare(c.response.results));
        if (!results) assert.deepEqual(v1, c.response);
        if (store !== "none") assert.deepEqual(h.calls, c.looks.map((fingerprints) => ({ call: "look up", fingerprints })));
        assert.deepEqual(h.sent.map(({ url, body }) => ({ url, body })), c.appleRequests.map(({ url, body }) => ({ url, body })));
      }
    }
  });
}

test("a list that answers with what nobody could have asked about, or with no list, can't be read", async () => {
  const handle = await handleOf("odd list");
  for (const answer of [undefined, null, {}, [null], ["00"], [new Uint8Array(5)]]) {
    const h = host({ store: { findEnded: async () => answer as Uint8Array[] } });
    assert.deepEqual((await h.post("/v1/push", { pairs: [{ handle, blob: "AA" }] }, ON)).body, { answers: ["again"], retryAfter: 60 }, JSON.stringify(answer));
    assert.deepEqual(h.sent, []);
  }
});

test("a hundred handles are one look", async () => {
  const pairs = await Promise.all(Array.from({ length: 100 }, async (_, i) => ({ handle: await handleOf(`one look ${i}`), blob: "AA" })));
  const h = host();
  const r = await h.post("/v1/push", { pairs }, ON);
  assert.equal((r.body!.answers as string[]).filter((a) => a === "accepted").length, 48);
  assert.deepEqual(h.calls.map((c) => c.call === "look up" && c.fingerprints.length), [100]);
});

test("with the list on and empty, every push vector of v1 and v2 is as with it off; and with it off, no store is asked", async () => {
  const v1 = loadVector<{ listedAppIds: string[]; ring: never; retiredKeyIds: number[]; cases: { name: string; sendBudget: number; maxOpen: number; request: object; appleStub: Record<string, never>; response: object }[] }>("push.json");
  const v2 = loadVector<{ pushes: { name: string; settings: Push["settings"]; request: object; appleStub?: Record<string, never> }[] }>("v2.json");
  const asks: [string, string, object, Record<string, never>, Env][] = [
    ...v1.cases.map((c): [string, string, object, Record<string, never>, Env] => [c.name, "/v1/push", c.request, c.appleStub, { ...vectorEnv(v1), SEND_BUDGET: c.sendBudget, MAX_OPEN: c.maxOpen }]),
    ...v2.pushes.map((c): [string, string, object, Record<string, never>, Env] => {
      const { sendBudget, maxOpen, OUTER_ALERT, ...rest } = c.settings;
      return [c.name, "/v2/push", c.request, c.appleStub ?? {}, { ...vectorEnv(v), ...rest, ...(OUTER_ALERT && { OUTER_ALERT }), SEND_BUDGET: sendBudget, MAX_OPEN: maxOpen }];
    }),
  ];
  for (const [name, path, body, replies, e] of asks) {
    const [off, on] = [host({ replies }), host({ replies })];
    const a = await off.post(path, body, e);
    const b = await on.post(path, body, { ...e, ENDED_HANDLES: "true" });
    assert.equal(a.status, 200, name);
    assert.equal(a.text, b.text, name);
    assert.deepEqual(off.sent, on.sent, name);
    assert.deepEqual([off.calls.length, on.calls.length <= 1], [0, true], name);
  }
});

// ---------- the longest handle ----------

test("a string too long to be a handle is refused before it is decoded or opened, and v1 answers as ever but for a newer layout", async () => {
  const dead = { answers: ["gone"], retryAfter: 0 };
  const later = { answers: ["again"], retryAfter: 60 };
  const header = (seal: number, keyId: number) => Buffer.from([seal, keyId, 0]).toString("base64url");
  const long = (first: string, tail = "A") => first + "A".repeat(775 - first.length - tail.length) + tail;
  const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!;
  const newerLayout = Buffer.from(await seal(ring, "handle", new Uint8Array(600).fill(3, 0, 1))).toString("base64url");
  // What v1.1.0 answers for each, but the last: by the header alone where that settles it, and else that it doesn't open.
  const cases: [string, string, object][] = [
    ["a header that is good", long(header(1, 2)), dead],
    ["seal version 0", long(header(0, 2)), dead],
    ["a newer seal version", long(header(2, 2)), later],
    ["a key ID the relay doesn't hold", long(header(1, 9)), later],
    ["a retired key ID", long(header(1, 4)), dead],
    ["a newer seal version, but not base64url", long(header(2, 2), "="), dead],
    ["a newer seal version, with a letter of another alphabet inside", header(2, 2) + "+".repeat(1000), dead],
    ["a newer seal version, with spare bits set", long(header(2, 2), "B"), dead],
    ["a newer seal version, of a length that base64url hasn't", long(header(2, 2)) + "AA", dead],
    ["very long", long(header(1, 2)) + "A".repeat(400_000), dead],
    // The one that v1.1.0 answers `again`: the header can't tell a newer layout, which only opening it shows. No relay
    // makes such a handle, as a layout this long takes a new seal version too (§ 14.2).
    ["a newer layout under a header that is good", newerLayout, dead],
  ];
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const { decrypt } = proto;
  const opens: number[] = [];
  proto.decrypt = function (this: SubtleCrypto, a: SubtleCryptoEncryptAlgorithm, k: CryptoKey, d: ArrayBufferView) { opens.push(d.byteLength); return decrypt.call(this, a, k, d); } as typeof decrypt;
  try {
    const post = relay(APPLE_ROOT, NOW, { fetch: apple().fetch });
    const e = { ...ENV, VERSIONS: "1,2", SEAL_KEYS_RETIRED: "4" };
    for (const [name, handle, want] of cases) {
      assert.ok(handle.length > 774, name);
      assert.deepEqual((await post("/v1/push", { env: e, body: JSON.stringify({ pairs: [{ handle, blob: "AA" }] }) })).body, want, name);
      const r = await post("/v2/push", { env: e, body: JSON.stringify({ notifications: [{ handle, headers: {}, payload: "" }] }) });
      assert.deepEqual(r.body, { results: [want === later ? { error: "try_again", retryAfter: 60 } : { error: "handle_dead" }] }, name);
    }
    assert.deepEqual(opens, [], "nothing was opened");
  } finally {
    proto.decrypt = decrypt;
  }
});

test("the longest handle there is still opens", async () => {
  const { packHandle, sealHandle } = await import("../src/handle.ts");
  const appId = `ABCDE12345.${"a".repeat(244)}`;
  const fields = { expiresAt: NOW, apnsEnvironment: "production" as const, appId, token: new Uint8Array(255).fill(7), senderKey: unhex("01".repeat(32)) };
  assert.equal(packHandle(fields).length, 550);
  const handle = await sealHandle(readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!, fields);
  assert.equal(handle.length, 774);
  const r = await relay(APPLE_ROOT, NOW, { fetch: apple().fetch })("/v1/push", { env: { ...ENV, APP_IDS: appId }, body: JSON.stringify({ pairs: [{ handle, blob: "AA" }] }) });
  assert.deepEqual(r.body, { answers: ["accepted"], retryAfter: 0 });
});
