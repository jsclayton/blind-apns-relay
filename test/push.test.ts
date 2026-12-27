// The push route (PROTOCOL.md § 8), end to end, with a stand-in for Apple: local `workerd` speaks only HTTP/1.1,
// which APNs closes, so no test ever reaches Apple.

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { type ApnsFetch, answerFor, MAX_CONCURRENT_SENDS } from "../src/apns.ts";
import type { Env } from "../src/config.ts";
import { type ApnsEnvironment, HANDLE_LIFE_S, sealHandle } from "../src/handle.ts";
import { APPLE_ROOT } from "../src/appattest.ts";
import { readSealConfig, SealRing } from "../src/seal.ts";
import { APP_ID, ENV, NOW, OTHER_LISTED_APP_ID, relay } from "./relay-env.ts";
import { fromB64url, hex, loadVector, toB64, toB64url, unhex } from "./vectors.ts";

type AppleStub = { status: number; reason?: string } | { network: string };
type Sent = { url: string; headers: Record<string, string>; body: string };
type PushCase = {
  name: string;
  sendBudget: number;
  maxOpen: number;
  request: { pairs: { handle: string; blob: string }[] };
  notes: string[];
  appleStub: Record<string, AppleStub>;
  appleRequests: (Sent & { pair: number; appleAnswers: AppleStub })[];
  response: { answers: string[]; retryAfter: number };
};
type PushVector = {
  now: number;
  listedAppIds: string[];
  ring: { current: { keyId: number; secretHex: string }; previous: { keyId: number; secretHex: string } };
  retiredKeyIds: number[];
  cases: PushCase[];
  requestRefusals: { pair: { handle: string; blob: string }; cases: { name: string; body?: string; status: number; error: string }[] };
};
const v = loadVector<PushVector>("push.json");

const VECTOR_ENV: Env = {
  ...ENV,
  APP_IDS: v.listedAppIds.join(","),
  // Test keys only: push.json's seal secrets, made for the vectors and never used anywhere real.
  SEAL_KEY_CURRENT: `${v.ring.current.keyId}:${toB64(unhex(v.ring.current.secretHex))}`,
  SEAL_KEY_PREVIOUS: `${v.ring.previous.keyId}:${toB64(unhex(v.ring.previous.secretHex))}`,
  SEAL_KEYS_RETIRED: v.retiredKeyIds.join(","),
};

/** A stand-in for Apple: answers each device token from `stub`, and records every request in the order it starts. */
function apple(stub: Record<string, AppleStub | ((signal: AbortSignal) => Promise<Response>)>) {
  const sent: Sent[] = [];
  const fetch: ApnsFetch = async (url, init) => {
    sent.push({ url, headers: Object.fromEntries(new Headers(init.headers)), body: init.body as string });
    const a = stub[url.slice(url.lastIndexOf("/") + 1)];
    if (!a) throw new Error("no stub for this token");
    if (typeof a === "function") return a(init.signal!);
    if ("network" in a) throw new TypeError("network connection lost");
    return new Response(a.reason ? JSON.stringify({ reason: a.reason }) : null, { status: a.status, headers: { "apns-id": "00000000-0000-0000-0000-000000000000" } });
  };
  return { fetch, sent };
}

const pushAt = (fetch: ApnsFetch, extra: { sendDeadlineMs?: number } = {}) => relay(APPLE_ROOT, NOW, { fetch, ...extra });

// Nothing the relay does is written to the console (§ 11). Every test here runs with the console watched,
// and the last test checks it stayed silent.
const consoleCalls: string[] = [];
const originals = new Map<string, unknown>();
before(() => {
  for (const m of ["log", "info", "warn", "error", "debug", "trace"] as const) {
    originals.set(m, console[m]);
    console[m] = (..._args: unknown[]) => {
      consoleCalls.push(m);
    };
  }
});
after(() => {
  for (const [m, f] of originals) (console as unknown as Record<string, unknown>)[m] = f;
});

// ---------- the vectors ----------

for (const c of v.cases) {
  test(`push vector: ${c.name}`, async () => {
    const a = apple(c.appleStub);
    const post = pushAt(a.fetch);
    const env = { ...VECTOR_ENV, SEND_BUDGET: String(c.sendBudget), MAX_OPEN: String(c.maxOpen) };
    const r = await post("/v1/push", { body: JSON.stringify(c.request), env });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.headers.get("content-type"), "application/json");
    assert.equal(r.headers.get("cache-control"), "no-store");
    assert.deepEqual(r.body, c.response);
    for (let i = 0; i < c.notes.length; i++) assert.equal((r.body!.answers as string[])[i], c.response.answers[i], `pair ${i}: ${c.notes[i]}`);
    // The requests to Apple, byte for byte, in order of first appearance: one per device in the window.
    assert.deepEqual(
      a.sent,
      c.appleRequests.map(({ url, headers, body }) => ({ url, headers, body })),
    );
  });
}

test("push vector: the request's own refusals", async () => {
  const a = apple({});
  const post = pushAt(a.fetch);
  const pair = v.requestRefusals.pair;
  for (const c of v.requestRefusals.cases) {
    let body = c.body;
    if (body === undefined && c.error === "too_many_pairs") body = JSON.stringify({ pairs: Array.from({ length: 101 }, () => pair) });
    if (body === undefined && c.error === "too_large") body = JSON.stringify({ pairs: [{ handle: pair.handle, blob: "A".repeat(524288) }] });
    assert.ok(body !== undefined, c.name);
    const r = await post("/v1/push", { body, env: VECTOR_ENV });
    assert.deepEqual({ status: r.status, body: r.body }, { status: c.status, body: { error: c.error } }, c.name);
  }
  assert.deepEqual(a.sent, [], "nothing is sent for a refused request");
});

// ---------- handles for the tests below ----------

const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string, SEAL_KEY_PREVIOUS: ENV.SEAL_KEY_PREVIOUS as string })!;
const tokenOf = (n: number) => {
  const t = new Uint8Array(32);
  t[0] = 0x7e;
  new DataView(t.buffer).setUint32(28, n);
  return t;
};
const handleFor = (n: number, o: { apnsEnvironment?: ApnsEnvironment; appId?: string; expiresAt?: number } = {}) =>
  sealHandle(ring, { expiresAt: o.expiresAt ?? NOW + HANDLE_LIFE_S, apnsEnvironment: o.apnsEnvironment ?? "production", appId: o.appId ?? APP_ID, token: tokenOf(n) });
const blobOf = (bytes: number, fill = 0x5a) => toB64url(new Uint8Array(bytes).fill(fill));
const BLOB = blobOf(481);
const ok = (n: number) => ({ [hex(tokenOf(n))]: { status: 200 } as AppleStub });

// ---------- dedupe ----------

test("dedupe: the key is (environment, app ID, token); the same token in another environment or app is another device", async () => {
  const a = apple(ok(1));
  const env = { ...ENV, APP_IDS: `${APP_ID},${OTHER_LISTED_APP_ID}` };
  const pairs = [
    { handle: await handleFor(1), blob: BLOB },
    { handle: await handleFor(1, { apnsEnvironment: "development" }), blob: BLOB },
    { handle: await handleFor(1, { appId: OTHER_LISTED_APP_ID }), blob: BLOB },
    { handle: await handleFor(1), blob: blobOf(481, 0x11) },
  ];
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }), env });
  assert.deepEqual(r.body, { answers: ["accepted", "accepted", "accepted", "accepted"], retryAfter: 0 });
  assert.deepEqual(
    a.sent.map((s) => [new URL(s.url).host, s.headers["apns-topic"]]),
    [
      ["api.push.apple.com", "com.example.pushapp"],
      ["api.sandbox.push.apple.com", "com.example.pushapp"],
      ["api.push.apple.com", "com.example.second"],
    ],
  );
  // The duplicate's own blob is never sent: only the first pair's.
  assert.ok(a.sent.every((s) => s.body.includes(BLOB)));
});

test("dedupe: a duplicate inside the window takes its first pair's answer, whatever Apple said", async () => {
  const cases: [AppleStub, string, number][] = [
    [{ status: 200 }, "accepted", 0],
    [{ status: 410, reason: "Unregistered" }, "gone", 0],
    [{ status: 413, reason: "PayloadTooLarge" }, "refused", 0],
    [{ status: 503, reason: "ServiceUnavailable" }, "again", 60],
    [{ status: 429, reason: "TooManyRequests" }, "again", 1200],
    [{ network: "reset" }, "again", 60],
  ];
  for (const [stub, answer, retryAfter] of cases) {
    const a = apple({ [hex(tokenOf(2))]: stub });
    const pairs = [{ handle: await handleFor(2), blob: BLOB }, { handle: await handleFor(2), blob: BLOB }, { handle: await handleFor(2), blob: BLOB }];
    const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }) });
    assert.deepEqual(r.body, { answers: [answer, answer, answer], retryAfter }, JSON.stringify(stub));
    assert.equal(a.sent.length, 1, "one push per device");
  }
});

test("dedupe: the answer never says which pairs past the window share a device", async () => {
  // Window of 2: a device sent in the window, then its duplicate and a new device past it. Both answer again.
  const a = apple({ ...ok(3), ...ok(4), ...ok(5) });
  const env = { ...ENV, SEND_BUDGET: "2" };
  const pairs = [
    { handle: await handleFor(3), blob: BLOB },
    { handle: await handleFor(4), blob: BLOB },
    { handle: await handleFor(3), blob: BLOB },
    { handle: await handleFor(5), blob: BLOB },
  ];
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }), env });
  assert.deepEqual(r.body, { answers: ["accepted", "accepted", "again", "again"], retryAfter: 0 });
  assert.equal(a.sent.length, 2);
});

// ---------- Apple's answers ----------

test("apple: each status maps to accepted, gone, refused or again (§ 8.3's table)", () => {
  const rows: [Parameters<typeof answerFor>[0], string, number][] = [
    [{ status: 200, reason: null }, "accepted", 0],
    [{ status: 410, reason: "Unregistered" }, "gone", 0],
    [{ status: 410, reason: "ExpiredToken" }, "gone", 0],
    [{ status: 410, reason: null }, "gone", 0],
    [{ status: 400, reason: "BadDeviceToken" }, "gone", 0],
    [{ status: 400, reason: "DeviceTokenNotForTopic" }, "gone", 0],
    [{ status: 400, reason: "MissingDeviceToken" }, "gone", 0],
    [{ status: 413, reason: "PayloadTooLarge" }, "refused", 0],
    [{ status: 413, reason: null }, "refused", 0],
    [{ status: 400, reason: "PayloadEmpty" }, "refused", 0],
    [{ status: 429, reason: "TooManyRequests" }, "again", 1200],
    [{ status: 429, reason: "TooManyProviderTokenUpdates" }, "again", 60],
    [{ status: 429, reason: null }, "again", 60],
    [{ status: 400, reason: "BadTopic" }, "again", 60],
    [{ status: 400, reason: "TopicDisallowed" }, "again", 60],
    [{ status: 400, reason: null }, "again", 60],
    [{ status: 403, reason: "ExpiredProviderToken" }, "again", 60],
    [{ status: 403, reason: "InvalidProviderToken" }, "again", 60],
    [{ status: 404, reason: "BadPath" }, "again", 60],
    [{ status: 405, reason: "MethodNotAllowed" }, "again", 60],
    [{ status: 500, reason: "InternalServerError" }, "again", 60],
    [{ status: 503, reason: "ServiceUnavailable" }, "again", 60],
    [{ status: 502, reason: null }, "again", 60],
    [{ status: 201, reason: null }, "again", 60],
    [{ network: true }, "again", 60],
  ];
  for (const [apple, answer, retryAfter] of rows) assert.deepEqual(answerFor(apple), { answer, retryAfter }, JSON.stringify(apple));
});

test("apple: an answer whose body isn't JSON, or can't be read, is read with no reason", async () => {
  const t = hex(tokenOf(6));
  // A 400 with no readable reason is "any other 400": again. A 410 is gone whatever its body says.
  const bad = apple({ [t]: () => Promise.resolve(new Response("<html>", { status: 400 })) });
  assert.deepEqual((await pushAt(bad.fetch)("/v1/push", { body: JSON.stringify({ pairs: [{ handle: await handleFor(6), blob: BLOB }] }) })).body, { answers: ["again"], retryAfter: 60 });
  const broken = apple({ [t]: () => Promise.resolve(new Response(new ReadableStream({ pull: (c) => c.error(new Error("reset")) }), { status: 410 })) });
  assert.deepEqual((await pushAt(broken.fetch)("/v1/push", { body: JSON.stringify({ pairs: [{ handle: await handleFor(6), blob: BLOB }] }) })).body, { answers: ["gone"], retryAfter: 0 });
});

test("apple: the sends run at most a few at a time, start in order, and stop at the deadline", async () => {
  // Every device hangs until the deadline aborts it. Only the first MAX_CONCURRENT_SENDS ever start.
  const hang = (signal: AbortSignal) => new Promise<Response>((_, reject) => signal.addEventListener("abort", () => reject(signal.reason)));
  const n = MAX_CONCURRENT_SENDS + 2;
  const stub = Object.fromEntries(Array.from({ length: n }, (_, i) => [hex(tokenOf(100 + i)), hang]));
  const a = apple(stub);
  const pairs = await Promise.all(Array.from({ length: n }, async (_, i) => ({ handle: await handleFor(100 + i), blob: BLOB })));
  const t0 = performance.now();
  const r = await pushAt(a.fetch, { sendDeadlineMs: 50 })("/v1/push", { body: JSON.stringify({ pairs }) });
  assert.ok(performance.now() - t0 < 2000);
  assert.deepEqual(r.body, { answers: pairs.map(() => "again"), retryAfter: 60 });
  assert.deepEqual(
    a.sent.map((s) => s.url.slice(-8)),
    Array.from({ length: MAX_CONCURRENT_SENDS }, (_, i) => hex(tokenOf(100 + i)).slice(-8)),
  );
});

/**
 * Runs `f` with a timer that keeps Node's event loop alive for up to 3 s. `AbortSignal.timeout`'s timer is
 * unref'd, so a test whose only pending work is the relay's deadline would otherwise end before the deadline
 * fires. The timer is one-shot, so if `f` never settles (a regression), the test fails at its own timeout and
 * the run still ends.
 */
async function keptAlive<T>(f: () => Promise<T>): Promise<T> {
  const timer = setTimeout(() => {}, 3000);
  try {
    return await f();
  } finally {
    clearTimeout(timer);
  }
}

test("apple: a send whose fetch ignores the abort signal still answers again at the deadline", { timeout: 5000 }, async () => {
  // This fetch never settles, whatever the signal says. Only the race in sendPush ends it.
  const never = () => new Promise<Response>(() => {});
  const stub = Object.fromEntries([1, 2].map((i) => [hex(tokenOf(120 + i)), never]));
  const pairs = await Promise.all([1, 2].map(async (i) => ({ handle: await handleFor(120 + i), blob: BLOB })));
  const a = apple(stub);
  const t0 = performance.now();
  const r = await keptAlive(() => pushAt(a.fetch, { sendDeadlineMs: 50 })("/v1/push", { body: JSON.stringify({ pairs }) }));
  assert.ok(performance.now() - t0 < 2000);
  assert.deepEqual(r.body, { answers: ["again", "again"], retryAfter: 60 });
  assert.equal(a.sent.length, 2);
});

test("apple: a 200 or a 410 is decided by its status, without waiting for its body; a 400 or a 429 reads it", { timeout: 5000 }, async () => {
  let cancelled = 0;
  // A body that never sends a byte, and counts the times it is let go.
  const hanging = (status: number) => () => Promise.resolve(new Response(new ReadableStream({ cancel: () => void cancelled++ }), { status }));
  const [t200, t410, t400, t429] = [131, 132, 133, 134].map((n) => hex(tokenOf(n)));

  // With a long deadline, only reading the bodies could hold the answer back.
  const decided = apple({ [t200]: hanging(200), [t410]: hanging(410) });
  const pairs = [{ handle: await handleFor(131), blob: BLOB }, { handle: await handleFor(132), blob: BLOB }];
  const t0 = performance.now();
  const r = await keptAlive(() => pushAt(decided.fetch, { sendDeadlineMs: 10_000 })("/v1/push", { body: JSON.stringify({ pairs }) }));
  assert.ok(performance.now() - t0 < 2000);
  assert.deepEqual(r.body, { answers: ["accepted", "gone"], retryAfter: 0 });
  assert.equal(cancelled, 2);

  // A 400 or a 429 needs Apple's reason, so it waits for the body, and a body that never ends is again.
  const reasons = apple({ [t400]: hanging(400), [t429]: hanging(429) });
  const waiting = [{ handle: await handleFor(133), blob: BLOB }, { handle: await handleFor(134), blob: BLOB }];
  const w = await keptAlive(() => pushAt(reasons.fetch, { sendDeadlineMs: 50 })("/v1/push", { body: JSON.stringify({ pairs: waiting }) }));
  assert.deepEqual(w.body, { answers: ["again", "again"], retryAfter: 60 });
});

test("apple: one provider token for the whole request, from the relay's clock", async () => {
  const a = apple({ ...ok(7), ...ok(8) });
  const jwt = loadVector<{ token: string }>("jwt.json").token;
  const pairs = [{ handle: await handleFor(7), blob: BLOB }, { handle: await handleFor(8), blob: BLOB }];
  await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }) });
  assert.deepEqual(a.sent.map((s) => s.headers.authorization), [`bearer ${jwt}`, `bearer ${jwt}`]);
  assert.deepEqual(a.sent.map((s) => s.headers["apns-expiration"]), [String(NOW + 3600), String(NOW + 3600)]);
});

// ---------- the limits ----------

test("limits: a blob of 1 to 3,000 bytes is sent; 3,001 is refused, and so is anything not strict base64url", async () => {
  const a = apple({ ...ok(9), ...ok(10) });
  const pairs = [
    { handle: await handleFor(9), blob: blobOf(3000) },
    { handle: await handleFor(10), blob: blobOf(1) },
    { handle: await handleFor(11), blob: blobOf(3001) },
    { handle: await handleFor(12), blob: blobOf(481).slice(0, -1) + "!" },
    { handle: await handleFor(13), blob: "A" },
  ];
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }) });
  assert.deepEqual(r.body, { answers: ["accepted", "accepted", "refused", "refused", "refused"], retryAfter: 0 });
  // A 3,000-byte blob makes a 4,047-byte payload (§ 8.4).
  assert.equal(a.sent[0].body.length, 4047);
  assert.equal(a.sent[0].body, `{"aps":{"content-available":1},"v":1,"blob":"${blobOf(3000)}"}`);
});

test("limits: 100 pairs are served and 101 are too_many_pairs; a body of 512 KB is read and one byte more is too_large", async () => {
  const a = apple({});
  const post = pushAt(a.fetch);
  const env = { ...ENV, SEND_BUDGET: "1" };
  const pair = { handle: await handleFor(14, { expiresAt: NOW - 1 }), blob: BLOB };
  const r100 = await post("/v1/push", { body: JSON.stringify({ pairs: Array.from({ length: 100 }, () => pair) }), env });
  assert.deepEqual(r100.body, { answers: Array.from({ length: 100 }, () => "gone"), retryAfter: 0 });
  const r101 = await post("/v1/push", { body: JSON.stringify({ pairs: Array.from({ length: 101 }, () => pair) }), env });
  assert.deepEqual({ status: r101.status, body: r101.body }, { status: 413, body: { error: "too_many_pairs" } });

  const head = `{"pairs":[{"handle":"${pair.handle}","blob":"`;
  const tail = `"}]}`;
  const exactly = head + "A".repeat(512 * 1024 - head.length - tail.length) + tail;
  assert.equal(exactly.length, 524288);
  assert.deepEqual((await post("/v1/push", { body: exactly, env })).body, { answers: ["gone"], retryAfter: 0 });
  const over = head + "A".repeat(512 * 1024 - head.length - tail.length + 1) + tail;
  assert.deepEqual((await post("/v1/push", { body: over, env })).body, { error: "too_large" });
  assert.deepEqual(a.sent, []);
});

test("limits: a pair's checks run in § 8.1's order", async () => {
  const post = pushAt(apple({}).fetch);
  const bad = { handle: 5, blob: BLOB };
  // 101 pairs, one of them malformed: the count is checked first.
  const many = Array.from({ length: 101 }, (_, i) => (i === 100 ? bad : { handle: "x", blob: BLOB }));
  assert.deepEqual((await post("/v1/push", { body: JSON.stringify({ pairs: many }) })).body, { error: "too_many_pairs" });
  for (const body of ['{"pairs":[null]}', '{"pairs":[[]]}', '{"pairs":[{"handle":"x"}]}', '{"pairs":[{"blob":"x"}]}', '{"pairs":[{"handle":"x","blob":null}]}', '[{"handle":"x","blob":"x"}]', "null"]) {
    assert.deepEqual((await post("/v1/push", { body })).body, { error: "bad_request" }, body);
  }
  // Unknown fields are ignored (§ 1).
  const ok = await post("/v1/push", { body: JSON.stringify({ pairs: [{ handle: "x", blob: BLOB, hint: 1 }], later: true }) });
  assert.deepEqual(ok.body, { answers: ["gone"], retryAfter: 0 });
});

test("limits: push takes POST with application/json only", async () => {
  const post = pushAt(apple({}).fetch);
  for (const method of ["GET", "PUT", "DELETE"]) {
    const r = await post("/v1/push", { method, body: method === "GET" ? undefined : "{}" });
    assert.deepEqual({ status: r.status, body: r.body }, { status: 405, body: { error: "method_not_allowed" } }, method);
  }
  const r = await post("/v1/push", { body: "{}", contentType: "text/plain" });
  assert.deepEqual({ status: r.status, body: r.body }, { status: 405, body: { error: "method_not_allowed" } });
});

// ---------- a seal key the relay doesn't hold: unknown is again, retired is gone ----------

/** A handle for device `n` under a seal key that `ENV` holds in neither setting. */
const handleUnder = (keyId: number, n: number, expiresAt = NOW + HANDLE_LIFE_S) => {
  const other = SealRing.create({ keyId, secret: new Uint8Array(32).fill(keyId) });
  assert.ok(other);
  return sealHandle(other, { expiresAt, apnsEnvironment: "production", appId: APP_ID, token: tokenOf(n) });
};

test("seal key: a handle under a key ID the relay doesn't hold answers again, and nothing is sent", async () => {
  const a = apple(ok(20));
  const pairs = [{ handle: await handleUnder(9, 20), blob: BLOB }];
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }) });
  assert.deepEqual(r.body, { answers: ["again"], retryAfter: 60 });
  assert.deepEqual(a.sent, []);
});

test("seal key: the same handle answers gone once its key ID is listed in SEAL_KEYS_RETIRED", async () => {
  const a = apple(ok(20));
  const pairs = [{ handle: await handleUnder(9, 20), blob: BLOB }];
  for (const retired of ["9", "7, 9", 9]) {
    const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }), env: { ...ENV, SEAL_KEYS_RETIRED: retired } });
    assert.deepEqual(r.body, { answers: ["gone"], retryAfter: 0 }, String(retired));
  }
  const others = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }), env: { ...ENV, SEAL_KEYS_RETIRED: "7,8" } });
  assert.deepEqual(others.body, { answers: ["again"], retryAfter: 60 }, "a list that doesn't name it");
  assert.deepEqual(a.sent, []);
});

test("seal key: in one batch, a good handle, an unknown key's and a retired key's each get their own answer, in order", async () => {
  const a = apple(ok(21));
  const env = { ...ENV, SEAL_KEYS_RETIRED: "8" };
  const good = { handle: await handleFor(21), blob: BLOB };
  const unknown = { handle: await handleUnder(9, 22), blob: BLOB };
  const retired = { handle: await handleUnder(8, 23), blob: BLOB };
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs: [good, unknown, retired] }), env });
  assert.deepEqual(r.body, { answers: ["accepted", "again", "gone"], retryAfter: 60 });
  const reversed = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs: [retired, unknown, good] }), env });
  assert.deepEqual(reversed.body, { answers: ["gone", "again", "accepted"], retryAfter: 60 });
  assert.equal(a.sent.length, 2, "only the good handle is sent, once a request");
});

test("seal key: key ID 0 can't be listed, so a handle that names it is unknown", async () => {
  const forged = fromB64url(await handleFor(24));
  forged[1] = 0;
  const r = await pushAt(apple({}).fetch)("/v1/push", { body: JSON.stringify({ pairs: [{ handle: toB64url(forged), blob: BLOB }] }), env: { ...ENV, SEAL_KEYS_RETIRED: "8" } });
  assert.deepEqual(r.body, { answers: ["again"], retryAfter: 60 });
});

// ---------- a handle's life at push ----------

test("life: a handle minted with the old 30-day expiry is still refused after its own day 30", async () => {
  const expiresAt = NOW + 30 * 86400;
  const body = JSON.stringify({ pairs: [{ handle: await handleFor(25, { expiresAt }), blob: BLOB }] });
  const at = async (now: number) => (await relay(APPLE_ROOT, now, { fetch: apple(ok(25)).fetch })("/v1/push", { body })).body;
  assert.deepEqual(await at(expiresAt), { answers: ["accepted"], retryAfter: 0 });
  assert.deepEqual(await at(expiresAt + 1), { answers: ["gone"], retryAfter: 0 });
});

// ---------- a relay fault is again or 503, never gone ----------

test("fault: a seal key that fails to derive answers again, not gone, and isn't remembered", async () => {
  const a = apple(ok(15));
  // A fresh configuration (another SEND_BUDGET), so its ring has derived no key yet.
  const env = { ...ENV, SEND_BUDGET: "47" };
  const pairs = [{ handle: await handleFor(15), blob: BLOB }];
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const deriveBits = proto.deriveBits;
  proto.deriveBits = () => Promise.reject(new Error("SECRET: derivation failed"));
  let r;
  try {
    r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }), env });
  } finally {
    proto.deriveBits = deriveBits;
  }
  assert.deepEqual(r.body, { answers: ["again"], retryAfter: 60 });
  assert.equal(a.sent.length, 0);
  const again = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs }), env });
  assert.deepEqual(again.body, { answers: ["accepted"], retryAfter: 0 }, "the failed derivation wasn't cached");
});

test("fault: a seal key that fails to derive answers 503 unavailable on the other routes", async () => {
  const env = { ...ENV, SEND_BUDGET: "46" };
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const deriveBits = proto.deriveBits;
  proto.deriveBits = () => Promise.reject(new Error("SECRET: derivation failed"));
  let r;
  try {
    r = await pushAt(apple({}).fetch)("/v1/challenge", { env });
  } finally {
    proto.deriveBits = deriveBits;
  }
  assert.deepEqual({ status: r.status, body: r.body }, { status: 503, body: { error: "unavailable" } });
  assert.equal((await pushAt(apple({}).fetch)("/v1/challenge", { env })).status, 200);
});

test("fault: with no configuration, push answers 503 and sends nothing", async () => {
  const a = apple({});
  const { SEAL_KEY_CURRENT: _, ...broken } = ENV;
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs: [{ handle: await handleFor(16), blob: BLOB }] }), env: broken });
  assert.deepEqual({ status: r.status, body: r.body }, { status: 503, body: { error: "unavailable" } });
  assert.deepEqual(a.sent, []);
});

// ---------- nothing is logged or echoed ----------

test("push: the answer holds only the answers and retryAfter, and nothing is written to the console", async () => {
  const t = hex(tokenOf(17));
  const a = apple({ [t]: { status: 400, reason: `SECRET ${t}` } });
  const handle = await handleFor(17);
  const r = await pushAt(a.fetch)("/v1/push", { body: JSON.stringify({ pairs: [{ handle, blob: BLOB }, { handle: "SECRET", blob: "SECRET" }] }) });
  assert.deepEqual(Object.keys(r.body!).sort(), ["answers", "retryAfter"]);
  for (const s of [t, handle, BLOB, "SECRET"]) assert.ok(!r.text.includes(s));
  assert.deepEqual(consoleCalls, []);
});
