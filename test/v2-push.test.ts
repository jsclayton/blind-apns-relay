// The v2 push route (PROTOCOL.md § 15), end to end over all of v2.json, with a stand-in for Apple. What goes to Apple
// is compared byte for byte.

import assert from "node:assert/strict";
import { test } from "node:test";
import { APPLE_ROOT } from "../src/appattest.ts";
import type { Env } from "../src/config.ts";
import { openHandle, packHandle } from "../src/handle.ts";
import { SealRing } from "../src/seal.ts";
import { ENV, NOW, OTHER_LISTED_APP_ID, APP_ID, relay } from "./relay-env.ts";
import { ALERT, apple, BUNDLE, handleOf, type Note, QUIET, type Reply, senderKey, signed, SILENT, tokenHex, V2 } from "./v2-kit.ts";
import { hex, loadVector, toB64, toB64url, unhex } from "./vectors.ts";

type Settings = { PUSH_TYPES: string; SEALED_ONLY: boolean; OUTER_ALERT: string | null; sendBudget: number; maxOpen: number };
type Result = Record<string, unknown>;
type PushCase = {
  name: string;
  settings: Settings;
  request: { notifications: Note[]; onePerDevice?: boolean | null };
  notes: string[];
  appleStub?: Record<string, { status: number; reason?: string }>;
  appleRequests: { notification: number; url: string; headers: Record<string, string>; body: string }[];
  response: { results: Result[] };
};
type Vectors = {
  now: number;
  listedAppIds: string[];
  ring: { current: { keyId: number; secretHex: string } };
  retiredKeyIds: number[];
  handle: { fields: { key: string; token: string; expiresAt: number }; layoutHex: string; handle: string; cases: { name: string; handle: string; expect: string }[] };
  signature: { notification: Note };
  pushes: PushCase[];
  requestRefusals: { notification: Note; cases: { name: string; body?: string; status: number; error: string }[] };
};
const v = loadVector<Vectors>("v2.json");
const jwt = loadVector<{ token: string }>("jwt.json").token;

const VECTOR_ENV: Env = {
  ...ENV,
  VERSIONS: "1,2",
  PUSH_TYPES: "*",
  APP_IDS: v.listedAppIds.join(","),
  SEAL_KEY_CURRENT: `${v.ring.current.keyId}:${toB64(unhex(v.ring.current.secretHex))}`,
  SEAL_KEY_PREVIOUS: undefined,
  SEAL_KEYS_RETIRED: v.retiredKeyIds.join(","),
};

type Body = { notifications: unknown[]; onePerDevice?: unknown };
const at = (a: { fetch: ReturnType<typeof apple>["fetch"] }, o: { sendDeadlineMs?: number; now?: number } = {}) => {
  const post = relay(APPLE_ROOT, o.now ?? NOW, { fetch: a.fetch, ...(o.sendDeadlineMs && { sendDeadlineMs: o.sendDeadlineMs }) });
  return async (body: Body | string, env: Env = V2) => {
    const r = await post("/v2/push", { body: typeof body === "string" ? body : JSON.stringify(body), env });
    return { ...r, results: r.body?.results as Result[] };
  };
};
/** Each result as one word: the relay's error, or Apple's status. */
const words = (results: Result[]) => results.map((r) => r.error ?? r.status);

// ---------- the vectors ----------

for (const c of v.pushes) {
  test(`v2.json: push: ${c.name}`, async () => {
    const a = apple(c.appleStub);
    const { PUSH_TYPES, SEALED_ONLY, OUTER_ALERT, sendBudget, maxOpen } = c.settings;
    const r = await at(a)(c.request, { ...VECTOR_ENV, PUSH_TYPES, SEALED_ONLY, ...(OUTER_ALERT !== null && { OUTER_ALERT }), SEND_BUDGET: sendBudget, MAX_OPEN: maxOpen });
    assert.equal(r.status, 200, r.text);
    assert.equal(r.headers.get("content-type"), "application/json");
    assert.equal(r.headers.get("cache-control"), "no-store");
    // What Apple gets, byte for byte, in order: the sender's headers and payload, the topic, and the relay's two headers.
    assert.deepEqual(
      a.sent.map(({ url, headers, body }) => ({ url, headers, body: hex(Buffer.from(body, "utf8")) })),
      c.appleRequests.map(({ url, headers, body }) => ({ url, headers: { ...headers, authorization: `bearer ${jwt}`, "content-type": "application/json" }, body: hex(Buffer.from(body, "utf8")) })),
    );
    // Each result, with the `apns-id` that Apple gave this very push.
    const idOf = new Map(c.appleRequests.map((q, k) => [q.notification, a.sent[k].apnsId]));
    for (const [i, want] of c.response.results.entries()) {
      assert.deepEqual(r.results[i], "apns-id" in want ? { ...want, "apns-id": idOf.get(i) } : want, `${i}: ${c.notes[i]}`);
    }
    assert.deepEqual(Object.keys(r.body!), ["results"], "nothing for the answer as a whole");
    assert.equal(r.results.length, c.notes.length);
  });
}

test("v2.json: the request's own refusals, and nothing is sent", async () => {
  const a = apple();
  const note = v.requestRefusals.notification;
  const made: Record<string, unknown> = {
    "101 notifications": { notifications: Array(101).fill(note) },
    "101 notifications, and a onePerDevice that is a string: the first check that fails": { notifications: Array(101).fill(note), onePerDevice: "true" },
    "a body over 1 MB": { notifications: [{ ...note, payload: "x".repeat(1048576) }] },
  };
  for (const c of v.requestRefusals.cases) {
    const body = c.body ?? JSON.stringify(made[c.name]);
    assert.ok(body, c.name);
    const r = await at(a)(body, VECTOR_ENV);
    assert.deepEqual({ status: r.status, body: r.body }, { status: c.status, body: { error: c.error } }, c.name);
  }
  assert.deepEqual(a.sent, []);
});

test("v2.json, in words: a payload with a lone surrogate is bad_notification", async () => {
  const { notification } = v.signature;
  // As JSON.stringify writes it, escaped; and unescaped it isn't UTF-8, so the body as a whole isn't JSON.
  const r = await at(apple())({ notifications: [{ ...notification, payload: `{"aps":{"alert":"\ud800"}}` }] }, VECTOR_ENV);
  assert.deepEqual(r.results, [{ error: "bad_notification" }]);
});

// ---------- the handle, layout 2 ----------

test("v2.json: the keyed handle's fields and layout, and each handle case at v2 and at v1", async () => {
  const ring = SealRing.create({ keyId: v.ring.current.keyId, secret: unhex(v.ring.current.secretHex) })!;
  const opened = await openHandle(ring, v.handle.handle, { now: v.now, appIds: new Set(v.listedAppIds) });
  assert.ok(opened.ok);
  assert.equal(hex(packHandle(opened.handle)), v.handle.layoutHex);
  assert.equal(toB64url(opened.handle.senderKey!), v.handle.fields.key);
  assert.equal(hex(opened.handle.token), v.handle.fields.token);
  // A handle that opens gets as far as the form at v2, and is sent at v1, with no signature (§ 14.2). At v1 also
  // where the instance serves no v2 (§ 2.2).
  const v1 = relay(APPLE_ROOT, NOW, { fetch: apple().fetch });
  for (const c of v.handle.cases) {
    const r = await at(apple())({ notifications: [{ handle: c.handle, headers: {}, payload: "" }] }, VECTOR_ENV);
    const want = { opens: "bad_notification", handle_dead: "handle_dead", try_again: "try_again" }[c.expect];
    assert.deepEqual(r.results, [{ error: want, ...(want === "try_again" && { retryAfter: 60 }) }], c.name);
    for (const VERSIONS of [undefined, "1,2"]) {
      const p = await v1("/v1/push", { body: JSON.stringify({ pairs: [{ handle: c.handle, blob: "AA" }] }), env: { ...VECTOR_ENV, PUSH_TYPES: undefined, VERSIONS } });
      assert.deepEqual(p.body, { answers: [{ opens: "accepted", handle_dead: "gone", try_again: "again" }[c.expect]], retryAfter: c.expect === "try_again" ? 60 : 0 }, c.name);
    }
  }
});

test("at v1, a keyed and a keyless handle of one device get one push, v1's own", async () => {
  const a = apple();
  const pairs = [{ handle: await handleOf("mixed", senderKey("mixed")), blob: "AA" }, { handle: await handleOf("mixed"), blob: "AQ" }];
  const r = await relay(APPLE_ROOT, NOW, { fetch: a.fetch })("/v1/push", { body: JSON.stringify({ pairs }) });
  assert.deepEqual(r.body, { answers: ["accepted", "accepted"], retryAfter: 0 });
  assert.deepEqual(a.sent.map((s) => s.body), [`{"aps":{"content-available":1},"v":1,"blob":"AA"}`]);
});

// ---------- what refuses a request ----------

test("a body of 1,048,576 bytes is read, and one byte more is too_large", async () => {
  const note = { handle: await handleOf("size"), headers: QUIET, payload: SILENT };
  const head = `{"notifications":[${JSON.stringify(note)}],"pad":"`;
  const body = (n: number) => `${head}${"x".repeat(n - head.length - 2)}"}`;
  assert.equal(body(1048576).length, 1048576);
  assert.deepEqual(words((await at(apple())(body(1048576))).results), [200]);
  const over = await at(apple())(body(1048577));
  assert.deepEqual({ status: over.status, body: over.body }, { status: 413, body: { error: "too_large" } });
});

test("100 notifications of 4,096 bytes, escaped as JSON strings, fit the body limit", async () => {
  const key = senderKey("full");
  const handle = await handleOf("full", key);
  const payload = `{"aps":{"alert":"${"words ".repeat(700)}`.slice(0, 4093) + `"}}`;
  assert.equal(payload.length, 4096);
  const note = signed({ handle, headers: ALERT, payload }, key);
  assert.deepEqual(words((await at(apple())({ notifications: Array(100).fill(note) }, { ...V2, SEND_BUDGET: "100" })).results), Array(100).fill(200));
});

test("the whole request is refused for one notification that isn't of the shape, before any handle is opened", async () => {
  const good = { handle: await handleOf("shape"), headers: QUIET, payload: SILENT };
  const a = apple();
  const bad: unknown[] = [null, "x", 5, [], {}, { ...good, handle: 5 }, { ...good, handle: undefined }, { ...good, payload: null }, { ...good, headers: null }, { ...good, headers: [] }, { ...good, headers: "x" }, { ...good, headers: { ...QUIET, "apns-id": null } }, { ...good, headers: { ...QUIET, more: {} } }, { ...good, signature: false }, { ...good, signature: {} }];
  for (const b of bad) {
    const r = await at(a)({ notifications: [good, b] });
    assert.deepEqual({ status: r.status, body: r.body }, { status: 400, body: { error: "bad_request" } }, JSON.stringify(b));
  }
  for (const body of ["null", "[]", '"x"', `{"notifications":{}}`, `{"notifications":null}`, `{"pairs":[]}`]) assert.deepEqual((await at(a)(body)).body, { error: "bad_request" }, body);
  for (const onePerDevice of [0, 1, "", "false", [], {}]) assert.deepEqual((await at(a)({ notifications: [good], onePerDevice })).body, { error: "bad_request" }, JSON.stringify(onePerDevice));
  assert.deepEqual(a.sent, []);
  // Unknown fields are ignored (§ 1), and `false` is as left out.
  assert.deepEqual(words((await at(a)({ notifications: [{ ...good, later: 1 }], onePerDevice: false })).results), [200]);
});

// ---------- each notification ----------

test("a header named __proto__ or constructor is only a name that isn't Apple's", async () => {
  const handle = await handleOf("names");
  for (const name of ["__proto__", "constructor", "toString", "host", "apns-unknown"]) {
    const body = `{"notifications":[{"handle":"${handle}","headers":{"apns-push-type":"background","${name}":"x"},"payload":${JSON.stringify(SILENT)}}]}`;
    assert.deepEqual((await at(apple())(body)).results, [{ error: "bad_notification" }], name);
  }
});

test("SEALED_ONLY: sealed is at least 50 bytes, and its first byte is 0x01 to 0x1f", async () => {
  const handle = await handleOf("sealed");
  const env = { ...V2, PUSH_TYPES: "background", SEALED_ONLY: "true" };
  const sealed = (first: number, length: number) => {
    const b = new Uint8Array(length).fill(0x5a);
    b[0] = first;
    return `{"aps":{"content-available":1},"sealed":"${toB64url(b)}"}`;
  };
  const cases: [string, string, string | number][] = [
    ["50 bytes", sealed(0x01, 50), 200],
    ["49 bytes", sealed(0x01, 49), "not_allowed"],
    ["first byte 0x00", sealed(0x00, 80), "not_allowed"],
    ["first byte 0x1f", sealed(0x1f, 80), 200],
    ["first byte 0x20", sealed(0x20, 80), "not_allowed"],
    ["none", SILENT, 200],
    ["empty", `{"aps":{"content-available":1},"sealed":""}`, "not_allowed"],
    ["null", `{"aps":{"content-available":1},"sealed":null}`, "not_allowed"],
    ["padded", sealed(0x01, 50).replace(`"}`, `="}`), "not_allowed"],
  ];
  const r = await at(apple())({ notifications: cases.map(([, payload]) => ({ handle, headers: QUIET, payload })) }, env);
  for (const [i, [name, , want]] of cases.entries()) assert.equal(words(r.results)[i], want, name);
});

test("SEALED_ONLY: aps must be an object with the outer alert, whatever else is tried", async () => {
  const key = senderKey("outer");
  const handle = await handleOf("outer", key);
  const OUTER = `{"body":"New message"}`;
  const env = { ...V2, SEALED_ONLY: "true", OUTER_ALERT: OUTER };
  const cases: [string, string | number][] = [
    [`{"aps":{"alert":${OUTER}}}`, 200],
    [`{"aps":[]}`, "not_allowed"],
    [`{"aps":[${OUTER}]}`, "not_allowed"],
    [`{"aps":null}`, "not_allowed"],
    [`{"aps":"alert"}`, "not_allowed"],
    [`{}`, "not_allowed"],
    [`{"aps":{"alert":"New message"}}`, "not_allowed"],
    [`{"aps":{"alert":${OUTER}},"__proto__":"words"}`, "not_allowed"],
    [`{"aps":{"alert":${OUTER},"__proto__":{"badge":1}}}`, "not_allowed"],
    [`{"aps":{"alert":${OUTER},"sound":{"name":"default"}}}`, "not_allowed"],
    [`{"aps":{"alert":${OUTER},"mutable-content":"1"}}`, "not_allowed"],
    [`{"aps":{"alert":${OUTER},"content-available":1}}`, "not_allowed"],
  ];
  const r = await at(apple())({ notifications: cases.map(([payload]) => signed({ handle, headers: ALERT, payload }, key)) }, env);
  for (const [i, [payload, want]] of cases.entries()) assert.equal(words(r.results)[i], want, payload);
});

test("a payload nested as deep as 5,120 bytes allow gets a result of its own, not an error for the request", async () => {
  const handle = await handleOf("deep");
  const arrays = (n: number) => `{"aps":{"content-available":1},"v":${"[".repeat(n)}${"]".repeat(n)}}`;
  const objects = (n: number) => `{"aps":{"content-available":1},"v":${`{"a":`.repeat(n)}1${"}".repeat(n)}}`;
  const notifications = [arrays(2540), objects(847), SILENT].map((payload) => ({ handle, headers: QUIET, payload }));
  assert.ok(notifications.every((n) => n.payload.length <= 5120) && notifications[0].payload.length > 5110);
  const r = await at(apple())({ notifications });
  assert.equal(r.status, 200, r.text);
  assert.deepEqual(words(r.results), [200, 200, 200]);
});

test("the topic is judged by the handle's own app", async () => {
  const key = senderKey("second");
  const handle = await handleOf("second", key, { appId: OTHER_LISTED_APP_ID });
  const a = apple();
  const of = (topic?: string) => signed({ handle, headers: { ...ALERT, ...(topic && { "apns-topic": topic }) }, payload: `{"aps":{"alert":"a"}}` }, key);
  const r = await at(a)({ notifications: [of(), of("com.example.second.voip"), of(BUNDLE)] }, { ...V2, APP_IDS: `${APP_ID},${OTHER_LISTED_APP_ID}` });
  assert.deepEqual(words(r.results), [200, 200, "bad_notification"]);
  assert.deepEqual(a.sent.map((s) => s.headers["apns-topic"]), ["com.example.second", "com.example.second.voip"]);
});

test("every check, each signature's too, comes before the first push goes out", async () => {
  const key = senderKey("before");
  const handle = await handleOf("before", key);
  const good = signed({ handle, headers: ALERT, payload: `{"aps":{"alert":"a"}}` }, key);
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const verify = proto.verify;
  let checks = 0;
  proto.verify = function (this: SubtleCrypto, ...args: Parameters<SubtleCrypto["verify"]>) {
    checks++;
    return verify.apply(this, args);
  } as SubtleCrypto["verify"];
  const seen: number[] = [];
  const reply: Reply = () => (seen.push(checks), Promise.resolve(new Response(null, { status: 200 })));
  try {
    // One past the window is checked too. A keyless one costs no check, nor does one whose time is off.
    const notifications = [good, good, { handle: await handleOf("before"), headers: QUIET, payload: SILENT }, signed(good, key, NOW - 301), good];
    const r = await at(apple({ [tokenHex("before")]: reply }))({ notifications }, { ...V2, SEND_BUDGET: "3" });
    assert.deepEqual(words(r.results), [200, 200, 200, "signature", "try_again"]);
  } finally {
    proto.verify = verify;
  }
  assert.deepEqual(seen, [3, 3, 3]);
});

// ---------- Apple's answers ----------

const sendOne = async (reply: Reply, o: { sendDeadlineMs?: number } = {}) => {
  // Node's AbortSignal.timeout doesn't keep the event loop alive by itself.
  const timer = setTimeout(() => {}, 3000);
  try {
    const r = await at(apple({ [tokenHex("one")]: reply }), o)({ notifications: [{ handle: await handleOf("one"), headers: QUIET, payload: SILENT }] });
    return r.results[0];
  } finally {
    clearTimeout(timer);
  }
};

test("a failed connection, or no time left, is try_again after 60 seconds", { timeout: 5000 }, async () => {
  assert.deepEqual(await sendOne({ network: true }), { error: "try_again", retryAfter: 60 });
  assert.deepEqual(await sendOne(() => new Promise(() => {}), { sendDeadlineMs: 50 }), { error: "try_again", retryAfter: 60 });
});

test("a push not started by the deadline is try_again, and the ones Apple answered keep their answers", { timeout: 5000 }, async () => {
  const handles = await Promise.all(["one", "two", ...Array.from({ length: 6 }, (_, i) => `late ${i}`)].map((l) => handleOf(l)));
  const hang: Reply = () => new Promise(() => {});
  const a = apple({ [tokenHex("one")]: { status: 200 }, [tokenHex("two")]: hang, ...Object.fromEntries(Array.from({ length: 6 }, (_, i) => [tokenHex(`late ${i}`), hang])) });
  const timer = setTimeout(() => {}, 3000);
  const r = await at(a, { sendDeadlineMs: 50 })({ notifications: handles.map((handle) => ({ handle, headers: QUIET, payload: SILENT })) });
  clearTimeout(timer);
  assert.deepEqual(words(r.results), [200, ...Array(7).fill("try_again")]);
  assert.ok(a.sent.length < 8);
});

test("Apple's status stands when its body says no reason, is no JSON, or never ends", { timeout: 5000 }, async () => {
  const withBody = (status: number, body: BodyInit | null): Reply => () => Promise.resolve(new Response(body, { status }));
  const endless = () => new ReadableStream({});
  assert.deepEqual(await sendOne(withBody(410, null)), { status: 410 });
  assert.deepEqual(await sendOne(withBody(400, "<html>")), { status: 400 });
  assert.deepEqual(await sendOne(withBody(429, "[]")), { status: 429, retryAfter: 60 });
  assert.deepEqual(await sendOne(withBody(502, `{"reason":5}`)), { status: 502, retryAfter: 60 });
  assert.deepEqual(await sendOne(withBody(410, endless()), { sendDeadlineMs: 50 }), { status: 410 });
  // A 200 says it all: its body is let go, and never waited for.
  const t0 = performance.now();
  assert.deepEqual(await sendOne(withBody(200, endless())), { status: 200 });
  assert.ok(performance.now() - t0 < 2000);
});

test("retryAfter for each answer that § 15.3's table names, and for one it doesn't", async () => {
  const rows: [number, string, number | undefined][] = [
    [410, "ExpiredToken", undefined],
    [400, "BadDeviceToken", undefined],
    [400, "DeviceTokenNotForTopic", undefined],
    [400, "IdleTimeout", 60],
    [400, "PayloadEmpty", undefined],
    [413, "PayloadTooLarge", undefined],
    [403, "ExpiredProviderToken", 60],
    [429, "TooManyRequests", 1200],
    [429, "TooManyProviderTokenUpdates", 60],
    [500, "InternalServerError", 60],
    [503, "Shutdown", 60],
    [418, "SomethingNew", 60],
  ];
  for (const [status, reason, retryAfter] of rows) {
    const { "apns-id": id, ...r } = await sendOne({ status, reason });
    assert.deepEqual(r, { status, reason, ...(retryAfter !== undefined && { retryAfter }) }, reason);
    assert.equal(id, "00000000-0000-0000-0000-000000000000");
  }
});

// ---------- one push for each device ----------

test("onePerDevice: a device is an environment, an app and a token, so one token in both environments is two", async () => {
  const a = apple();
  const env = { ...V2, APP_IDS: `${APP_ID},${OTHER_LISTED_APP_ID}` };
  const handles = [await handleOf("same"), await handleOf("same", undefined, { apnsEnvironment: "development" }), await handleOf("same", undefined, { appId: OTHER_LISTED_APP_ID }), await handleOf("same")];
  const r = await at(a)({ notifications: handles.map((handle) => ({ handle, headers: QUIET, payload: SILENT })), onePerDevice: true }, env);
  assert.deepEqual(r.results, Array(4).fill({ status: 200 }));
  assert.deepEqual(a.sent.map((s) => [new URL(s.url).host, s.headers["apns-topic"]]), [["api.push.apple.com", BUNDLE], ["api.sandbox.push.apple.com", BUNDLE], ["api.push.apple.com", "com.example.second"]]);
});

test("onePerDevice: a duplicate takes a failed connection's answer too, and its own payload is never sent", async () => {
  const a = apple({ [tokenHex("dup")]: { network: true } });
  const notifications = await Promise.all(["first", "second"].map(async (w) => ({ handle: await handleOf("dup"), headers: QUIET, payload: `{"aps":{"content-available":1},"v":"${w}"}` })));
  const r = await at(a)({ notifications, onePerDevice: true });
  assert.deepEqual(r.results, Array(2).fill({ error: "try_again", retryAfter: 60 }));
  assert.deepEqual(a.sent.map((s) => s.body), [notifications[0].payload]);
});

test("no answer says that two handles are one device: it is the same, byte for byte, as for two devices", async () => {
  const replies: Reply[] = [{ status: 200 }, { status: 410, reason: "Unregistered" }, { status: 429, reason: "TooManyRequests" }, { network: true }];
  for (const reply of replies) {
    for (const SEND_BUDGET of ["1", "48"]) {
      const answer = async (first: string, second: string) => {
        const a = apple({ [tokenHex("one")]: reply, [tokenHex("two")]: reply });
        const notifications = await Promise.all([first, second].map(async (l) => ({ handle: await handleOf(l), headers: QUIET, payload: SILENT })));
        const body = { notifications, onePerDevice: true };
        const r = await at(a)(body, { ...V2, SEND_BUDGET });
        return { text: r.text, headers: [...r.headers], sent: a.sent.length };
      };
      const [one, two] = [await answer("one", "one"), await answer("one", "two")];
      assert.equal(one.text, two.text);
      assert.deepEqual(one.headers, two.headers);
      if (SEND_BUDGET === "48") assert.deepEqual([one.sent, two.sent], [1, 2]);
    }
  }
  // Without onePerDevice each push is its own, and a 410's time, which would match, isn't passed on.
  const a = apple({ [tokenHex("one")]: { status: 410, reason: "Unregistered" } });
  const r = await at(a)({ notifications: await Promise.all([1, 2].map(async () => ({ handle: await handleOf("one"), headers: QUIET, payload: SILENT }))) });
  assert.ok(!r.text.includes("timestamp") && !r.text.includes("1796151000123"));
  assert.notEqual(r.results[0]["apns-id"], r.results[1]["apns-id"]);
});

// ---------- the relay's own faults ----------

test("a fault of the relay's is try_again, never a dead handle or a bad signature", async () => {
  const key = senderKey("fault");
  const note = signed({ handle: await handleOf("fault", key), headers: ALERT, payload: `{"aps":{"alert":"a"}}` }, key);
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  for (const [n, method] of (["deriveBits", "verify", "importKey"] as const).entries()) {
    const original = proto[method];
    // A setting of its own each time, so the ring has derived no key yet.
    const env = { ...V2, SEND_BUDGET: String(30 + n) };
    await relay(APPLE_ROOT, NOW)("/v2/nothing", { env });
    const a = apple();
    proto[method] = (() => Promise.reject(new Error("SECRET: a fault"))) as never;
    let r;
    try {
      r = await at(a)({ notifications: [note] }, env);
    } finally {
      proto[method] = original as never;
    }
    assert.deepEqual(r.results, [{ error: "try_again", retryAfter: 60 }], method);
    assert.deepEqual(a.sent, []);
    assert.deepEqual(words((await at(a)({ notifications: [note] }, env)).results), [200], `${method}: not remembered`);
  }
});
