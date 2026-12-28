// The v2 settings (PROTOCOL.md § 20), and that an instance without them is as it was: each form, each default, each
// fault, and where a fault shows.

import assert from "node:assert/strict";
import { test } from "node:test";
import { APPLE_ROOT } from "../src/appattest.ts";
import type { Env } from "../src/config.ts";
import { ENV, NOW, relay } from "./relay-env.ts";
import { ALERT, apple, handleOf, type Note, QUIET, senderKey, signed, SILENT } from "./v2-kit.ts";

const post = relay(APPLE_ROOT, NOW, { fetch: apple().fetch });
const answer = async (path: string, env: Env, init: { method?: string; body?: string } = {}) => {
  const r = await post(path, { ...init, env });
  return { status: r.status, ...r.body };
};
const push = (env: Env, ...notifications: Note[]) => answer("/v2/push", env, { body: JSON.stringify({ notifications }) });

const UNAVAILABLE = { status: 503, error: "unavailable" };
const NOT_SERVED = { status: 404, error: "unknown_version", supported: [1] };
const V2_PATHS = ["/v2/challenge", "/v2/attest", "/v2/mint", "/v2/push", "/v2/prove", "/v2/handles", "/v2/end", "/v2/nothing", "/v2/"];
const BOTH = { ...ENV, VERSIONS: "1,2" };

test("an instance with none of the settings answers 404 unknown_version on every /v2/ path, and [1] alone is served", async () => {
  for (const env of [ENV, { ...ENV, VERSIONS: "1" }, { ...ENV, VERSIONS: 1 }]) {
    for (const path of V2_PATHS) {
      for (const init of [{ body: "{}" }, { method: "GET" }]) assert.deepEqual(await answer(path, env, init), NOT_SERVED, path);
    }
    assert.equal((await answer("/v1/challenge", env)).status, 200);
  }
});

test("VERSIONS 1,2 serves the four v2 routes beside v1's, and the three that have a setting of their own are unknown routes", async () => {
  for (const path of ["/v1/challenge", "/v2/challenge"]) assert.equal((await answer(path, BOTH)).status, 200, path);
  for (const path of ["/v2/attest", "/v2/mint", "/v2/push", "/v1/attest", "/v1/mint", "/v1/push"]) {
    assert.deepEqual(await answer(path, BOTH, { body: "{}" }), { status: 400, error: "bad_request" }, path);
    assert.deepEqual(await answer(path, BOTH, { method: "GET" }), { status: 405, error: "method_not_allowed" }, path);
  }
  for (const path of ["/v2/prove", "/v2/handles", "/v2/end", "/v2/nothing", "/v2/", "/v2", "/v2/push/"]) assert.deepEqual(await answer(path, BOTH), { status: 404, error: "not_found" }, path);
  for (const path of ["/v3/push", "/v02/push", "/v0/push", "/v12/push"]) assert.deepEqual(await answer(path, BOTH), { status: 404, error: "unknown_version", supported: [1, 2] }, path);
});

test("VERSIONS out of form answers 503 on every route", async () => {
  for (const VERSIONS of ["", "2", "2,1", "1, 2", " 1", "1,2,3", "1,1", "v1", "1,", 2, 1.2, true]) {
    for (const path of ["/v1/challenge", "/v1/push", "/v2/challenge", "/v2/push", "/v9/push", "/elsewhere"]) {
      assert.deepEqual(await answer(path, { ...ENV, VERSIONS }, { body: "{}" }), UNAVAILABLE, `${JSON.stringify(VERSIONS)}: ${path}`);
    }
  }
});

const OUTER = `{"title":"Example","body":"New message"}`;
const FAULTS: [string, Env][] = [
  ...["", "alert, background", "*,alert", "alert,*", "**", "Alert", "alert,", ",alert", "alert,,voip", "a-b", "alert;voip", "1"].map((PUSH_TYPES): [string, Env] => [`PUSH_TYPES ${JSON.stringify(PUSH_TYPES)}`, { PUSH_TYPES }]),
  ...["", "yes", "1", "TRUE", " true", 1].map((SEALED_ONLY): [string, Env] => [`SEALED_ONLY ${JSON.stringify(SEALED_ONLY)}`, { SEALED_ONLY }]),
  // Out of form though nothing needs it here.
  ...[
    "",
    "New message",
    `"New message"`,
    "[]",
    "null",
    "1",
    "{",
    "{ }",
    `{"body":"a"} `,
    `{"body": "a"}`,
    `{"body":"\\u0041"}`,
    `{"body":"a","body":"b"}`,
    `{"b":"a","1":"a"}`,
    `{"badge":1.0}`,
    `{"body":"\\ud800"}`,
    `{"body":"\ud800"}`,
    `{"loc-args":["\\udc00"]}`,
    `{"\\ud800":"a"}`,
    `{"a\\u0000":"a"}`,
    `{"a":{"b\\u0000":"a"}}`,
  ].map((OUTER_ALERT): [string, Env] => [`OUTER_ALERT ${JSON.stringify(OUTER_ALERT)}`, { OUTER_ALERT }]),
  ["OUTER_ALERT missing, for alert", { SEALED_ONLY: "true", PUSH_TYPES: "background,alert" }],
  ["OUTER_ALERT missing, for alert alone", { SEALED_ONLY: "true", PUSH_TYPES: "alert" }],
  ["OUTER_ALERT missing, for *", { SEALED_ONLY: "true", PUSH_TYPES: "*" }],
];

test("a v2 setting out of form answers 503 on the v2 routes alone, and 404 while VERSIONS is 1", async () => {
  const pairs = [{ handle: await handleOf("settings"), blob: "AA" }];
  for (const [label, settings] of FAULTS) {
    for (const path of V2_PATHS) {
      assert.deepEqual(await answer(path, { ...BOTH, ...settings }, { body: "{}" }), UNAVAILABLE, `${label}: ${path}`);
      assert.deepEqual(await answer(path, { ...ENV, ...settings }, { body: "{}" }), NOT_SERVED, `${label}, VERSIONS 1: ${path}`);
    }
    for (const env of [{ ...BOTH, ...settings }, { ...ENV, ...settings }]) {
      assert.equal((await answer("/v1/challenge", env)).status, 200, label);
      assert.deepEqual(await answer("/v1/push", env, { body: JSON.stringify({ pairs }) }), { status: 200, answers: ["accepted"], retryAfter: 0 }, label);
    }
    assert.deepEqual(await answer("/v9/push", { ...BOTH, ...settings }), { status: 404, error: "unknown_version", supported: [1, 2] }, label);
  }
});

test("a v1 setting out of form answers 503 on v2 too", async () => {
  for (const path of V2_PATHS) assert.deepEqual(await answer(path, { ...BOTH, SEND_BUDGET: "0" }, { body: "{}" }), UNAVAILABLE, path);
});

test("the forms that pass", async () => {
  const forms: Env[] = [
    { PUSH_TYPES: "*" },
    { PUSH_TYPES: "alert" },
    { PUSH_TYPES: "background,alert,liveactivity" },
    { PUSH_TYPES: "background,background" },
    { SEALED_ONLY: "true" },
    { SEALED_ONLY: true },
    { SEALED_ONLY: false },
    { SEALED_ONLY: "true", PUSH_TYPES: "background,background" },
    { SEALED_ONLY: "true", PUSH_TYPES: "*", OUTER_ALERT: OUTER },
    { OUTER_ALERT: OUTER },
    { OUTER_ALERT: "{}" },
    { OUTER_ALERT: `{"body":"Å 😀 \\u0000","loc-args":["a"]}` },
  ];
  for (const settings of forms) assert.equal((await answer("/v2/challenge", { ...BOTH, ...settings })).status, 200, JSON.stringify(settings));
});

test("the defaults: background alone, in any payload beside aps", async () => {
  const key = senderKey("settings");
  const handle = await handleOf("settings, keyed", key);
  const r = await push(
    BOTH,
    signed({ handle, headers: QUIET, payload: `{"aps":{"content-available":1},"mine":"words"}` }, key),
    { handle: await handleOf("settings"), headers: QUIET, payload: SILENT },
    signed({ handle, headers: ALERT, payload: `{"aps":{"alert":"words"}}` }, key),
  );
  assert.deepEqual((r as unknown as { results: Record<string, unknown>[] }).results.map((x) => x.error ?? x.status), [200, 200, "not_allowed"]);
});

test("PUSH_TYPES names what is taken: without background, a background push is refused too", async () => {
  const key = senderKey("settings");
  const handle = await handleOf("settings, keyed", key);
  const of = async (PUSH_TYPES: string) => {
    const types = ["alert", "background", "voip"];
    const r = await push({ ...BOTH, PUSH_TYPES }, ...types.map((t) => signed({ handle, headers: { "apns-push-type": t }, payload: SILENT }, key)));
    return (r as unknown as { results: Record<string, unknown>[] }).results.map((x) => x.error ?? x.status);
  };
  assert.deepEqual(await of("alert"), [200, "not_allowed", "not_allowed"]);
  assert.deepEqual(await of("background,voip"), ["not_allowed", 200, 200]);
  assert.deepEqual(await of("*"), [200, 200, 200]);
});
