// The second proof (PROTOCOL.md § 18), end to end over all of proof.json: `prove`, the push that carries the ticket,
// and `handles`. The store and Apple are stand-ins, and the ticket's IV is the vector's, so what goes to Apple is
// compared byte for byte.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { Env } from "../src/config.ts";
import { openHandle, packHandle } from "../src/handle.ts";
import { deriveSealKeyBytes, readSealConfig, sealAad } from "../src/seal.ts";
import { countOf, openTicket, packTicket } from "../src/ticket.ts";
import { NOW } from "./relay-env.ts";
import { host, type StoreCall, vectorEnv } from "./store-kit.ts";
import { hex, loadVector, toB64url, unhex } from "./vectors.ts";

type Prove = {
  name: string;
  body?: string;
  storeCalls: { call: "count"; count: string; until: number; gives: number | "fails" }[];
  status: number;
  answer: object;
  afterAnswer: { ticketLayoutHex: string; ivHex: string; url: string; headers: Record<string, string>; body: string } | null;
  appleAnswers?: { status: number; reason?: string } | { network: string };
};
type Handles = { name: string; request: object; status: number; answer: { error?: string; handleLayoutsHex?: (string | null)[]; handleExpiresAt?: number } };
const v = loadVector<{
  now: number;
  listedAppIds: string[];
  settings: Env;
  ring: Record<"current" | "previous", { keyId: number; secretHex: string }>;
  retiredKeyIds: number[];
  ticket: { aes256KeyHex: string; aadHex: string; fields: { expiresAt: number; apnsEnvironment: string; appId: string; apnsToken: string; senderKeys: string[] }; layoutHex: string; ticket: string };
  count: { apnsToken: string; count: string; until: number; next: { count: string; until: number } };
  prove: { cases: Prove[] };
  handles: { cases: Handles[]; ofTheFirstProve: { request: object; handleLayoutsHex: string[] }; requestRefusals: { name: string; body?: string; status: number; error: string }[] };
}>("proof.json");
const env = { ...vectorEnv(v), ...v.settings };
const ring = readSealConfig({ SEAL_KEY_CURRENT: env.SEAL_KEY_CURRENT as string, SEAL_KEY_PREVIOUS: env.SEAL_KEY_PREVIOUS as string })!;
const first = v.prove.cases[0];
const GOOD = JSON.parse(first.body!) as Record<string, unknown>;
const TOKEN = GOOD.apnsToken as string;

/** Runs `f` with this IV in place of random bytes. */
async function withIv<T>(ivHex: string | undefined, f: () => Promise<T>): Promise<T> {
  const random = crypto.getRandomValues;
  if (ivHex) crypto.getRandomValues = ((a: Uint8Array) => (a.set(unhex(ivHex)), a)) as typeof random;
  try {
    return await f();
  } finally {
    crypto.getRandomValues = random;
  }
}
const longBodies: Record<string, string> = {
  "over 4 KB": JSON.stringify({ ...GOOD, more: "x".repeat(4096) }),
};

// ---------- prove ----------

for (const c of v.prove.cases) {
  test(`proof.json: prove: ${c.name}`, async () => {
    const gives = c.storeCalls[0]?.gives;
    const reply = c.appleAnswers && ("network" in c.appleAnswers ? { network: true as const } : c.appleAnswers);
    const h = host({
      store: gives === "fails" ? "throws" : "works",
      ...(typeof gives === "number" && { gives }),
      ...(reply && { replies: { [TOKEN]: reply } }),
      finishes: c.name !== "a host that can't let work go on after the answer",
    });
    const r = await withIv(c.afterAnswer?.ivHex, async () => {
      const r = await h.post("/v2/prove", c.body ?? longBodies[c.name], env);
      await h.settle();
      return r;
    });
    assert.deepEqual(r.says, { status: c.status, ...c.answer });
    assert.equal(r.headers.get("cache-control"), "no-store");
    assert.deepEqual(h.asked(), c.storeCalls.map(({ gives: _, ...call }) => call));
    assert.deepEqual(h.sent.map(({ url, headers, body }) => ({ url, headers, body })), c.afterAnswer ? [{ url: c.afterAnswer.url, headers: c.afterAnswer.headers, body: c.afterAnswer.body }] : []);
    if (!c.afterAnswer) return;
    // The ticket that went out opens to the vector's layout.
    const opened = await openTicket(ring, JSON.parse(h.sent[0].body).proof.ticket, NOW);
    assert.ok(opened.ok);
    assert.equal(hex(packTicket(opened.ticket)), c.afterAnswer.ticketLayoutHex);
  });
}

test("three tickets in a minute, for each token, and the next minute starts anew", async () => {
  const h = host();
  const other = JSON.stringify({ ...GOOD, apnsToken: "ab".repeat(32) });
  for (let i = 0; i < 5; i++) assert.deepEqual((await h.post("/v2/prove", GOOD, env)).says, { status: 200 });
  assert.deepEqual((await h.post("/v2/prove", other, env)).says, { status: 200 });
  await h.settle();
  assert.deepEqual(h.sent.map((s) => s.url.slice(-64)), [TOKEN, TOKEN, TOKEN, "ab".repeat(32)]);
  const names = async (now: number) => {
    const at = host({ now });
    await at.post("/v2/prove", GOOD, env);
    return at.asked()[0] as Extract<StoreCall, { call: "count" }>;
  };
  const minute = Math.floor(NOW / 60) * 60;
  assert.deepEqual(await names(minute + 59), await names(minute));
  assert.notEqual((await names(minute + 60)).count, (await names(minute)).count);
});

test("the answer is out before the seal and the send, and is the same work at and past the limit", async () => {
  const proto = Object.getPrototypeOf(crypto.subtle) as Record<string, (...a: unknown[]) => Promise<unknown>>;
  const names = ["importKey", "deriveBits", "sign", "encrypt", "decrypt", "digest"];
  const originals = names.map((n) => proto[n]);
  const run = async (gives: number) => {
    const h = host({ gives });
    // Once before, so that every key that is derived once is there.
    await h.post("/v2/prove", GOOD, env);
    await h.settle();
    h.events.length = 0;
    for (const [i, n] of names.entries()) proto[n] = function (...a) { h.events.push(n); return originals[i].apply(this, a); };
    try {
      await h.post("/v2/prove", GOOD, env);
      // Whatever a microtask could do, it has done by now: the answer is a promise that has resolved.
      const answered = h.events.indexOf("answer");
      assert.equal(answered, h.events.length - 1, `nothing after the answer has begun when it goes out: ${h.events}`);
      const before = h.events.slice(0, answered);
      await h.settle();
      return { before, after: h.events.slice(answered + 1).sort() };
    } finally {
      for (const [i, n] of names.entries()) proto[n] = originals[i];
    }
  };
  const third = await run(3);
  const fourth = await run(4);
  assert.deepEqual(third.before, fourth.before, "what an answer waits for says nothing of the limit");
  assert.deepEqual(third.before, ["sign", "count", "waitUntil"]);
  assert.deepEqual(third.after, ["encrypt", "forget", "send"]);
  assert.deepEqual(fourth.after, ["forget"]);
});

test("the answer doesn't wait for Apple, which is given up on, once, and nothing is thrown", async () => {
  const h = host({ sendDeadlineMs: 50, replies: { [TOKEN]: () => new Promise(() => {}) } });
  const t0 = performance.now();
  assert.equal((await h.post("/v2/prove", GOOD, env)).status, 200);
  assert.ok(performance.now() - t0 < 45, "the answer is out");
  await h.settle();
  assert.equal(h.sent.length, 1);
});

test("a store that hangs, or gives no number: 503, and nothing is sent", async () => {
  for (const o of [{ store: "hangs" }, { store: "none" }, { gives: 0 }, { gives: "1" }, { gives: 1.5 }, { gives: undefined }] as const) {
    const h = host(o);
    assert.deepEqual((await h.post("/v2/prove", GOOD, env)).says, { status: 503, error: "unavailable" }, JSON.stringify(o));
    await h.settle();
    assert.deepEqual(h.sent, []);
  }
});

test("the store forgets after a prove, by the relay's clock, and a store that can't changes nothing", async () => {
  const h = host();
  h.memory.counts.set("00", { until: NOW, n: 9 });
  h.memory.ended.set("01", NOW - 1).set("02", NOW + 1);
  await h.post("/v2/prove", GOOD, env);
  await h.settle();
  assert.deepEqual(h.calls.at(-1), { call: "forget", now: NOW });
  assert.deepEqual([h.memory.counts.has("00"), [...h.memory.ended.keys()]], [false, ["02"]]);
  for (const forget of [() => Promise.reject(new Error("no")), () => new Promise<never>(() => {})]) {
    const g = host({ store: { forget } });
    assert.deepEqual((await g.post("/v2/prove", GOOD, env)).says, { status: 200 });
    await g.settle();
    assert.equal(g.sent.length, 1);
  }
});

// ---------- the count ----------

test("proof.json: the count's name, in this minute and the next", async () => {
  const token = unhex(v.count.apnsToken);
  for (const [now, want] of [[NOW, v.count], [NOW + 60, v.count.next]] as const) {
    const { name, until } = await countOf(ring, token, now);
    assert.deepEqual({ count: hex(name), until }, { count: want.count, until: want.until });
  }
});

// ---------- the ticket and `handles` ----------

test("proof.json: the ticket's key, AAD, fields and layout", async () => {
  const t = v.ticket;
  assert.equal(hex(await deriveSealKeyBytes(unhex(v.ring.current.secretHex), "ticket")), t.aes256KeyHex);
  assert.equal(hex(sealAad("ticket", v.ring.current.keyId)), t.aadHex);
  const opened = await openTicket(ring, t.ticket, NOW);
  assert.ok(opened.ok);
  assert.equal(hex(packTicket(opened.ticket)), t.layoutHex);
  const { token, senderKeys, ...rest } = opened.ticket;
  assert.deepEqual({ ...rest, apnsToken: hex(token), senderKeys: senderKeys.map(toB64url) }, t.fields);
});

/** Each handle of an answer as the layout it opens to, or null. */
const layoutsOf = (handles: unknown) =>
  Promise.all(
    (handles as (string | null)[]).map(async (s) => {
      if (s === null) return null;
      const opened = await openHandle(ring, s, { now: NOW, appIds: new Set(v.listedAppIds) });
      assert.ok(opened.ok);
      return hex(packHandle(opened.handle));
    }),
  );

test("proof.json: handles: every ticket, and no store is asked", async () => {
  const { about: _, ...ofFirst } = { about: 0, ...v.handles.ofTheFirstProve };
  const { request, ...answer } = ofFirst as unknown as { request: object; status: number; handleLayoutsHex: string[]; handleExpiresAt: number };
  const cases: Handles[] = [...v.handles.cases, { name: "the ticket that the first prove sends", request, status: answer.status, answer }];
  for (const c of cases) {
    const h = host({ store: "throws", finishes: false });
    const r = await h.post("/v2/handles", c.request, env);
    if (c.answer.error) assert.deepEqual(r.says, { status: c.status, error: c.answer.error }, c.name);
    else {
      assert.equal(r.status, c.status, `${c.name}: ${r.text}`);
      assert.deepEqual(Object.keys(r.body!), ["handles", "handleExpiresAt"], c.name);
      assert.equal(r.body!.handleExpiresAt, c.answer.handleExpiresAt, c.name);
      assert.deepEqual(await layoutsOf(r.body!.handles), c.answer.handleLayoutsHex, c.name);
    }
    assert.deepEqual([h.calls, h.sent], [[], []]);
  }
});

test("proof.json: handles: what refuses the request", async () => {
  for (const c of v.handles.requestRefusals) {
    assert.deepEqual((await host().post("/v2/handles", c.body ?? { ticket: "A".repeat(4096) }, env)).says, { status: c.status, error: c.error }, c.name);
  }
});

test("a ticket opens as nothing else: gone at v1's push, handle_dead at v2's, and end keeps nothing", async () => {
  const h = host();
  const on = { ...env, ENDED_HANDLES: "true" };
  const { ticket } = v.ticket;
  assert.deepEqual((await h.post("/v1/push", { pairs: [{ handle: ticket, blob: "AA" }] }, on)).body, { answers: ["gone"], retryAfter: 0 });
  assert.deepEqual((await h.post("/v2/push", { notifications: [{ handle: ticket, headers: {}, payload: "{}" }] }, on)).body, { results: [{ error: "handle_dead" }] });
  assert.deepEqual((await h.post("/v2/end", { handle: ticket, apnsToken: v.ticket.fields.apnsToken }, on)).says, { status: 200 });
  assert.deepEqual([h.calls, h.sent], [[], []]);
});

test("the whole way: prove, the ticket at the device, handles, and a push by each handle", async () => {
  const h = host();
  await h.post("/v2/prove", GOOD, env);
  await h.settle();
  const { proof } = JSON.parse(h.sent[0].body) as { proof: { nonce: string; ticket: string } };
  assert.equal(proof.nonce, GOOD.nonce);
  // Twice within its hour: two sets of handles, for the same keys.
  const [one, two] = [await h.post("/v2/handles", { ticket: proof.ticket }, env), await h.post("/v2/handles", { ticket: proof.ticket }, env)];
  assert.deepEqual(await layoutsOf(one.body!.handles), await layoutsOf(two.body!.handles));
  const handles = [...(one.body!.handles as string[]), ...(two.body!.handles as string[])];
  assert.equal(new Set(handles).size, 4);
  const pushed = await h.post("/v1/push", { pairs: handles.map((handle) => ({ handle, blob: "AA" })) }, env);
  assert.deepEqual(pushed.body, { answers: Array(4).fill("accepted"), retryAfter: 0 });
  assert.ok(h.sent[1].url.endsWith(TOKEN));
});
