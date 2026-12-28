// The relay keeps nothing and logs nothing (PROTOCOL.md § 11), but for what § 19 names at an instance that turns on § 18's
// proof or § 21's list. This file shows it four ways:
//
// 1. Its Wrangler file turns Cloudflare's logs, traces, Logpush and tail Workers off, and declares no binding.
// 2. Its source names no console, no storage and no execution context, but D1 and `waitUntil` in one place each.
// 3. Every route, driven to every outcome it has, runs under a watch. The watch records each use of a binding
//    (KV, D1, R2, Durable Objects, Analytics Engine, a queue or anything else in `env` that isn't a § 13 or § 20
//    setting), of the execution context (`waitUntil`, `passThroughOnException`), of the Cache API, each
//    console call, each write to stdout or stderr, each request to anywhere but Apple, and each promise that
//    fails with no one to catch it. The requests carry unique marker values: tokens, handles, blobs, an
//    attested key, an address, a user agent. Everything recorded, and every answer, is searched for them.
// 4. The same watch, with both parts on and a real D1: every row that it then holds is compared with § 19's table.
//
// A last test plants each kind of leak in a copy of the relay and checks the watch catches it, so the watch
// can't pass by seeing nothing.

import assert from "node:assert/strict";
import { createHash, createHmac, hkdfSync } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import type { ApnsFetch } from "../src/apns.ts";
import type { Env } from "../src/config.ts";
import { type ApnsEnvironment, HANDLE_LIFE_S, sealHandle } from "../src/handle.ts";
import worker, { makeHandler } from "../src/index.ts";
import { readSealConfig } from "../src/seal.ts";
import { d1Store } from "../src/store-d1.ts";
import { type KeyPair, keyFromLabel, makeAssertion, makeAttestation, makeAuthority, sha256, utf8 } from "./attest-kit.ts";
import { APP_ID, ENV, NOW, OTHER_LISTED_APP_ID } from "./relay-env.ts";
import { localD1 } from "./store-kit.ts";
import { ALERT, type Note, QUIET, senderKey, signed } from "./v2-kit.ts";
import { fromB64url, hex, toB64, toB64url } from "./vectors.ts";

const ROOT = join(import.meta.dirname, "..");

// ---------- 1. the Wrangler file ----------

/** JSON with comments and trailing commas, as Wrangler reads `wrangler.jsonc`. */
function parseJsonc(text: string): unknown {
  let out = "";
  for (let i = 0; i < text.length; ) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      assert.ok(end > 0, "an unclosed comment in wrangler.jsonc");
      i = end + 2;
    } else {
      out += c;
      i++;
    }
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, "$1"));
}

/**
 * The only keys the relay's Wrangler file may hold. None of them is a binding, a log or a trace. Any other
 * key (a KV namespace, a Durable Object, an `env` block, `logfwdr`, `unsafe`, ...) fails this test: adding
 * one is a change to § 11 first.
 */
const ALLOWED_KEYS = new Set([
  "$schema",
  "name",
  "main",
  "compatibility_date",
  "compatibility_flags",
  "observability",
  "logpush",
  "tail_consumers",
  "streaming_tail_consumers",
  "workers_dev",
  "preview_urls",
  "routes",
  "route",
  "vars",
  "limits",
]);

test("wrangler.jsonc: Cloudflare's logs, traces, Logpush and tail Workers are off, and there is no binding", () => {
  const config = parseJsonc(readFileSync(join(ROOT, "wrangler.jsonc"), "utf8")) as Record<string, unknown>;
  assert.deepEqual(
    Object.keys(config).filter((k) => !ALLOWED_KEYS.has(k)),
    [],
    "a key that isn't allowed: a binding, a log or a trace is a change to PROTOCOL.md § 11 first",
  );
  assert.deepEqual(config.observability, {
    enabled: false,
    logs: { enabled: false, invocation_logs: false },
    traces: { enabled: false },
    issues: { enabled: false },
  });
  assert.equal(config.logpush, false);
  assert.deepEqual(config.tail_consumers, []);
  assert.deepEqual(config.streaming_tail_consumers, []);
  assert.equal(config.workers_dev, false);
  assert.equal(config.preview_urls, false);
  // `vars` holds § 13's settings only, never a binding.
  if (config.vars !== undefined) {
    for (const [k, v] of Object.entries(config.vars as Record<string, unknown>)) {
      assert.ok(["string", "number", "boolean"].includes(typeof v), `vars.${k} is a setting, not an object`);
    }
  }
});

test("the README's example wrangler.jsonc is this one, so an instance that copies it keeps every log off", () => {
  const readme = readFileSync(join(ROOT, "README.md"), "utf8");
  const blocks = [...readme.matchAll(/```jsonc\n([\s\S]*?)```/g)].map((m) => m[1]);
  assert.equal(blocks.length, 1, "the README has one jsonc block: the example Wrangler file");
  assert.equal(blocks[0], readFileSync(join(ROOT, "wrangler.jsonc"), "utf8"));
});

test("the JSONC reader keeps strings whole and drops comments and trailing commas", () => {
  assert.deepEqual(parseJsonc('{\n  // a comment\n  "a": "x // not a comment", /* b */ "b": [1, 2,],\n  "c": "\\"/*\\"",\n}'), { a: "x // not a comment", b: [1, 2], c: '"/*"' });
});

// ---------- 2. the source ----------

test("the relay's source names no console, storage, cache or execution context, but D1 and waitUntil in one place each", () => {
  const forbidden = /\bconsole\s*\.|\bcaches\b|\bwaitUntil\b|\bpassThroughOnException\b|cloudflare:workers|\bDurableObject|\bKVNamespace\b|\bD1Database\b|\bR2Bucket\b|\bAnalyticsEngineDataset\b|\bprocess\s*\.|\bglobalThis\b/;
  // PROTOCOL.md § 22: the one store, which src/store-d1.ts is, and work after the answer, which `later` leaves.
  const allowed: Record<string, RegExp> = { "store-d1.ts": /\bD1Database\b/g, "index.ts": /\?: D1Database\b|^export type HostContext = \{ waitUntil\(|^  host\?\.waitUntil\(done\);$/g };
  let calls = 0;
  for (const file of readdirSync(join(ROOT, "src")).filter((f) => f.endsWith(".ts"))) {
    const lines = readFileSync(join(ROOT, "src", file), "utf8").split("\n");
    lines.forEach((line, i) => {
      const code = line.replace(/\/\*.*?\*\//g, "").replace(/\/\/.*$/, "").replace(/^\s*\*.*$/, "");
      calls += code.match(/\.waitUntil\b/g)?.length ?? 0;
      assert.ok(!forbidden.test(allowed[file] ? code.replace(allowed[file], "") : code), `src/${file}:${i + 1}: ${line.trim()}`);
    });
  }
  assert.equal(calls, 1, "one place leaves work for after the answer");
});

// ---------- 3. the watch ----------

/** Any value as searchable text: strings as they are, bytes as hex, errors with their stack and cause. */
function dump(v: unknown, seen = new Set<object>()): string {
  if (typeof v === "string") return v;
  if (typeof v !== "object" && typeof v !== "function") return String(v);
  if (v === null) return "null";
  if (typeof v === "function") return `[function ${v.name}]`;
  if (seen.has(v)) return "[cycle]";
  seen.add(v);
  if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
    const b = v instanceof ArrayBuffer ? new Uint8Array(v) : new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
    return `${hex(b)} ${Buffer.from(b).toString("latin1")}`;
  }
  const parts: string[] = [];
  if (v instanceof Error) parts.push(`${v.name}: ${v.message}`, String(v.stack), dump(v.cause, seen));
  if (v instanceof Request) parts.push(v.method, v.url, dump(v.headers, seen));
  if (v instanceof Response) parts.push(String(v.status), dump(v.headers, seen));
  if (v instanceof Headers || v instanceof Map) for (const [k, x] of v) parts.push(dump(k, seen), dump(x, seen));
  if (v instanceof Set) for (const x of v) parts.push(dump(x, seen));
  for (const k of Reflect.ownKeys(v)) {
    let x: unknown;
    try {
      x = (v as Record<PropertyKey, unknown>)[k];
    } catch {
      continue;
    }
    parts.push(`${String(k)}=${dump(x, seen)}`);
  }
  return parts.join(" ");
}

type Event = { kind: string; text: string };

/** The § 13 and § 20 settings: the only things in `env` the relay may read. */
const SETTINGS = new Set(["APP_IDS", "SEAL_KEY_CURRENT", "SEAL_KEY_PREVIOUS", "SEAL_KEYS_RETIRED", "APNS_KEY", "APNS_KEY_ID", "APNS_TEAM_ID", "ALLOW_DEVELOPMENT", "ALLOWED_CATEGORIES", "ALLOW_NO_CATEGORY", "SEND_BUDGET", "MAX_OPEN", "BASE_PATH", "VERSIONS", "PUSH_TYPES", "SEALED_ONLY", "OUTER_ALERT", "APP_PROOFS", "PROOF_ALERT", "ENDED_HANDLES", "HANDLE_DAYS"]);

/** A binding, or a cache, that records every use: each property read, call and construction, at any depth. */
function recorder(record: (e: Event) => void, kind: string, path: string): unknown {
  return new Proxy(function binding() {}, {
    get(_t, p) {
      record({ kind, text: `${path}.${String(p)}` });
      // Never thenable: awaiting a binding's call must not hang the relay, only be seen.
      if (p === "then") return undefined;
      return recorder(record, kind, `${path}.${String(p)}`);
    },
    apply(_t, _this, args) {
      record({ kind, text: `${path}(${args.map((a) => dump(a)).join(", ")})` });
      return recorder(record, kind, `${path}()`);
    },
    construct(_t, args) {
      record({ kind, text: `new ${path}(${args.map((a) => dump(a)).join(", ")})` });
      return recorder(record, kind, `new ${path}`) as object;
    },
    set(_t, p, v) {
      record({ kind, text: `${path}.${String(p)} = ${dump(v)}` });
      return true;
    },
    has(t, p) {
      record({ kind, text: `${String(p)} in ${path}` });
      return Reflect.has(t, p);
    },
    ownKeys() {
      record({ kind, text: `keys of ${path}` });
      return ["prototype"];
    },
  });
}

/** Bindings of every kind the relay must never use, sitting beside its settings. `STORE` too: only § 18 and § 21 may touch it. */
const BINDINGS = ["STORE", "RELAY_KV", "RELAY_DB", "RELAY_BUCKET", "RELAY_OBJECTS", "RELAY_ANALYTICS", "RELAY_QUEUE", "RELAY_SERVICE", "RELAY_LOGS"];

/** `env` as the Worker gets it: the settings, readable; every other name, and any listing, recorded. With `store`, `STORE` is it. */
function watchedEnv(settings: Env, record: (e: Event) => void, store?: unknown): Env {
  const target: Record<string, unknown> = { ...settings };
  for (const b of BINDINGS) target[b] = recorder(record, "binding", `env.${b}`);
  if (store) target.STORE = store;
  return new Proxy(target, {
    get(t, p) {
      if (typeof p === "string" && (SETTINGS.has(p) || (store && p === "STORE"))) return t[p];
      record({ kind: "binding", text: `env.${String(p)}` });
      return typeof p === "string" ? t[p] : undefined;
    },
    has(t, p) {
      if (typeof p === "string" && SETTINGS.has(p)) return p in t;
      record({ kind: "binding", text: `${String(p)} in env` });
      return p in t;
    },
    ownKeys(t) {
      record({ kind: "binding", text: "keys of env" });
      return Reflect.ownKeys(t);
    },
    getOwnPropertyDescriptor(t, p) {
      if (!(typeof p === "string" && SETTINGS.has(p))) record({ kind: "binding", text: `descriptor of env.${String(p)}` });
      return Reflect.getOwnPropertyDescriptor(t, p);
    },
    set(_t, p, v) {
      record({ kind: "binding", text: `env.${String(p)} = ${dump(v)}` });
      return true;
    },
    deleteProperty(_t, p) {
      record({ kind: "binding", text: `delete env.${String(p)}` });
      return true;
    },
    defineProperty(_t, p) {
      record({ kind: "binding", text: `define env.${String(p)}` });
      return true;
    },
  }) as Env;
}

const APNS_URL = /^https:\/\/api(?:\.sandbox)?\.push\.apple\.com\/3\/device\/[0-9a-f]+$/;

type AppleReply = { status: number; body?: string } | { network: true } | { hang: true };

/**
 * The watch. While it runs, the console, stdout, stderr, the global `fetch`, the Cache API and unhandled
 * rejections are all recorded. A request to Apple's push hosts goes to `apple` and is answered from
 * `appleReplies`, keyed by device token. A request anywhere else is recorded, and fails.
 */
class Watch {
  readonly events: Event[] = [];
  readonly toApple: { url: string; text: string }[] = [];
  appleReplies: Record<string, AppleReply> = {};
  readonly #undo: (() => void)[] = [];

  readonly record = (e: Event) => {
    this.events.push(e);
  };

  /** `forward` says which writes to stdout and stderr still reach them: the test runner reports through them. */
  start(o: { forward: (text: string) => boolean }) {
    const g = globalThis as Record<string, unknown>;
    const c = console as unknown as Record<string, unknown>;
    for (const m of Object.getOwnPropertyNames(console)) {
      const original = c[m];
      if (typeof original !== "function") continue;
      c[m] = (...args: unknown[]) => this.record({ kind: "console", text: `console.${m}(${args.map((a) => dump(a)).join(", ")})` });
      this.#undo.push(() => (c[m] = original));
    }
    for (const stream of [process.stdout, process.stderr]) {
      const write = stream.write;
      const name = stream === process.stdout ? "stdout" : "stderr";
      stream.write = ((chunk: unknown, ...rest: unknown[]) => {
        const text = dump(chunk);
        this.record({ kind: name, text });
        return o.forward(text) ? (write as (...a: unknown[]) => boolean).call(stream, chunk, ...rest) : true;
      }) as typeof stream.write;
      this.#undo.push(() => (stream.write = write));
    }
    const fetch = g.fetch;
    g.fetch = (input: RequestInfo | URL, init?: RequestInit) => this.#fetch(input, init);
    this.#undo.push(() => (g.fetch = fetch));
    const hadCaches = Object.hasOwn(g, "caches");
    const caches = g.caches;
    g.caches = recorder(this.record, "cache", "caches");
    this.#undo.push(() => (hadCaches ? (g.caches = caches) : delete g.caches));
    // The test runner's own listener would fail the test on its own; while the watch runs, it records instead.
    const listeners = process.rawListeners("unhandledRejection") as ((...a: unknown[]) => void)[];
    process.removeAllListeners("unhandledRejection");
    const onRejection = (reason: unknown) => this.record({ kind: "rejection", text: dump(reason) });
    process.on("unhandledRejection", onRejection);
    this.#undo.push(() => {
      process.off("unhandledRejection", onRejection);
      for (const l of listeners) process.on("unhandledRejection", l);
    });
  }

  /** Stops the watch, after letting any work the relay left running reach its next turn. */
  async stop() {
    await new Promise((r) => setTimeout(r, 20));
    await new Promise((r) => setImmediate(r));
    for (const undo of this.#undo.splice(0).reverse()) undo();
  }

  async #fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    const request = new Request(input, init);
    const text = `${request.method} ${request.url} ${dump(request.headers)} ${await request.text()}`;
    if (!APNS_URL.test(request.url)) {
      this.record({ kind: "fetch", text });
      throw new TypeError("the watch lets the relay reach only Apple");
    }
    this.toApple.push({ url: request.url, text });
    const reply = this.appleReplies[request.url.slice(request.url.lastIndexOf("/") + 1)];
    if (!reply) throw new TypeError(`no reply for ${request.url}`);
    if ("network" in reply) throw new TypeError(`the connection to ${request.url} was lost`);
    if ("hang" in reply) {
      return new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(new Error(`gave up on ${request.url}`)), { once: true }));
    }
    return new Response(reply.body ?? null, { status: reply.status, headers: { "apns-id": "00000000-0000-0000-0000-000000000000" } });
  }
}

// ---------- the markers ----------

const label = (s: string) => createHash("sha256").update(`blind-relay keeps-nothing test: ${s}`).digest();
const tokenFor = (name: string) => new Uint8Array(label(`token ${name}`));

/** A sealed value with its last byte changed: it no longer opens. */
const tamper = (sealed: string) => {
  const b = fromB64url(sealed);
  b[b.length - 1] ^= 1;
  return toB64url(b);
};

/** Every value a request carries that the relay must never keep, log or echo, in each encoding it could take. */
class Markers {
  readonly #needles = new Map<string, string>();

  bytes(name: string, b: Uint8Array) {
    for (const s of [hex(b), hex(b).toUpperCase(), toB64(b), toB64url(b)]) this.#add(name, s);
  }

  /** A string, and, when it is base64url, the hex of its bytes. */
  text(name: string, s: string) {
    this.#add(name, s);
    if (/^[A-Za-z0-9_-]+$/.test(s) && s.length >= 16) this.bytes(name, fromB64url(s));
  }

  #add(name: string, s: string) {
    // A short needle would match by chance; every marker is long enough not to.
    assert.ok(s.length >= 12, `${name} is too short to be a marker`);
    this.#needles.set(s, name);
  }

  /** The markers found in `text`, by name. */
  findIn(text: string): string[] {
    const found = new Set<string>();
    for (const [needle, name] of this.#needles) if (text.includes(needle)) found.add(name);
    return [...found];
  }

  get size() {
    return this.#needles.size;
  }
}

const ADDRESS_V4 = "198.51.100.173";
const ADDRESS_V6 = "2001:db8:5ec:7e57::173";
const USER_AGENT = "keeps-nothing-marker-agent/7.3";
const CF_RAY = "8f0e7e57ab5ec0de-ZZZ";
const CITY = "Keepsnothingtown";
const AS_ORG = "Keeps Nothing Marker Networks";

/** What a caller always sends: its address in Cloudflare's headers and `request.cf`, and its user agent. */
function addressed(request: Request): Request {
  const headers = new Headers(request.headers);
  headers.set("cf-connecting-ip", ADDRESS_V4);
  headers.set("x-real-ip", ADDRESS_V4);
  headers.set("x-forwarded-for", `${ADDRESS_V4}, ${ADDRESS_V6}`);
  headers.set("true-client-ip", ADDRESS_V6);
  headers.set("cf-connecting-ipv6", ADDRESS_V6);
  headers.set("cf-ipcountry", "ZZ");
  headers.set("cf-ray", CF_RAY);
  headers.set("user-agent", USER_AGENT);
  const out = new Request(request, { headers });
  Object.defineProperty(out, "cf", { value: { country: "ZZ", city: CITY, asOrganization: AS_ORG, clientTcpRtt: 7 } });
  return out;
}

// ---------- driving the relay ----------

type Fetch = (request: Request, env: Env, ctx: ExecutionContext) => Promise<Response>;
type Outcome = { label: string; status: number; body: unknown; text: string; headers: string };

const BASE = "https://relay.example.com/apns";

/** A relay with the test anchor and a fixed clock, reaching Apple through the global `fetch`, as the Worker does. */
const relayAt = (anchor: Dependencies["anchor"], now: number, sendDeadlineMs = 30_000): Fetch =>
  (makeHandler({ anchor, now: () => now, fetch: ((url, init) => fetch(url, init)) as ApnsFetch, sendDeadlineMs, store: (env) => env.STORE && d1Store(env.STORE), storeDeadlineMs: 2000 }) as ExportedHandler<Env>).fetch as Fetch;
type Dependencies = Parameters<typeof makeHandler>[0];

/** The Worker as Cloudflare runs it: its own clock and Apple's root. */
const theWorker = (worker as ExportedHandler<Env>).fetch as Fetch;

class Driver {
  readonly outcomes: Outcome[] = [];
  readonly watch: Watch;
  readonly markers: Markers;
  /** What the relay left for after its answers, at a host with a store. */
  readonly after: { label: string; work: Promise<unknown> }[] = [];
  constructor(watch: Watch, markers: Markers) {
    this.watch = watch;
    this.markers = markers;
  }

  /** One request, with the caller's address, through a watched `env` and a watched execution context. */
  async send(handler: Fetch, label: string, path: string, init: { method?: string; body?: string; contentType?: string | null; env?: Env; store?: unknown } = {}): Promise<Outcome> {
    const headers = new Headers();
    if (init.contentType !== null) headers.set("content-type", init.contentType ?? "application/json");
    const request = addressed(new Request(`${BASE}${path}`, { method: init.method ?? "POST", headers, body: init.body }));
    const watched = recorder(this.watch.record, "context", "ctx") as ExecutionContext;
    // With a store, `waitUntil` is there to be used, and who used it is written down. Nothing else of the context is.
    const waitUntil = (work: Promise<unknown>) => void this.after.push({ label, work });
    const ctx = init.store ? new Proxy(watched, { get: (t, p) => (p === "waitUntil" ? waitUntil : Reflect.get(t, p)) }) : watched;
    const response = await handler(request, watchedEnv(init.env ?? ENV, this.watch.record, init.store), ctx);
    const text = await response.text();
    let body: unknown = null;
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
    const outcome = { label, status: response.status, body, text, headers: dump(response.headers) };
    this.outcomes.push(outcome);
    return outcome;
  }

  /** The same, and the answer must be this refusal. */
  async refused(handler: Fetch, label: string, path: string, expected: Record<string, unknown> & { status: number }, init: Parameters<Driver["send"]>[3] = {}) {
    const { status, ...error } = expected;
    const r = await this.send(handler, label, path, init);
    assert.deepEqual({ status: r.status, body: r.body }, { status, body: error }, label);
  }
}

/** Client data, as the app signs it. */
const clientDataOf = (challenge: string, token: Uint8Array, o: Record<string, unknown> = {}) =>
  JSON.stringify({ v: 1, challenge, apnsToken: hex(token), apnsEnvironment: "production", handles: 20, ...o });

/**
 * Drives every route to every outcome, under the watch, and seeds the markers each request carries. Each
 * outcome is checked as it comes, so a relay that answered everything the same way couldn't pass.
 */
async function driveEverything(d: Driver) {
  const { markers, watch } = d;
  const authority = await makeAuthority(NOW);
  const appKey: KeyPair = await keyFromLabel("P-256", "blind-relay keeps-nothing test: an App Attest key");
  const otherKey: KeyPair = await keyFromLabel("P-256", "blind-relay keeps-nothing test: another App Attest key");
  const relay = relayAt(authority.anchor, NOW);
  markers.bytes("the App Attest public key", appKey.point);
  markers.bytes("the App Attest key ID", sha256(appKey.point));

  const TOKEN = tokenFor("attest and mint");
  markers.bytes("the APNs token at attest and mint", TOKEN);

  const challenge = async (r: Fetch = relay, env: Env = ENV) => {
    const a = await d.send(r, "challenge: issued", "/v1/challenge", { env });
    assert.equal(a.status, 200, a.text);
    const c = (a.body as { challenge: string }).challenge;
    markers.text("a challenge", c);
    return c;
  };
  const attestBody = async (o: { clientData?: string; appId?: string; nonce?: Uint8Array } = {}) => {
    const clientData = o.clientData ?? clientDataOf(await challenge(), TOKEN);
    const { attestation, keyId } = await makeAttestation({ authority, key: appKey, clientDataHash: sha256(utf8(clientData)), appId: o.appId ?? APP_ID, now: NOW, nonce: o.nonce });
    markers.bytes("an attestation", attestation);
    markers.text("client data", clientData);
    return JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(attestation), clientData });
  };
  const mintBody = async (attestedKey: string, o: { clientData?: string; key?: KeyPair } = {}) => {
    const clientData = o.clientData ?? clientDataOf(await challenge(), TOKEN);
    const assertion = await makeAssertion({ key: o.key ?? appKey, clientDataHash: sha256(utf8(clientData)), appId: APP_ID });
    markers.bytes("an assertion", assertion);
    markers.text("client data", clientData);
    return JSON.stringify({ attestedKey, assertion: toB64url(assertion), clientData });
  };

  // ----- every route: what comes before the route -----
  await d.refused(relay, "a path outside the mount", `/../elsewhere/${hex(TOKEN)}`, { status: 404, error: "not_found" });
  await d.refused(relay, "an unknown route", `/v1/${hex(TOKEN)}`, { status: 404, error: "not_found" });
  await d.refused(relay, "an unknown version", "/v7/push", { status: 404, error: "unknown_version", supported: [1] });
  for (const path of ["/v1/challenge", "/v1/attest", "/v1/mint", "/v1/push"]) {
    await d.refused(relay, `GET ${path}`, path, { status: 405, error: "method_not_allowed" }, { method: "GET" });
    await d.refused(relay, `text/plain ${path}`, path, { status: 405, error: "method_not_allowed" }, { body: hex(TOKEN), contentType: "text/plain" });
    const { SEAL_KEY_CURRENT: _, ...unconfigured } = ENV;
    await d.refused(relay, `no configuration ${path}`, path, { status: 503, error: "unavailable" }, { body: JSON.stringify({ token: hex(TOKEN) }), env: unconfigured });
  }

  // ----- challenge -----
  assert.equal((await d.send(relay, "challenge: an empty body", "/v1/challenge")).status, 200);
  assert.equal((await d.send(relay, "challenge: {}", "/v1/challenge", { body: "{}" })).status, 200);
  await d.refused(relay, "challenge: not JSON", "/v1/challenge", { status: 400, error: "bad_request" }, { body: `not json ${hex(TOKEN)}` });
  await d.refused(relay, "challenge: too large", "/v1/challenge", { status: 413, error: "too_large" }, { body: JSON.stringify({ token: hex(TOKEN), pad: "x".repeat(4096) }) });

  // ----- attest -----
  const attested = await d.send(relay, "attest: accepted", "/v1/attest", { body: await attestBody() });
  assert.equal(attested.status, 200, attested.text);
  const attestedKey = (attested.body as { attestedKey: string }).attestedKey;
  markers.text("the attested key", attestedKey);
  for (const h of (attested.body as { handles: string[] }).handles) markers.text("a handle from attest", h);

  const good = JSON.parse(await attestBody());
  await d.refused(relay, "attest: not JSON", "/v1/attest", { status: 400, error: "bad_request" }, { body: `{${hex(TOKEN)}` });
  await d.refused(relay, "attest: a field missing", "/v1/attest", { status: 400, error: "bad_request" }, { body: JSON.stringify({ ...good, keyId: undefined }) });
  await d.refused(relay, "attest: client data that breaks § 6.4", "/v1/attest", { status: 400, error: "bad_request" }, { body: JSON.stringify({ ...good, clientData: clientDataOf("x", TOKEN, { v: 2 }) }) });
  await d.refused(relay, "attest: a challenge the relay didn't seal", "/v1/attest", { status: 401, error: "challenge_invalid" }, {
    body: await attestBody({ clientData: clientDataOf(tamper(await challenge()), TOKEN) }),
  });
  const stale = clientDataOf(await challenge(), TOKEN);
  await d.refused(relayAt(authority.anchor, NOW + 121), "attest: an expired challenge", "/v1/attest", { status: 401, error: "challenge_expired" }, { body: await attestBody({ clientData: stale }) });
  await d.refused(relay, "attest: an attestation that fails a check", "/v1/attest", { status: 401, error: "attestation_invalid", step: "nonce" }, { body: await attestBody({ nonce: sha256(utf8("other client data")) }) });
  await d.refused(relay, "attest: an app that isn't listed", "/v1/attest", { status: 403, error: "app_not_allowed" }, { body: await attestBody({ appId: "ABCDE12345.com.example.unlisted" }) });
  await d.refused(relay, "attest: too large", "/v1/attest", { status: 413, error: "too_large" }, { body: JSON.stringify({ ...good, pad: "x".repeat(16384) }) });
  const broken = relayAt({ subject: authority.anchor.subject, curve: "P-384", key: () => Promise.reject(new Error(`a fault, holding ${hex(TOKEN)}`)) } as never, NOW);
  await d.refused(broken, "attest: an unexpected fault", "/v1/attest", { status: 500, error: "internal" }, { body: await attestBody() });

  // ----- mint -----
  const minted = await d.send(relay, "mint: accepted", "/v1/mint", { body: await mintBody(attestedKey) });
  assert.equal(minted.status, 200, minted.text);
  const resealed = (minted.body as { attestedKey: string }).attestedKey;
  markers.text("the re-sealed attested key", resealed);
  for (const h of (minted.body as { handles: string[] }).handles) markers.text("a handle from mint", h);

  const forgedKey = tamper(attestedKey);
  markers.text("a forged attested key", forgedKey);
  await d.refused(relay, "mint: not JSON", "/v1/mint", { status: 400, error: "bad_request" }, { body: `${attestedKey}` });
  await d.refused(relay, "mint: a field missing", "/v1/mint", { status: 400, error: "bad_request" }, { body: JSON.stringify({ attestedKey, clientData: clientDataOf("x", TOKEN) }) });
  await d.refused(relay, "mint: an attested key the relay didn't seal", "/v1/mint", { status: 401, error: "attested_key_invalid" }, { body: await mintBody(forgedKey) });
  const later = NOW + 366 * 86400;
  await d.refused(relayAt(authority.anchor, later), "mint: an expired attested key", "/v1/mint", { status: 401, error: "attested_key_expired" }, {
    body: await mintBody(attestedKey, { clientData: clientDataOf(await challenge(relayAt(authority.anchor, later)), TOKEN) }),
  });
  const unlisted = { ...ENV, APP_IDS: OTHER_LISTED_APP_ID };
  await d.refused(relay, "mint: an app no longer listed", "/v1/mint", { status: 403, error: "app_not_allowed" }, { body: await mintBody(attestedKey, { clientData: clientDataOf(await challenge(relay, unlisted), TOKEN) }), env: unlisted });
  await d.refused(relay, "mint: an assertion by another key", "/v1/mint", { status: 401, error: "assertion_invalid", step: "signature" }, { body: await mintBody(attestedKey, { key: otherKey }) });
  await d.refused(relay, "mint: a challenge the relay didn't seal", "/v1/mint", { status: 401, error: "challenge_invalid" }, {
    body: await mintBody(attestedKey, { clientData: clientDataOf(tamper(await challenge()), TOKEN) }),
  });
  await d.refused(relayAt(authority.anchor, NOW + 121), "mint: an expired challenge", "/v1/mint", { status: 401, error: "challenge_expired" }, { body: await mintBody(attestedKey, { clientData: stale }) });
  await d.refused(relay, "mint: too large", "/v1/mint", { status: 413, error: "too_large" }, { body: JSON.stringify({ attestedKey, pad: "x".repeat(4096) }) });

  // ----- push: every answer a pair can get -----
  const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string, SEAL_KEY_PREVIOUS: ENV.SEAL_KEY_PREVIOUS as string })!;
  const blob = (name: string, bytes = 400) => {
    const b = new Uint8Array(bytes);
    for (let i = 0; i < bytes; i += 32) b.set(label(`blob ${name} ${i}`).subarray(0, Math.min(32, bytes - i)), i);
    const s = toB64url(b);
    markers.text(`the blob ${name}`, s);
    return s;
  };
  const handleOf = async (name: string, o: { apnsEnvironment?: ApnsEnvironment; appId?: string; expiresAt?: number } = {}) => {
    const token = tokenFor(name);
    markers.bytes(`the APNs token ${name}`, token);
    const h = await sealHandle(ring, { expiresAt: o.expiresAt ?? NOW + HANDLE_LIFE_S, apnsEnvironment: o.apnsEnvironment ?? "production", appId: o.appId ?? APP_ID, token });
    markers.text(`the handle ${name}`, h);
    return { token: hex(token), handle: h };
  };
  const reason = (r: string, token: string) => JSON.stringify({ reason: r, echo: token });

  const acc = await handleOf("accepted");
  const accTwin = await handleOf("accepted"); // Another handle for the same device: deduped.
  const gone410 = await handleOf("gone 410");
  const gone400 = await handleOf("gone 400");
  const tooBig = await handleOf("refused 413");
  const busy = await handleOf("again 429");
  const fault = await handleOf("again 500");
  const lost = await handleOf("again, network");
  const dev = await handleOf("accepted, development", { apnsEnvironment: "development" });
  const badBlob = await handleOf("refused, bad blob");
  const expired = await handleOf("gone, expired", { expiresAt: NOW - 1 });
  const notListed = await handleOf("gone, app not listed", { appId: "ABCDE12345.com.example.unlisted" });
  const pastBudget = await handleOf("again, past the send budget");
  const pastOpen = await handleOf("again, past MAX_OPEN");
  const forgedHandle = tamper(acc.handle);
  markers.text("a forged handle", forgedHandle);
  watch.appleReplies = {
    [acc.token]: { status: 200, body: reason("", acc.token) },
    [gone410.token]: { status: 410, body: reason("Unregistered", gone410.token) },
    [gone400.token]: { status: 400, body: reason("BadDeviceToken", gone400.token) },
    [tooBig.token]: { status: 413, body: reason("PayloadTooLarge", tooBig.token) },
    [busy.token]: { status: 429, body: reason("TooManyRequests", busy.token) },
    [fault.token]: { status: 500, body: reason("InternalServerError", fault.token) },
    [lost.token]: { network: true },
    [dev.token]: { status: 200 },
    [pastBudget.token]: { status: 200 },
    [pastOpen.token]: { status: 200 },
  };
  const pairs = [
    { handle: acc.handle, blob: blob("accepted") },
    { handle: accTwin.handle, blob: blob("deduped") },
    { handle: gone410.handle, blob: blob("gone 410") },
    { handle: gone400.handle, blob: blob("gone 400") },
    { handle: tooBig.handle, blob: blob("refused 413") },
    { handle: busy.handle, blob: blob("again 429") },
    { handle: fault.handle, blob: blob("again 500") },
    { handle: lost.handle, blob: blob("again, network") },
    { handle: dev.handle, blob: blob("development") },
    { handle: badBlob.handle, blob: `${blob("refused")}=` },
    { handle: expired.handle, blob: blob("expired") },
    { handle: forgedHandle, blob: blob("forged") },
    { handle: notListed.handle, blob: blob("not listed") },
    { handle: pastBudget.handle, blob: blob("past the budget") },
    { handle: pastOpen.handle, blob: blob("past MAX_OPEN") },
  ];
  const windowed = { ...ENV, SEND_BUDGET: "9", MAX_OPEN: "14" };
  const pushed = await d.send(relay, "push: every answer", "/v1/push", { body: JSON.stringify({ pairs }), env: windowed });
  assert.deepEqual(pushed.body, {
    answers: ["accepted", "accepted", "gone", "gone", "refused", "again", "again", "again", "accepted", "refused", "gone", "gone", "gone", "again", "again"],
    retryAfter: 1200,
  });
  assert.equal(watch.toApple.length, 8, "one send per device in the window");

  const hung = await handleOf("again, deadline");
  watch.appleReplies[hung.token] = { hang: true };
  const slow = await d.send(relayAt(authority.anchor, NOW, 50), "push: a send past the deadline", "/v1/push", { body: JSON.stringify({ pairs: [{ handle: hung.handle, blob: blob("deadline") }] }) });
  assert.deepEqual(slow.body, { answers: ["again"], retryAfter: 60 });

  const one = { handle: acc.handle, blob: blob("one") };
  await d.refused(relay, "push: not JSON", "/v1/push", { status: 400, error: "bad_request" }, { body: `${acc.handle} ${one.blob}` });
  await d.refused(relay, "push: no pairs", "/v1/push", { status: 400, error: "bad_request" }, { body: JSON.stringify({ pairs: [], handle: acc.handle }) });
  await d.refused(relay, "push: a pair that isn't two strings", "/v1/push", { status: 400, error: "bad_request" }, { body: JSON.stringify({ pairs: [{ handle: acc.handle, blob: 5 }] }) });
  await d.refused(relay, "push: too many pairs", "/v1/push", { status: 413, error: "too_many_pairs" }, { body: JSON.stringify({ pairs: Array.from({ length: 101 }, () => one) }) });
  await d.refused(relay, "push: too large", "/v1/push", { status: 413, error: "too_large" }, { body: JSON.stringify({ pairs: [one, { handle: acc.handle, blob: "A".repeat(512 * 1024) }] }) });

  // ----- a seal key that fails to derive: again at push, 503 elsewhere -----
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const deriveBits = proto.deriveBits;
  proto.deriveBits = () => Promise.reject(new Error(`derivation failed, holding ${acc.token}`));
  try {
    // Fresh settings, so the ring has derived no key yet.
    const p = await d.send(relay, "push: a seal key that fails to derive", "/v1/push", { body: JSON.stringify({ pairs: [one] }), env: { ...ENV, SEND_BUDGET: "41" } });
    assert.deepEqual(p.body, { answers: ["again"], retryAfter: 60 });
    await d.refused(relay, "challenge: a seal key that fails to derive", "/v1/challenge", { status: 503, error: "unavailable" }, { env: { ...ENV, SEND_BUDGET: "42" } });
    await d.refused(relay, "attest: a seal key that fails to derive", "/v1/attest", { status: 503, error: "unavailable" }, { body: JSON.stringify(good), env: { ...ENV, SEND_BUDGET: "43" } });
    await d.refused(relay, "mint: a seal key that fails to derive", "/v1/mint", { status: 503, error: "unavailable" }, { body: await mintBody(attestedKey, { clientData: clientDataOf("unused", TOKEN) }), env: { ...ENV, SEND_BUDGET: "44" } });
  } finally {
    proto.deriveBits = deriveBits;
  }

  // ----- the Worker itself, with its own clock and Apple's root -----
  await d.refused(theWorker, "the Worker: no settings", "/v1/push", { status: 503, error: "unavailable" }, { body: JSON.stringify({ pairs: [one] }), env: {} });
  assert.equal((await d.send(theWorker, "the Worker: a challenge", "/v1/challenge")).status, 200);
  await d.refused(theWorker, "the Worker: an attestation not from Apple", "/v1/attest", { status: 401, error: "attestation_invalid", step: "x5c" }, {
    body: await attestBody({ clientData: clientDataOf(await challenge(theWorker), TOKEN) }),
  });
  const live = await handleOf("the Worker's push", { expiresAt: Math.floor(Date.now() / 1000) + HANDLE_LIFE_S });
  watch.appleReplies[live.token] = { status: 200 };
  const viaWorker = await d.send(theWorker, "the Worker: a push", "/v1/push", { body: JSON.stringify({ pairs: [{ handle: live.handle, blob: blob("the Worker's push") }] }) });
  assert.deepEqual(viaWorker.body, { answers: ["accepted"], retryAfter: 0 });
}

/** The same for the v2 routes (§ 14, § 15), on an instance that serves them. */
async function driveV2(d: Driver) {
  const { markers, watch } = d;
  const authority = await makeAuthority(NOW);
  const appKey: KeyPair = await keyFromLabel("P-256", "blind-relay keeps-nothing test: an App Attest key, v2");
  const relay = relayAt(authority.anchor, NOW);
  const env: Env = { ...ENV, VERSIONS: "1,2", PUSH_TYPES: "background,alert" };
  markers.bytes("the App Attest public key, v2", appKey.point);
  const TOKEN = tokenFor("attest and mint, v2");
  markers.bytes("the APNs token at attest and mint, v2", TOKEN);
  const keys = Array.from({ length: 20 }, (_, i) => senderKey(`keeps nothing ${i}`));
  for (const k of keys) markers.bytes("a sender's public key", k.publicKey);

  // ----- what comes before the route -----
  await d.refused(relay, "v2: a route while VERSIONS is 1", `/v2/push/${hex(TOKEN)}`, { status: 404, error: "unknown_version", supported: [1] });
  await d.refused(relay, "v2: an unknown route", `/v2/${hex(TOKEN)}`, { status: 404, error: "not_found" }, { env });
  for (const path of ["/v2/challenge", "/v2/attest", "/v2/mint", "/v2/push"]) {
    await d.refused(relay, `v2: GET ${path}`, path, { status: 405, error: "method_not_allowed" }, { method: "GET", env });
    await d.refused(relay, `v2: text/plain ${path}`, path, { status: 405, error: "method_not_allowed" }, { body: hex(TOKEN), contentType: "text/plain", env });
    await d.refused(relay, `v2: a setting out of form ${path}`, path, { status: 503, error: "unavailable" }, { body: JSON.stringify({ token: hex(TOKEN) }), env: { ...env, SEALED_ONLY: "maybe" } });
  }

  // ----- challenge, attest and mint -----
  const clientData = async (o: Record<string, unknown> = {}) => {
    const a = await d.send(relay, "v2 challenge: issued", "/v2/challenge", { env });
    assert.equal(a.status, 200, a.text);
    const { challenge } = a.body as { challenge: string };
    markers.text("a challenge", challenge);
    const s = JSON.stringify({ v: 2, challenge, apnsToken: hex(TOKEN), apnsEnvironment: "production", senderKeys: keys.map((k) => toB64url(k.publicKey)), ...o });
    markers.text("client data", s);
    return s;
  };
  const attestBody = async (s: string) => {
    const { attestation, keyId } = await makeAttestation({ authority, key: appKey, clientDataHash: sha256(utf8(s)), appId: APP_ID, now: NOW });
    markers.bytes("an attestation", attestation);
    return JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(attestation), clientData: s });
  };
  const mintBody = async (attestedKey: string, s: string) => {
    const assertion = await makeAssertion({ key: appKey, clientDataHash: sha256(utf8(s)), appId: APP_ID });
    markers.bytes("an assertion", assertion);
    return JSON.stringify({ attestedKey, assertion: toB64url(assertion), clientData: s });
  };
  const attested = await d.send(relay, "v2 attest: accepted", "/v2/attest", { env, body: await attestBody(await clientData()) });
  assert.equal(attested.status, 200, attested.text);
  const { attestedKey, handles } = attested.body as { attestedKey: string; handles: string[] };
  markers.text("the attested key", attestedKey);
  for (const h of handles) markers.text("a handle from attest", h);
  const minted = await d.send(relay, "v2 mint: accepted", "/v2/mint", { env, body: await mintBody(attestedKey, await clientData()) });
  assert.equal(minted.status, 200, minted.text);
  markers.text("the re-sealed attested key", (minted.body as { attestedKey: string }).attestedKey);
  for (const h of (minted.body as { handles: string[] }).handles) markers.text("a handle from mint", h);
  for (const [name, o] of [["client data v1", { v: 1, handles: 1 }], ["a repeated key", { senderKeys: Array(2).fill(toB64url(keys[0].publicKey)) }], ["a key with padding", { senderKeys: [`${toB64url(keys[0].publicKey)}=`] }]] as const) {
    const s = await clientData(o);
    await d.refused(relay, `v2 attest: ${name}`, "/v2/attest", { status: 400, error: "bad_request" }, { env, body: await attestBody(s) });
    await d.refused(relay, `v2 mint: ${name}`, "/v2/mint", { status: 400, error: "bad_request" }, { env, body: await mintBody(attestedKey, s) });
  }

  // ----- push: every result a notification can get -----
  const words = (name: string) => {
    const w = `words ${toB64url(label(`words ${name}`))}`;
    markers.text(`the payload ${name}`, w);
    return w;
  };
  const alertOf = (name: string) => JSON.stringify({ aps: { alert: words(name) } });
  const silentOf = (name: string) => JSON.stringify({ aps: { "content-available": 1 }, mine: words(name) });
  const deviceOf = async (name: string, o: { keyed?: boolean; expiresAt?: number } = {}) => {
    const key = senderKey(`keeps nothing, ${name}`);
    const token = tokenFor(`v2 ${name}`);
    markers.bytes(`the APNs token ${name}`, token);
    markers.bytes("a sender's public key", key.publicKey);
    const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!;
    const handle = await sealHandle(ring, { expiresAt: o.expiresAt ?? NOW + HANDLE_LIFE_S, apnsEnvironment: "production", appId: APP_ID, token, ...(o.keyed !== false && { senderKey: key.publicKey }) });
    markers.text(`the handle ${name}`, handle);
    return { key, handle, token: hex(token) };
  };
  type Device = Awaited<ReturnType<typeof deviceOf>>;
  const note = (device: Device, payload: string, headers: Record<string, string> = ALERT, at = NOW): Note => {
    const n = signed({ handle: device.handle, headers, payload }, device.key, at);
    markers.text("a signature", n.signature!);
    markers.text("a signature", n.signature!.split(".")[1]);
    return n;
  };
  const reply = (status: number, reason: string, token: string): AppleReply => ({ status, body: JSON.stringify({ reason, timestamp: 1796151000123, echo: token }) });
  const good = await deviceOf("accepted");
  const gone = await deviceOf("gone");
  const busy = await deviceOf("busy");
  const lost = await deviceOf("lost");
  const quiet = await deviceOf("keyless", { keyed: false });
  const dead = await deviceOf("dead", { expiresAt: NOW - 1 });
  watch.appleReplies = { ...watch.appleReplies, [good.token]: { status: 200 }, [quiet.token]: { status: 200 }, [gone.token]: reply(410, "Unregistered", gone.token), [busy.token]: reply(429, "TooManyRequests", busy.token), [lost.token]: { network: true } };
  const collapseId = `collapse-${toB64url(label("collapse"))}`;
  const apnsId = "5ec2e7a1-7e57-4c0d-9e57-ab5ec0dea173";
  markers.text("the header apns-collapse-id", collapseId);
  markers.text("the header apns-id", apnsId);
  const topic = "com.example.elsewhere-marker";
  markers.text("a refused topic", topic);
  const forged = note(good, alertOf("forged"));
  const notifications = [
    note(good, alertOf("accepted"), { ...ALERT, "apns-collapse-id": collapseId, "apns-id": apnsId }),
    note(gone, alertOf("gone")),
    note(busy, alertOf("busy")),
    note(lost, alertOf("lost")),
    { handle: quiet.handle, headers: QUIET, payload: silentOf("keyless") },
    { handle: quiet.handle, headers: ALERT, payload: alertOf("keyless") },
    note(dead, alertOf("dead")),
    { ...forged, payload: alertOf("changed") },
    note(good, alertOf("old"), ALERT, NOW - 301),
    note(good, alertOf("another topic"), { ...ALERT, "apns-topic": topic }),
    note(good, `not JSON ${words("not JSON")}`),
    note(good, alertOf("voip"), { "apns-push-type": "voip" }),
    note(good, alertOf("past the window")),
  ];
  const sentBefore = watch.toApple.length;
  const pushed = await d.send(relay, "v2 push: every result", "/v2/push", { env: { ...env, SEND_BUDGET: "5" }, body: JSON.stringify({ notifications }) });
  const APPLES = "00000000-0000-0000-0000-000000000000";
  assert.deepEqual(pushed.body, {
    results: [
      { status: 200, "apns-id": APPLES },
      { status: 410, "apns-id": APPLES, reason: "Unregistered" },
      { status: 429, "apns-id": APPLES, reason: "TooManyRequests", retryAfter: 1200 },
      { error: "try_again", retryAfter: 60 },
      { status: 200, "apns-id": APPLES },
      { error: "not_allowed" },
      { error: "handle_dead" },
      { error: "signature" },
      { error: "signature" },
      { error: "bad_notification" },
      { error: "bad_notification" },
      { error: "not_allowed" },
      { error: "try_again", retryAfter: 0 },
    ],
  });
  assert.equal(watch.toApple.length - sentBefore, 5);

  const twice = [1, 2].map(() => ({ handle: gone.handle, headers: QUIET, payload: silentOf("twice") })).map((n) => signed(n, gone.key));
  const deduped = await d.send(relay, "v2 push: onePerDevice", "/v2/push", { env, body: JSON.stringify({ notifications: twice, onePerDevice: true }) });
  assert.deepEqual(deduped.body, { results: Array(2).fill({ status: 410, reason: "Unregistered" }) });
  const strict = { ...env, SEALED_ONLY: "true", OUTER_ALERT: `{"body":"New message"}` };
  const unsealed = await d.send(relay, "v2 push: SEALED_ONLY", "/v2/push", { env: strict, body: JSON.stringify({ notifications: [note(good, alertOf("unsealed"))] }) });
  assert.deepEqual(unsealed.body, { results: [{ error: "not_allowed" }] });
  const hung = await deviceOf("deadline");
  watch.appleReplies[hung.token] = { hang: true };
  const slow = await d.send(relayAt(authority.anchor, NOW, 50), "v2 push: a send past the deadline", "/v2/push", { env, body: JSON.stringify({ notifications: [note(hung, alertOf("deadline"))] }) });
  assert.deepEqual(slow.body, { results: [{ error: "try_again", retryAfter: 60 }] });

  // ----- push: what refuses the whole request -----
  const one = notifications[0];
  for (const [name, status, error, body] of [
    ["not JSON", 400, "bad_request", `${good.handle} ${one.payload}`],
    ["none", 400, "bad_request", JSON.stringify({ notifications: [], handle: good.handle })],
    ["a payload that is an object", 400, "bad_request", JSON.stringify({ notifications: [{ ...one, payload: JSON.parse(one.payload) }] })],
    ["onePerDevice with an alert", 400, "bad_request", JSON.stringify({ notifications: [one], onePerDevice: true })],
    ["too many", 413, "too_many", JSON.stringify({ notifications: Array(101).fill(one) })],
    ["too large", 413, "too_large", JSON.stringify({ notifications: [one], pad: "x".repeat(1024 * 1024) })],
  ] as const) {
    await d.refused(relay, `v2 push: ${name}`, "/v2/push", { status, error }, { env, body });
  }

  // ----- the relay's own fault, whose error holds a token -----
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const verify = proto.verify;
  proto.verify = () => Promise.reject(new Error(`verification failed, holding ${good.token}`));
  try {
    const p = await d.send(relay, "v2 push: a check that fails to run", "/v2/push", { env, body: JSON.stringify({ notifications: [one] }) });
    assert.deepEqual(p.body, { results: [{ error: "try_again", retryAfter: 60 }] });
  } finally {
    proto.verify = verify;
  }

  // ----- the Worker itself, with its own clock -----
  const clock = Math.floor(Date.now() / 1000);
  const live = await deviceOf("the Worker's push", { expiresAt: clock + HANDLE_LIFE_S });
  watch.appleReplies[live.token] = { status: 200 };
  const viaWorker = await d.send(theWorker, "v2: the Worker: a push", "/v2/push", { env, body: JSON.stringify({ notifications: [note(live, alertOf("the Worker's push"), ALERT, clock)] }) });
  assert.deepEqual(viaWorker.body, { results: [{ status: 200, "apns-id": APPLES }] });
}

/** What the watch found: every use of storage or the context, every console call, and every marker. */
function findings(watch: Watch, markers: Markers, outcomes: readonly Outcome[]): string[] {
  const found: string[] = [];
  for (const e of watch.events) {
    if (e.kind === "stdout" || e.kind === "stderr") {
      for (const m of markers.findIn(e.text)) found.push(`${e.kind} holds ${m}`);
    } else {
      // A binding, the context, the cache, the console, a request elsewhere, an unhandled rejection: any use at all.
      found.push(`${e.kind}: ${e.text.slice(0, 200)}`);
    }
  }
  for (const a of watch.toApple) {
    // Apple gets a token in the path, and a blob, or at v2 the sender's headers and payload, by design. Never the
    // caller's address, a handle, a sender's key, a signature or another key. The push of § 18.3 holds the app's nonce
    // and the ticket.
    const extra = markers.findIn(a.text).filter((m) => !["the APNs token", "the blob", "the payload", "the header", "a ticket", "the nonce"].some((s) => m.startsWith(s)));
    for (const m of extra) found.push(`a request to Apple holds ${m}`);
  }
  for (const outcome of outcomes) {
    // v2's challenge, attest and mint answer with the same things as v1's.
    const o = { ...outcome, label: outcome.label.replace(/^v2 /, "") };
    for (const m of markers.findIn(`${o.text} ${o.headers}`)) {
      // A challenge's answer is a challenge, and attest and mint answer with what they sealed. Nothing else is answered back.
      const own = (o.label.startsWith("challenge: issued") || o.label === "challenge: an empty body" || o.label === "challenge: {}" || o.label === "the Worker: a challenge") && m === "a challenge";
      const sealed =
        (o.label === "attest: accepted" && (m === "the attested key" || m === "a handle from attest")) ||
        (o.label === "handles: accepted" && m === "a handle from handles") ||
        (o.label === "mint: accepted" && (m === "the re-sealed attested key" || m === "a handle from mint"));
      if (!own && !sealed) found.push(`the answer to "${outcome.label}" holds ${m}`);
    }
  }
  return found;
}

test("every route, at every outcome, keeps nothing, logs nothing and echoes nothing", async () => {
  const watch = new Watch();
  const markers = new Markers();
  for (const [name, s] of [
    ["the caller's address", ADDRESS_V4],
    ["the caller's address", ADDRESS_V6],
    ["the caller's user agent", USER_AGENT],
    ["the caller's ray ID", CF_RAY],
    ["the caller's city", CITY],
    ["the caller's network", AS_ORG],
  ]) {
    markers.text(name, s);
  }
  const d = new Driver(watch, markers);
  watch.start({ forward: () => true });
  try {
    await driveEverything(d);
    await driveV2(d);
  } finally {
    await watch.stop();
  }
  assert.ok(d.outcomes.length >= 105, `every outcome was driven (${d.outcomes.length})`);
  assert.ok(markers.size > 200, "the markers were seeded");
  assert.deepEqual(findings(watch, markers, d.outcomes), []);
});

/** § 18 and § 21, at an instance with both on and D1 for its store. Gives the rows that § 19 says it then holds. */
async function driveStore(d: Driver, store: D1Database) {
  const { markers, watch } = d;
  const relay = relayAt(undefined as never, NOW);
  const env: Env = { ...ENV, VERSIONS: "1,2", APP_IDS: `${APP_ID},${OTHER_LISTED_APP_ID}`, APP_PROOFS: `${APP_ID}:attest+push`, PROOF_ALERT: `{"body":"Setting up"}`, ENDED_HANDLES: "true", HANDLE_DAYS: "365" };
  const send = (label: string, path: string, body: unknown, more: Parameters<Driver["send"]>[3] = {}) => d.send(relay, label, path, { env, store, body: typeof body === "string" ? body : JSON.stringify(body), ...more });
  const refused = async (label: string, path: string, body: unknown, status: number, error: string, more: Parameters<Driver["send"]>[3] = {}) => {
    const r = await send(label, path, body, more);
    assert.deepEqual({ status: r.status, body: r.body }, { status, body: { error } }, label);
  };
  const done = async (label: string, path: string, body: unknown) => {
    const r = await send(label, path, body);
    assert.deepEqual({ status: r.status, body: r.body }, { status: 200, body: {} }, label);
  };
  /** A D1 that fails, with an error that holds a token. */
  const broken = { prepare: () => { throw new Error(`D1 failed, holding ${hex(TOKEN)}`); } };

  // ----- prove, past its limit -----
  const TOKEN = tokenFor("prove");
  const NONCE = new Uint8Array(label("nonce").subarray(0, 16));
  const keys = Array.from({ length: 20 }, (_, i) => senderKey(`keeps nothing, prove ${i}`));
  markers.bytes("the APNs token at prove", TOKEN);
  markers.bytes("the nonce of a prove", NONCE);
  for (const k of keys) markers.bytes("a sender's public key", k.publicKey);
  watch.appleReplies = { [hex(TOKEN)]: { status: 410, body: JSON.stringify({ reason: "Unregistered", echo: hex(TOKEN) }) } };
  const ask = { appId: APP_ID, apnsToken: hex(TOKEN), apnsEnvironment: "production", senderKeys: keys.map((k) => toB64url(k.publicKey)), nonce: toB64url(NONCE) };
  const before = watch.toApple.length;
  for (const n of [1, 2, 3, 4]) await done(`prove: number ${n}`, "/v2/prove", ask);
  await Promise.all(d.after.map((a) => a.work));
  const pushes = watch.toApple.slice(before);
  assert.equal(pushes.length, 3);
  const { ticket } = (JSON.parse(pushes[0].text.slice(pushes[0].text.indexOf('{"aps"'))) as { proof: { ticket: string } }).proof;
  for (const p of pushes) markers.text("a ticket", /"ticket":"([^"]+)"/.exec(p.text)![1]);
  await refused("prove: a field missing", "/v2/prove", { ...ask, nonce: undefined }, 400, "bad_request");
  await refused("prove: another app", "/v2/prove", { ...ask, appId: OTHER_LISTED_APP_ID }, 403, "app_not_allowed");
  await refused("prove: too large", "/v2/prove", { ...ask, more: "x".repeat(4096) }, 413, "too_large");
  await refused("prove: a store that fails", "/v2/prove", ask, 503, "unavailable", { store: broken });

  // ----- handles -----
  const given = await send("handles: accepted", "/v2/handles", { ticket });
  assert.equal(given.status, 200, given.text);
  const handles = (given.body as { handles: string[] }).handles;
  for (const h of handles) markers.text("a handle from handles", h);
  const forged = tamper(ticket);
  markers.text("a forged ticket", forged);
  await refused("handles: a ticket the relay didn't seal", "/v2/handles", { ticket: forged }, 401, "ticket_invalid");
  await refused("handles: not JSON", "/v2/handles", ticket, 400, "bad_request");
  await refused("handles: an app that no longer may", "/v2/handles", { ticket }, 403, "app_not_allowed", { env: { ...env, APP_PROOFS: `${OTHER_LISTED_APP_ID}:push` } });
  const expired = await d.send(relayAt(undefined as never, NOW + 3601), "handles: an expired ticket", "/v2/handles", { env, store, body: JSON.stringify({ ticket }) });
  assert.deepEqual(expired.body, { error: "ticket_expired" });

  // ----- end -----
  const [ended, kept] = handles;
  await done("end: a wrong token", "/v2/end", { handle: kept, apnsToken: hex(tokenFor("another")) });
  await done("end: ended", "/v2/end", { handle: ended, apnsToken: hex(TOKEN) });
  await done("end: ended again", "/v2/end", { handle: ended, apnsToken: hex(TOKEN) });
  await done("end: a dead handle", "/v2/end", { handle: tamper(kept), apnsToken: hex(TOKEN) });
  await refused("end: a token in capitals", "/v2/end", { handle: ended, apnsToken: hex(TOKEN).toUpperCase() }, 400, "bad_request");
  await refused("end: a store that fails", "/v2/end", { handle: ended, apnsToken: hex(TOKEN) }, 503, "unavailable", { store: broken });

  // ----- a push, by the list -----
  watch.appleReplies = { [hex(TOKEN)]: { status: 200 } };
  const blob = toB64url(label("blob, with a list"));
  markers.text("the blob with a list", blob);
  const pairs = [ended, kept].map((handle) => ({ handle, blob }));
  assert.deepEqual((await send("push: with a list", "/v1/push", { pairs })).body, { answers: ["gone", "accepted"], retryAfter: 0 });
  assert.deepEqual((await send("push: a list that can't be read", "/v1/push", { pairs }, { store: broken })).body, { answers: ["again", "again"], retryAfter: 60 });
  const notifications = [ended, kept].map((handle) => ({ handle, headers: QUIET, payload: "{" }));
  assert.deepEqual((await send("v2 push: with a list", "/v2/push", { notifications })).body, { results: [{ error: "handle_dead" }, { error: "bad_notification" }] });

  await Promise.all(d.after.map((a) => a.work));
  // By Node's own HKDF, HMAC and SHA-256, from the text.
  const minute = Buffer.alloc(4);
  minute.writeUInt32BE(NOW - (NOW % 60));
  const seal = Buffer.from((ENV.SEAL_KEY_CURRENT as string).split(":")[1], "base64");
  const countKey = Buffer.from(hkdfSync("sha256", seal, "blind-relay/count/v1", "ticket", 32));
  const lastDay = NOW + 365 * 86400;
  return {
    counts: [{ name: createHmac("sha256", countKey).update(minute).update(TOKEN).digest("hex"), until: NOW - (NOW % 60) + 60, n: 4 }],
    ended: [{ fingerprint: createHash("sha256").update("blind-relay/ended/v1").update(fromB64url(ended)).digest("hex"), until: lastDay - (lastDay % 86400) + 86400 }],
  };
}

test("with § 18 and § 21 on: the store holds what § 19 names and nothing more, and the rest is as before", async (t) => {
  const { db, close } = await localD1();
  // However the test ends: a D1 left open would keep the process from ending.
  t.after(close);
  const watch = new Watch();
  const markers = new Markers();
  for (const [name, s] of [["the caller's address", ADDRESS_V4], ["the caller's address", ADDRESS_V6], ["the caller's user agent", USER_AGENT], ["the caller's ray ID", CF_RAY], ["the caller's city", CITY], ["the caller's network", AS_ORG]]) markers.text(name, s);
  const d = new Driver(watch, markers);
  let want: Record<string, Record<string, unknown>[]>;
  watch.start({ forward: () => true });
  try {
    want = await driveStore(d, db);
  } finally {
    await watch.stop();
  }
  assert.deepEqual(findings(watch, markers, d.outcomes), []);
  // Work is left for after the answer by a count and by an add, and by nothing else.
  assert.deepEqual(d.after.map((a) => a.label), ["prove: number 1", "prove: number 2", "prove: number 3", "prove: number 4", "end: ended", "end: ended again"]);
  // Every row of every table, whole.
  const { results: tables } = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT GLOB '_cf*' AND name NOT GLOB 'sqlite*' ORDER BY name").all<{ name: string }>();
  const rows: typeof want = {};
  for (const { name } of tables) {
    const { results } = await db.prepare(`SELECT * FROM ${name}`).all();
    rows[name] = results.map((r) => Object.fromEntries(Object.entries(r).map(([k, x]) => [k, Array.isArray(x) ? hex(Uint8Array.from(x)) : x])));
  }
  assert.deepEqual(rows, want);
  assert.deepEqual(markers.findIn(dump(rows)), []);
});

// ---------- the watch can't be fooled ----------

/** Marks the planted writes to stdout and stderr, so they aren't printed. */
const CANARY = "a planted leak";

test("the watch catches each kind of leak: a binding, the context, the cache, the console, a request elsewhere", async () => {
  const token = tokenFor("leak");
  // Each leak, the finding it must raise, and the leak itself.
  const leaks: [string, string, (request: Request, env: Env, ctx: ExecutionContext) => unknown][] = [
    ["a KV write", "binding: env.RELAY_KV", (r, env) => (env as Record<string, KVNamespace>).RELAY_KV.put("k", r.headers.get("cf-connecting-ip")!)],
    ["a D1 query", "binding: env.RELAY_DB", (_r, env) => (env as Record<string, D1Database>).RELAY_DB.prepare("insert into seen values (?)").bind(hex(token)).run()],
    ["an R2 write", "binding: env.RELAY_BUCKET", (_r, env) => (env as Record<string, R2Bucket>).RELAY_BUCKET.put("k", hex(token))],
    ["a Durable Object", "binding: env.RELAY_OBJECTS", (_r, env) => (env as Record<string, DurableObjectNamespace>).RELAY_OBJECTS.idFromName("k")],
    ["an Analytics Engine point", "binding: env.RELAY_ANALYTICS", (_r, env) => (env as Record<string, AnalyticsEngineDataset>).RELAY_ANALYTICS.writeDataPoint({ blobs: ["x"] })],
    ["a binding read by an unexpected name", "binding: env.SOMETHING_ELSE", (_r, env) => (env as Record<string, unknown>).SOMETHING_ELSE],
    ["the settings listed", "binding: keys of env", (_r, env) => Object.keys(env)],
    ["waitUntil", "context: ctx.waitUntil", (_r, _env, ctx) => ctx.waitUntil(Promise.resolve())],
    ["passThroughOnException", "context: ctx.passThroughOnException", (_r, _env, ctx) => ctx.passThroughOnException()],
    ["the Cache API", "cache: caches.open", (r) => (globalThis as unknown as { caches: CacheStorage }).caches.open("relay").then((c) => c.put(r.url, new Response("x")))],
    ["console.log", "console: console.log", (r) => console.log("from", r.headers.get("cf-connecting-ip"))],
    ["console.error with an Error", "console: console.error", () => console.error(new Error("quiet"))],
    ["console.debug with no value", "console: console.debug", () => console.debug()],
    ["stderr, a token", "stderr holds a token", () => process.stderr.write(`${CANARY}: token ${hex(token)}\n`)],
    ["stdout, an address in bytes", "stdout holds the caller's address", (r) => process.stdout.write(new TextEncoder().encode(`${CANARY}: ${r.headers.get("x-real-ip")}\n`))],
    ["a request elsewhere", "fetch: POST https://logs.example.com/ingest", () => fetch("https://logs.example.com/ingest", { method: "POST", body: "anything" }).catch(() => {})],
    ["an unhandled rejection", "rejection: Error: left behind", () => void Promise.reject(new Error("left behind"))],
    ["work left running after the answer", "console: console.log(later)", () => void setTimeout(() => console.log("later"), 0)],
  ];
  for (const [name, expected, leak] of leaks) {
    const watch = new Watch();
    const markers = new Markers();
    markers.text("the caller's address", ADDRESS_V4);
    markers.bytes("a token", token);
    const d = new Driver(watch, markers);
    const leaky: Fetch = async (request, env, ctx) => {
      try {
        const p = leak(request, env, ctx);
        if (p instanceof Promise) p.catch(() => {});
      } catch {
        // A recorded binding may throw when used as a value; what matters is that it was used.
      }
      return relayAt(undefined as never, NOW)(request, env, ctx);
    };
    // The planted writes stay out of the test's output; the runner's own still get through.
    watch.start({ forward: (text) => !text.includes(CANARY) });
    try {
      await d.send(leaky, name, "/v1/challenge");
    } finally {
      await watch.stop();
    }
    const found = findings(watch, markers, d.outcomes);
    assert.ok(
      found.some((f) => f.startsWith(expected)),
      `${name}: ${JSON.stringify(found)}`,
    );
  }
  // A marker in an answer is caught too, in the body or a header.
  const markers = new Markers();
  markers.text("the caller's address", ADDRESS_V4);
  for (const o of [
    { label: "an echo", status: 400, body: null, text: `{"error":"bad_request","from":"${ADDRESS_V4}"}`, headers: "" },
    { label: "a header", status: 200, body: null, text: "{}", headers: `x-seen ${ADDRESS_V4}` },
  ]) {
    assert.notDeepEqual(findings(new Watch(), markers, [o]), [], o.label);
  }
  // And the search finds a marker in every encoding the relay could write it in.
  const m = new Markers();
  m.bytes("a token", token);
  for (const s of [hex(token), hex(token).toUpperCase(), toB64(token), toB64url(token), dump(token), dump(new Error("x", { cause: { t: token.buffer } }))]) {
    assert.deepEqual(m.findIn(`…${s}…`), ["a token"], s);
  }
});
