// What the tests of the two parts with a store share (PROTOCOL.md § 18, § 21, § 22): a store in memory, D1's local
// form, and a host that writes down what the relay asks of it, in order.

import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getPlatformProxy } from "wrangler";
import { APPLE_ROOT, type TrustAnchor } from "../src/appattest.ts";
import type { Env } from "../src/config.ts";
import { d1Store } from "../src/store-d1.ts";
import type { Store } from "../src/store.ts";
import { ENV, NOW, relay } from "./relay-env.ts";
import { apple, type Reply } from "./v2-kit.ts";
import { hex, toB64, unhex } from "./vectors.ts";

/** The smallest store that keeps § 22's promises, for one process. */
export function memoryStore() {
  const ended = new Map<string, number>();
  const counts = new Map<string, { until: number; n: number }>();
  const store: Store = {
    findEnded: async (fingerprints) => fingerprints.filter((f) => ended.has(hex(f))),
    addEnded: async (fingerprint, until) => {
      if (!ended.has(hex(fingerprint))) ended.set(hex(fingerprint), until);
    },
    count: async (name, until) => {
      const n = (counts.get(hex(name))?.n ?? 0) + 1;
      counts.set(hex(name), { until, n });
      return n;
    },
    forget: async (now) => {
      for (const [k, until] of ended) if (until <= now) ended.delete(k);
      for (const [k, { until }] of counts) if (until <= now) counts.delete(k);
    },
  };
  return { store, ended, counts };
}

/** D1's local form, empty but for the tables that src/store-d1.sql makes. Nothing leaves this machine. */
export async function localD1() {
  const dir = mkdtempSync(join(tmpdir(), "relay-d1-"));
  const configPath = join(dir, "wrangler.json");
  writeFileSync(configPath, JSON.stringify({ name: "store-test", compatibility_date: "2026-11-25", d1_databases: [{ binding: "STORE", database_name: "store-test", database_id: "store-test" }] }));
  const proxy = await getPlatformProxy<{ STORE: D1Database }>({ configPath, persist: false, remoteBindings: false });
  const db = proxy.env.STORE;
  const sql = readFileSync(join(import.meta.dirname, "../src/store-d1.sql"), "utf8").replace(/--.*$/gm, "");
  const makeTables = () => db.batch(sql.split(";").filter((s) => s.trim() !== "").map((s) => db.prepare(s)));
  await makeTables();
  return { db, store: d1Store(db), makeTables, close: () => proxy.dispose() };
}

export type StoreCall =
  | { call: "look up"; fingerprints: string[] }
  | { call: "add"; fingerprint: string; until: number }
  | { call: "count"; count: string; until: number }
  | { call: "forget"; now: number };

const never = () => new Promise<never>(() => {});
type HostOptions = {
  now?: number;
  anchor?: TrustAnchor;
  /** What the store does: works in memory, fails, never answers, or isn't there. Or a store of the test's own. */
  store?: "works" | "throws" | "hangs" | "none" | Partial<Store>;
  /** What a count gives, in place of the store's own number. */
  gives?: unknown;
  replies?: Record<string, Reply>;
  /** Whether the host lets work go on after the answer. */
  finishes?: boolean;
  sendDeadlineMs?: number;
};

/** A relay at a host of the test's own. `calls` is what it asked the store, and `sent` what it sent to Apple. */
export function host(o: HostOptions = {}) {
  const memory = memoryStore();
  const kind = o.store ?? "works";
  const inner: Store = typeof kind === "object" ? { ...memory.store, ...kind } : memory.store;
  const calls: StoreCall[] = [];
  const events: string[] = [];
  const act = <T>(call: StoreCall, f: () => Promise<T>): Promise<T> => {
    calls.push(call);
    events.push(call.call);
    if (kind === "throws") throw new Error("the store failed");
    return kind === "hangs" ? never() : f();
  };
  const store: Store = {
    findEnded: (f) => act({ call: "look up", fingerprints: f.map(hex) }, () => inner.findEnded(f)),
    addEnded: (f, until) => act({ call: "add", fingerprint: hex(f), until }, () => inner.addEnded(f, until)),
    count: (name, until) => act({ call: "count", count: hex(name), until }, async () => ("gives" in o ? (o.gives as number) : inner.count(name, until))),
    forget: (now) => act({ call: "forget", now }, () => inner.forget(now)),
  };
  const a = apple(o.replies);
  const post = relay(o.anchor ?? APPLE_ROOT, o.now ?? NOW, {
    fetch: (url, init) => {
      events.push("send");
      return a.fetch(url, init);
    },
    store: kind === "none" ? undefined : () => store,
    storeDeadlineMs: 40,
    ...(o.sendDeadlineMs && { sendDeadlineMs: o.sendDeadlineMs }),
  });
  const after: Promise<unknown>[] = [];
  const ctx = {
    waitUntil(work: Promise<unknown>) {
      events.push("waitUntil");
      after.push(work);
    },
  };
  return {
    memory,
    calls,
    events,
    sent: a.sent,
    /** The calls that an answer waited for: the vectors' `storeCalls`. */
    asked: () => calls.filter((c) => c.call !== "forget"),
    async post(path: string, body: unknown, env: Env) {
      const r = await post(path, { body: typeof body === "string" ? body : JSON.stringify(body), env, ...(o.finishes !== false && { ctx }) });
      events.push("answer");
      return { ...r, says: { status: r.status, ...r.body } as Record<string, unknown> };
    },
    /** The work that the relay left for after its answers. It never rejects. */
    settle: () => Promise.all(after),
  };
}

/** The settings of a vector file: its seal secrets, app IDs and retired keys, at an instance that serves both versions. */
export function vectorEnv(v: { listedAppIds: string[]; ring: Record<"current" | "previous", { keyId: number; secretHex: string }>; retiredKeyIds: number[] }): Env {
  const key = (k: { keyId: number; secretHex: string }) => `${k.keyId}:${toB64(unhex(k.secretHex))}`;
  return { ...ENV, VERSIONS: "1,2", PUSH_TYPES: "*", APP_IDS: v.listedAppIds.join(","), SEAL_KEY_CURRENT: key(v.ring.current), SEAL_KEY_PREVIOUS: key(v.ring.previous), SEAL_KEYS_RETIRED: v.retiredKeyIds.join(",") };
}
