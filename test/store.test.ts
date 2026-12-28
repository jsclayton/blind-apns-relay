// The store (PROTOCOL.md § 22): its promises, for the store in memory and for D1's local form; what D1 holds and how;
// and what the relay makes of a store that is slow, broken or not there.

import assert from "node:assert/strict";
import { test } from "node:test";
import { d1Store } from "../src/store-d1.ts";
import { boundedStore, type Store, StoreUnavailable } from "../src/store.ts";
import { localD1, memoryStore } from "./store-kit.ts";
import { storeSuite } from "./store-suite.ts";

storeSuite("in memory", async () => memoryStore());
storeSuite("Cloudflare D1, its local form", localD1);

test("D1: two tables that name no order of writing, and making them again changes nothing", async () => {
  const d = await localD1();
  try {
    await d.store.addEnded(new Uint8Array(32).fill(1), 5);
    await d.makeTables();
    const { results } = await d.db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf%' ESCAPE '\\' AND name NOT LIKE 'sqlite%' ORDER BY name").all<{ name: string; sql: string }>();
    assert.deepEqual(results.map((r) => r.name), ["counts", "ended"]);
    // A hidden row number would show which handles were ended one after another.
    for (const { name, sql } of results) {
      assert.match(sql, /WITHOUT ROWID/, name);
      await assert.rejects(d.db.prepare(`SELECT rowid FROM ${name}`).all(), /no such column/, name);
    }
    assert.equal((await d.store.findEnded([new Uint8Array(32).fill(1)])).length, 1, "the entry is still there");
  } finally {
    await d.close();
  }
});

test("D1: a forget reads what it deletes and no more, however many counts and entries are live", async (t) => {
  const d = await localD1();
  t.after(d.close);
  const many = (table: string, columns: string, values: string) => d.db.prepare(`WITH RECURSIVE i (x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < 12000) INSERT INTO ${table} (${columns}) SELECT ${values} FROM i`).run();
  await many("counts", "name, until, n", "randomblob(32), 100 + x % 2 * 60, 1");
  await many("ended", "fingerprint, until", "randomblob(32), 1000");
  const used: { rows_read: number; rows_written: number }[] = [];
  const watched = { prepare: (sql: string) => d.db.prepare(sql), batch: async (all: D1PreparedStatement[]) => { const r = await d.db.batch(all); used.push(...r.map((x) => x.meta)); return r; } } as unknown as D1Database;
  const store = d1Store(watched);
  await store.forget(99);
  assert.ok(used.length === 2 && used.every((u) => u.rows_read <= 1 && u.rows_written === 0), JSON.stringify(used));
  await store.count(new Uint8Array(32), 99);
  used.length = 0;
  await store.forget(99);
  assert.ok(used[0].rows_read <= 2 && used[0].rows_written === 1, JSON.stringify(used));
});

test("D1 without its tables fails, and no call passes for an empty list", async () => {
  const d = await localD1();
  try {
    await d.db.batch([d.db.prepare("DROP TABLE ended"), d.db.prepare("DROP TABLE counts")]);
    const f = new Uint8Array(32);
    for (const call of [() => d.store.findEnded([f]), () => d.store.addEnded(f, 1), () => d.store.count(f, 1), () => d.store.forget(1)]) await assert.rejects(call());
  } finally {
    await d.close();
  }
});

test("D1: an answer that isn't whole is a failed call", async () => {
  const f = new Uint8Array(32);
  const answering = (answer: unknown) => d1Store({ prepare: () => ({ bind: () => ({ all: async () => answer, first: async () => answer }) }) } as unknown as D1Database);
  const calls = boundedStore(() => answering(undefined), 1000);
  await assert.rejects(calls.findEnded([f]), StoreUnavailable);
  await assert.rejects(calls.count(f, 1), StoreUnavailable);
  for (const answer of [null, {}, { results: null }, { results: [{}] }, { results: [{ f: "00" }] }]) await assert.rejects(boundedStore(() => answering(answer), 1000).findEnded([f]), StoreUnavailable, JSON.stringify(answer));
});

test("a call that throws, hangs, or has no store to go to is StoreUnavailable, within its time", async () => {
  const never = () => new Promise<never>(() => {});
  const broken: [string, () => Store | undefined][] = [
    ["none", () => undefined],
    ["one that can't be reached", () => { throw new Error("no store"); }],
    ["throws", () => new Proxy({} as Store, { get: () => () => { throw new Error("broken"); } })],
    ["rejects", () => new Proxy({} as Store, { get: () => () => Promise.reject(new Error("broken")) })],
    ["hangs", () => new Proxy({} as Store, { get: () => never })],
  ];
  const f = new Uint8Array(32);
  for (const [name, get] of broken) {
    const s = boundedStore(get, 20);
    for (const call of [() => s.findEnded([f]), () => s.addEnded(f, 1), () => s.count(f, 1), () => s.forget(1)]) {
      const t0 = performance.now();
      await assert.rejects(call(), StoreUnavailable, name);
      assert.ok(performance.now() - t0 < 1000, name);
    }
  }
});

test("a count that isn't a whole number from 1 is no count", async () => {
  for (const n of [0, -1, 1.5, NaN, Infinity, "1", null, undefined, true]) {
    await assert.rejects(boundedStore(() => ({ ...memoryStore().store, count: async () => n as number }), 1000).count(new Uint8Array(32), 1), StoreUnavailable, String(n));
  }
  assert.equal(await boundedStore(() => memoryStore().store, 1000).count(new Uint8Array(32), 1), 1);
});
