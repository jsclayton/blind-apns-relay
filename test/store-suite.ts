// The promises of PROTOCOL.md § 22, as tests that any store can run: `storeSuite(name, open)`. test/store.test.ts runs
// them against the store in memory and D1's local form. A store of another kind runs the same ones.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, before, describe, test } from "node:test";
import type { Store } from "../src/store.ts";
import { hex } from "./vectors.ts";

export type OpenStore = { store: Store; close?: () => Promise<unknown> };

const id = (label: string) => new Uint8Array(createHash("sha256").update(`blind-relay store suite: ${label}`).digest());
const ids = (label: string, n: number) => Array.from({ length: n }, (_, i) => id(`${label} ${i}`));
const inOrder = (list: Uint8Array[]) => list.map(hex).sort();

/** `open` gives a store with nothing in it. Each test uses names of its own, and clocks later than the last one's. */
export function storeSuite(name: string, open: () => Promise<OpenStore>) {
  describe(`the store's promises: ${name}`, () => {
    let store: Store;
    let close: OpenStore["close"];
    before(async () => ({ store, close } = await open()));
    after(() => close?.());

    test("look up gives those that are in the list, of 1 to 100, and each as bytes", async () => {
      const all = ids("look up", 100);
      const added = all.filter((_, i) => i % 3 === 0);
      for (const f of added) await store.addEnded(f, 1000);
      const found = await store.findEnded(all);
      assert.ok(found.every((f) => f instanceof Uint8Array && f.length === 32));
      assert.deepEqual(inOrder(found), inOrder(added));
      assert.deepEqual(inOrder(await store.findEnded([all[3]])), inOrder([all[3]]));
      assert.deepEqual(await store.findEnded([all[1]]), []);
    });

    test("a fingerprint asked about twice is found", async () => {
      const f = id("twice");
      await store.addEnded(f, 1000);
      assert.deepEqual(new Set((await store.findEnded([f, id("not there"), f])).map(hex)), new Set([hex(f)]));
    });

    test("every entry whose adding was answered is seen by the next look-up", async () => {
      for (const f of ids("seen at once", 20)) {
        await store.addEnded(f, 1000);
        assert.equal((await store.findEnded([f])).length, 1);
      }
    });

    test("adding one that is there changes nothing, also when both come at once", async () => {
      const f = id("again");
      await Promise.all([store.addEnded(f, 5000), store.addEnded(f, 5000)]);
      await store.addEnded(f, 5000);
      await store.forget(4999);
      assert.equal((await store.findEnded([f])).length, 1);
      await store.forget(5000);
      assert.deepEqual(await store.findEnded([f]), []);
    });

    test("a count gives 1, 2, 3, and each name has its own", async () => {
      const [a, b] = ids("count", 2);
      assert.deepEqual([await store.count(a, 9000), await store.count(a, 9000), await store.count(b, 9000), await store.count(a, 9000)], [1, 2, 1, 3]);
    });

    test("no two calls for one name get the same number, also when they come at once", async () => {
      const name = id("at once");
      const numbers = await Promise.all(Array.from({ length: 60 }, () => store.count(name, 9000)));
      assert.deepEqual(numbers.sort((x, y) => x - y), Array.from({ length: 60 }, (_, i) => i + 1));
    });

    test("forget takes every entry and count whose until is that time or earlier, and no other", async () => {
      const [past, now, next] = ids("forget", 3);
      const all = [[past, 9998], [now, 10000], [next, 10001]] as const;
      for (const [f, until] of all) {
        await store.addEnded(f, until);
        assert.equal(await store.count(f, until), 1);
      }
      await store.forget(10000);
      assert.deepEqual(inOrder(await store.findEnded([past, now, next])), [hex(next)]);
      const counts: number[] = [];
      for (const [f, until] of all) counts.push(await store.count(f, until));
      assert.deepEqual(counts, [1, 1, 2]);
    });

    test("a count and an entry of one name are two things", async () => {
      const f = id("both");
      await store.count(f, 20000);
      assert.deepEqual(await store.findEnded([f]), []);
      await store.addEnded(f, 20000);
      assert.equal(await store.count(f, 20000), 2);
    });
  });
}
