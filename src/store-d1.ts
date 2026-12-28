// The store of PROTOCOL.md § 22 on Cloudflare D1, with the tables of src/store-d1.sql.
//
// Each call but `forget` is one statement, which D1 runs whole and one at a time, so no two counts are the same. A
// query without D1's Sessions API goes to the primary database, so a look-up sees every entry added before it, also
// where read replicas are on: never use `withSession` here.

import { decodeHex } from "./hex.ts";
import type { Store } from "./store.ts";

export function d1Store(db: D1Database): Store {
  return {
    async findEnded(fingerprints) {
      // D1 takes 100 parameters in a query, which is the most that a request can hold (§ 9).
      const { results } = await db.prepare(`SELECT hex(fingerprint) AS f FROM ended WHERE fingerprint IN (${fingerprints.map(() => "?").join(",")})`).bind(...fingerprints).all<{ f: string }>();
      return results.map(({ f }) => decodeHex(f.toLowerCase())!);
    },
    async addEnded(fingerprint, until) {
      await db.prepare("INSERT INTO ended (fingerprint, until) VALUES (?, ?) ON CONFLICT (fingerprint) DO NOTHING").bind(fingerprint, until).run();
    },
    async count(name, until) {
      const row = await db.prepare("INSERT INTO counts (until, name, n) VALUES (?, ?, 1) ON CONFLICT (until, name) DO UPDATE SET n = n + 1 RETURNING n").bind(until, name).first<{ n: number }>();
      return row!.n;
    },
    async forget(now) {
      await db.batch(["counts", "ended"].map((table) => db.prepare(`DELETE FROM ${table} WHERE until <= ?`).bind(now)));
    },
  };
}
