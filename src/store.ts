// The store that two parts of v2 need (PROTOCOL.md § 22): the count of tickets (§ 18.4) and the list of ended handles
// (§ 21). An instance that turns on neither has none, and nothing here runs.
//
// This is all that the relay asks of a store, and it names no product. src/store-d1.ts is the one for Cloudflare D1.
// A host with another passes its own to `makeHandler`, and test/store-suite.ts holds the promises as tests that any
// store can run. For a SQLite file: set `busy_timeout` to 5,000 ms or so, or counts that come at once from several
// processes fail; and make the tables `WITHOUT ROWID`, as src/store-d1.sql does and says why.

export type Store = {
  /** Those of 1 to 100 fingerprints that are in the list. It sees every entry whose adding was answered before. */
  findEnded(fingerprints: Uint8Array[]): Promise<Uint8Array[]>;
  /** Adds a fingerprint, kept until `until` (Unix seconds). Adding one that is there changes nothing. */
  addEnded(fingerprint: Uint8Array, until: number): Promise<void>;
  /**
   * Adds one to the number under `name`, and gives it, from 1. No two calls for one name get the same number, and
   * one name always comes with the same `until`. */
  count(name: Uint8Array, until: number): Promise<number>;
  /** Deletes every entry and count whose `until` is `now` or earlier, and no other. */
  forget(now: number): Promise<void>;
};

/** A call that hasn't answered by then has failed (§ 9). */
export const STORE_DEADLINE_MS = 5000;

/** What a fingerprint and a count's name measure. */
const NAME_BYTES = 32;

/** A call to the store failed, or there is no store: `503 unavailable`, or at a push `again` or `try_again`. */
export class StoreUnavailable extends Error {
  constructor() {
    super("the store failed");
    this.name = "StoreUnavailable";
  }
}

/**
 * The store as the relay asks it. Whatever goes wrong with a call is `StoreUnavailable`: no store, one that throws, one
 * that takes longer than `deadlineMs`, and an answer that isn't whole. `get` is asked for the store at the first call,
 * so a request that needs none never touches it.
 */
export function boundedStore(get: () => Store | undefined, deadlineMs: number): Store {
  async function ask<T>(call: (store: Store) => Promise<T>, whole: (answer: T) => boolean): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const late = new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new StoreUnavailable()), deadlineMs);
      });
      const work = (async () => {
        const store = get();
        if (!store) throw new StoreUnavailable();
        return call(store);
      })();
      const answer = await Promise.race([work, late]);
      if (!whole(answer)) throw new StoreUnavailable();
      return answer;
    } catch {
      throw new StoreUnavailable();
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }
  return {
    findEnded: (fingerprints) => ask((s) => s.findEnded(fingerprints), (found) => Array.isArray(found) && found.every((f) => f instanceof Uint8Array && f.length === NAME_BYTES)),
    addEnded: (fingerprint, until) => ask((s) => s.addEnded(fingerprint, until), () => true),
    count: (name, until) => ask((s) => s.count(name, until), (n) => Number.isSafeInteger(n) && n >= 1),
    forget: (now) => ask((s) => s.forget(now), () => true),
  };
}
