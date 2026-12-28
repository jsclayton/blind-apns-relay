// The list of ended handles (PROTOCOL.md § 21): what the relay keeps of one, and the one look at the list that each push
// request takes.

import { decodeBase64url } from "./base64.ts";
import { encodeHex } from "./hex.ts";
import type { Store } from "./store.ts";

const LABEL = new TextEncoder().encode("blind-relay/ended/v1");
const DAY_S = 86400;

/** § 21.1's fingerprint of a handle that opened: SHA-256 of the label, then the handle's bytes. */
export async function fingerprintOf(handle: string): Promise<Uint8Array> {
  const bytes = decodeBase64url(handle);
  if (!bytes) throw new RangeError("a handle is base64url");
  const input = new Uint8Array(LABEL.length + bytes.length);
  input.set(LABEL);
  input.set(bytes, LABEL.length);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", input));
}

/** The first midnight, UTC, after a handle expires: until then its fingerprint is kept. */
export const untilOf = (expiresAt: number): number => (Math.floor(expiresAt / DAY_S) + 1) * DAY_S;

const NONE: ReadonlySet<string> = new Set();

/** Those of these handles that were ended, by one look; or null when the list can't be read. For none it isn't asked. */
export async function endedAmong(store: Store, handles: readonly string[]): Promise<ReadonlySet<string> | null> {
  if (handles.length === 0) return NONE;
  try {
    const fingerprints = await Promise.all(handles.map(fingerprintOf));
    const found = new Set((await store.findEnded(fingerprints)).map(encodeHex));
    return new Set(handles.filter((_, i) => found.has(encodeHex(fingerprints[i]))));
  } catch {
    return null;
  }
}
