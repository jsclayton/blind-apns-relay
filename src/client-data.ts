// Client data (PROTOCOL.md § 6.4, and § 14 for v2): the JSON string the app signs with App Attest. The relay hashes the exact
// string it receives and never re-serialises it. This module only parses it; the routes open its challenge.

import { decodeBase64url } from "./base64.ts";
import { parseObject } from "./compact-json.ts";
import type { ApnsEnvironment } from "./handle.ts";
import { decodeHex } from "./hex.ts";
import { SENDER_KEY_BYTES } from "./sender-key.ts";

/** Client data is at most 2 KB. */
export const CLIENT_DATA_MAX_BYTES = 2048;
/** The most handles one attest or mint seals. */
export const MAX_HANDLES = 20;

/** The fields that every version of client data has. */
type Shared = {
  /** The challenge string, still sealed. */
  challenge: string;
  /** The APNs token's bytes. */
  apnsToken: Uint8Array;
  apnsEnvironment: ApnsEnvironment;
};
/** v1: how many handles to seal, 1 to 20. */
export type ClientData = Shared & { handles: number };
/** v2: a sender's key for each handle, 1 to 20, in the answer's order. Whether each is a usable point isn't checked yet. */
export type ClientDataV2 = Shared & { senderKeys: Uint8Array[] };

const encoder = new TextEncoder();
const MAX_TOKEN_BYTES = 255;

/** An APNs token on the wire, lowercase hex of 1 to 255 bytes, or null. */
export function parseApnsToken(v: unknown): Uint8Array | null {
  const token = typeof v === "string" ? decodeHex(v) : null;
  return token && token.length >= 1 && token.length <= MAX_TOKEN_BYTES ? token : null;
}

export const parseApnsEnvironment = (v: unknown): ApnsEnvironment | null => (v === "development" || v === "production" ? v : null);

/**
 * `senderKeys` (§ 14): 1 to 20 of base64url of 32 bytes, none twice, or null. This is what an app can check by itself.
 * A key that is no usable point passes here, and gets `null` in place of a handle.
 */
export function parseSenderKeys(list: unknown): Uint8Array[] | null {
  if (!Array.isArray(list) || list.length < 1 || list.length > MAX_HANDLES) return null;
  // A key has one base64url text, so two texts that differ are two keys.
  if (new Set(list).size !== list.length) return null;
  const senderKeys: Uint8Array[] = [];
  for (const text of list as unknown[]) {
    const key = typeof text === "string" ? decodeBase64url(text) : null;
    if (key?.length !== SENDER_KEY_BYTES) return null;
    senderKeys.push(key);
  }
  return senderKeys;
}

/** The object in client data of version `v` and its shared fields, or null when they break § 6.4. */
function parseShared(s: string, v: 1 | 2): { o: Record<string, unknown>; shared: Shared } | null {
  if (encoder.encode(s).length > CLIENT_DATA_MAX_BYTES) return null;
  const o = parseObject(s);
  if (!o || o.v !== v) return null;
  if (typeof o.challenge !== "string") return null;
  const apnsToken = parseApnsToken(o.apnsToken);
  const apnsEnvironment = parseApnsEnvironment(o.apnsEnvironment);
  if (!apnsToken || !apnsEnvironment) return null;
  return { o, shared: { challenge: o.challenge, apnsToken, apnsEnvironment } };
}

/** Parses client data v1, or null when it breaks § 6.4: the route then answers `400 bad_request`. */
export function parseClientData(s: string): ClientData | null {
  const parsed = parseShared(s, 1);
  if (!parsed) return null;
  const { handles } = parsed.o;
  if (typeof handles !== "number" || !Number.isInteger(handles) || handles < 1 || handles > MAX_HANDLES) return null;
  return { ...parsed.shared, handles };
}

/** Parses client data v2, or null when it breaks § 14: the route then answers `400 bad_request`. */
export function parseClientDataV2(s: string): ClientDataV2 | null {
  const parsed = parseShared(s, 2);
  const senderKeys = parseSenderKeys(parsed?.o.senderKeys);
  return parsed && senderKeys && { ...parsed.shared, senderKeys };
}
