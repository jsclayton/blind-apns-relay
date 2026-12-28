// Client data (PROTOCOL.md § 6.4, and § 14 for v2): the JSON string the app signs with App Attest. The relay hashes the exact
// string it receives and never re-serialises it. This module only parses it; the routes open its challenge.

import { decodeBase64url } from "./base64.ts";
import { parseObject } from "./compact-json.ts";
import type { ApnsEnvironment } from "./handle.ts";
import { isSenderKey } from "./sender-key.ts";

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
/** v2: a sender's public key for each handle, 1 to 20, in the answer's order. */
export type ClientDataV2 = Shared & { senderKeys: Uint8Array[] };

const encoder = new TextEncoder();
const TOKEN_HEX = /^(?:[0-9a-f]{2}){1,255}$/;

/** The object in client data of version `v` and its shared fields, or null when they break § 6.4. */
function parseShared(s: string, v: 1 | 2): { o: Record<string, unknown>; shared: Shared } | null {
  if (encoder.encode(s).length > CLIENT_DATA_MAX_BYTES) return null;
  const o = parseObject(s);
  if (!o || o.v !== v) return null;
  if (typeof o.challenge !== "string") return null;
  if (typeof o.apnsToken !== "string" || !TOKEN_HEX.test(o.apnsToken)) return null;
  if (o.apnsEnvironment !== "development" && o.apnsEnvironment !== "production") return null;
  const token = new Uint8Array(o.apnsToken.length / 2);
  for (let i = 0; i < token.length; i++) token[i] = parseInt(o.apnsToken.slice(2 * i, 2 * i + 2), 16);
  return { o, shared: { challenge: o.challenge, apnsToken: token, apnsEnvironment: o.apnsEnvironment } };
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
  const list = parsed?.o.senderKeys;
  if (!parsed || !Array.isArray(list) || list.length < 1 || list.length > MAX_HANDLES) return null;
  // A key has one base64url text, so two texts that differ are two keys.
  if (new Set(list).size !== list.length) return null;
  const senderKeys: Uint8Array[] = [];
  for (const text of list as unknown[]) {
    const key = typeof text === "string" ? decodeBase64url(text) : null;
    if (!key || !isSenderKey(key)) return null;
    senderKeys.push(key);
  }
  return { ...parsed.shared, senderKeys };
}
