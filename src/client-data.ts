// Client data (PROTOCOL.md § 6.4): the JSON string the app signs with App Attest. The relay hashes the exact
// string it receives and never re-serialises it. This module only parses it; the routes open its challenge.

import type { ApnsEnvironment } from "./handle.ts";

/** Client data is at most 2 KB. */
export const CLIENT_DATA_MAX_BYTES = 2048;
/** The most handles one attest or mint seals. */
export const MAX_HANDLES = 20;

export type ClientData = {
  /** The challenge string, still sealed. */
  challenge: string;
  /** The APNs token's bytes. */
  apnsToken: Uint8Array;
  apnsEnvironment: ApnsEnvironment;
  /** How many handles to seal, 1 to 20. */
  handles: number;
};

const encoder = new TextEncoder();
const TOKEN_HEX = /^(?:[0-9a-f]{2}){1,255}$/;

/** Parses client data, or null when it breaks § 6.4: the route then answers `400 bad_request`. */
export function parseClientData(s: string): ClientData | null {
  if (encoder.encode(s).length > CLIENT_DATA_MAX_BYTES) return null;
  let d: unknown;
  try {
    d = JSON.parse(s);
  } catch {
    return null;
  }
  if (typeof d !== "object" || d === null || Array.isArray(d)) return null;
  const o = d as Record<string, unknown>;
  if (o.v !== 1) return null;
  if (typeof o.challenge !== "string") return null;
  if (typeof o.apnsToken !== "string" || !TOKEN_HEX.test(o.apnsToken)) return null;
  if (o.apnsEnvironment !== "development" && o.apnsEnvironment !== "production") return null;
  if (typeof o.handles !== "number" || !Number.isInteger(o.handles) || o.handles < 1 || o.handles > MAX_HANDLES) return null;
  const token = new Uint8Array(o.apnsToken.length / 2);
  for (let i = 0; i < token.length; i++) token[i] = parseInt(o.apnsToken.slice(2 * i, 2 * i + 2), 16);
  return { challenge: o.challenge, apnsToken: token, apnsEnvironment: o.apnsEnvironment, handles: o.handles };
}
