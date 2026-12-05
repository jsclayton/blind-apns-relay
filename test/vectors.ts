// Reads the protocol's test vectors (docs/protocol/vectors/), and the byte helpers the tests share.

import { readFileSync } from "node:fs";
import { join } from "node:path";

export function loadVector<T>(name: string): T {
  return JSON.parse(readFileSync(join(import.meta.dirname, "../docs/protocol/vectors", name), "utf8")) as T;
}

export const unhex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "hex"));
export const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
export const fromB64url = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64url"));
export const toB64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
export const toB64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
