// A sender's key in a keyed handle (PROTOCOL.md § 14, § 15.2): which keys a mint takes, and how a push's signature is
// checked.

import { ed25519 } from "@noble/curves/ed25519.js";

export const SENDER_KEY_BYTES = 32;
export const SIGNATURE_BYTES = 64;

/**
 * Whether a mint takes this key: 32 bytes that RFC 8032 § 5.1.3 decodes to a point of the curve, and not one of the
 * eight points of small order, for which a signature can be made with no private key. WebCrypto has no such check.
 */
export function isSenderKey(key: Uint8Array): boolean {
  if (key.length !== SENDER_KEY_BYTES) return false;
  try {
    return !ed25519.Point.fromBytes(key).isSmallOrder();
  } catch {
    return false;
  }
}

/**
 * Checks a signature by WebCrypto, whose rule is § 15.2's: no cofactor, `S` below the group order, `R` compared as
 * bytes. Never by @noble/curves, which takes an `R` with a part of small order. It rejects only for a fault of
 * WebCrypto's own, which is the relay's trouble and not the sender's.
 */
export async function signatureVerifies(key: Uint8Array, signature: Uint8Array, message: Uint8Array): Promise<boolean> {
  const publicKey = await crypto.subtle.importKey("raw", key, "Ed25519", false, ["verify"]);
  return crypto.subtle.verify("Ed25519", publicKey, signature, message);
}
