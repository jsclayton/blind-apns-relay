// The challenge (PROTOCOL.md § 3): a sealed, short-lived nonce, sealed with purpose "challenge".
//
// Layout v1, 21 bytes:
//
//   layout version (1) = 0x01 | expiresAt u32 | random nonce (16)

import { decodeBase64url, encodeBase64url } from "./base64.ts";
import { openSeal, seal, type SealRing } from "./seal.ts";

/** A challenge's life: 120 seconds from the relay's clock. */
export const CHALLENGE_LIFE_S = 120;

/** The one challenge layout version this relay writes and reads. A higher byte is `newer_version`. */
export const CHALLENGE_LAYOUT_VERSION = 1;

const NONCE_BYTES = 16;
const LAYOUT_BYTES = 1 + 4 + NONCE_BYTES;

/** The challenge's layout v1. */
export function packChallenge(expiresAt: number, nonce: Uint8Array): Uint8Array {
  if (!Number.isInteger(expiresAt) || expiresAt < 0 || expiresAt > 0xffffffff) throw new RangeError("expiresAt is a u32");
  if (nonce.length !== NONCE_BYTES) throw new RangeError("the nonce is 16 bytes");
  const out = new Uint8Array(LAYOUT_BYTES);
  out[0] = CHALLENGE_LAYOUT_VERSION;
  new DataView(out.buffer).setUint32(1, expiresAt);
  out.set(nonce, 5);
  return out;
}

/** A new challenge string, good until `now` plus 120 seconds. */
export async function issueChallenge(ring: SealRing, now: number): Promise<{ challenge: string; expiresAt: number }> {
  const expiresAt = now + CHALLENGE_LIFE_S;
  const layout = packChallenge(expiresAt, crypto.getRandomValues(new Uint8Array(NONCE_BYTES)));
  return { challenge: encodeBase64url(await seal(ring, "challenge", layout)), expiresAt };
}

/**
 * Why a challenge is refused, as the route answers it (§ 6.1): `unavailable` for a newer seal or layout version
 * (a newer relay's challenge), `challenge_expired` past its life, and `challenge_invalid` for anything else.
 */
export type ChallengeRefusal = "challenge_invalid" | "challenge_expired" | "unavailable";

/** Opens a challenge string and checks it is in date on the relay's clock. */
export async function openChallenge(ring: SealRing, challenge: string, now: number): Promise<{ ok: true; expiresAt: number } | { ok: false; refusal: ChallengeRefusal }> {
  const sealed = decodeBase64url(challenge);
  if (!sealed) return { ok: false, refusal: "challenge_invalid" };
  const opened = await openSeal(ring, "challenge", sealed);
  if (!opened.ok) return { ok: false, refusal: opened.refusal === "newer_version" ? "unavailable" : "challenge_invalid" };
  const p = opened.plaintext;
  if (p.length >= 1 && p[0] > CHALLENGE_LAYOUT_VERSION) return { ok: false, refusal: "unavailable" };
  if (p.length !== LAYOUT_BYTES || p[0] !== CHALLENGE_LAYOUT_VERSION) return { ok: false, refusal: "challenge_invalid" };
  const expiresAt = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(1);
  if (now > expiresAt) return { ok: false, refusal: "challenge_expired" };
  return { ok: true, expiresAt };
}
