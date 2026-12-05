// The attested key (PROTOCOL.md § 4): App Attest's public key, which the app keeps sealed with purpose
// "attested-key" and sends back with each mint.
//
// Layout v1:
//
//   layout version (1) = 0x01 | expiresAt u32 | App Attest environment u8 | validation category u8
//   | app ID str8 | P-256 point (65, uncompressed)

import { type AttestEnvironment, type AttestPolicy, policyAllows } from "./appattest.ts";
import { decodeBase64url, encodeBase64url } from "./base64.ts";
import { openSeal, seal, type SealRing } from "./seal.ts";

/** An attested key's life: 365 days, renewed by every mint. */
export const ATTESTED_KEY_LIFE_S = 365 * 86400;

/** The one attested-key layout version this relay writes and reads. A higher byte is `newer_version`. */
export const ATTESTED_KEY_LAYOUT_VERSION = 1;

const POINT_BYTES = 65;

export type AttestedKey = {
  /** Unix seconds. The key opens up to and including this second. */
  expiresAt: number;
  attestEnvironment: AttestEnvironment;
  /** Apple's validation category, or 0 when the attestation carried none. */
  category: number;
  /** `TEAMID.bundle.id`. */
  appId: string;
  /** The P-256 point, uncompressed (`0x04 ‖ X ‖ Y`). */
  publicKey: Uint8Array;
};

const ENV_BYTE: Record<AttestEnvironment, number> = { development: 0, production: 1 };
const encoder = new TextEncoder();
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The attested key's layout v1. Throws RangeError for fields the layout can't carry. */
export function packAttestedKey(k: AttestedKey): Uint8Array {
  if (!Number.isInteger(k.expiresAt) || k.expiresAt < 0 || k.expiresAt > 0xffffffff) throw new RangeError("expiresAt is a u32");
  if (!Object.hasOwn(ENV_BYTE, k.attestEnvironment)) throw new RangeError("unknown App Attest environment");
  if (!Number.isInteger(k.category) || k.category < 0 || k.category > 255) throw new RangeError("the category is a u8");
  const appId = encoder.encode(k.appId);
  if (appId.length < 1 || appId.length > 255) throw new RangeError("the app ID is 1 to 255 bytes");
  if (k.publicKey.length !== POINT_BYTES || k.publicKey[0] !== 0x04) throw new RangeError("the key is an uncompressed P-256 point");
  const out = new Uint8Array(1 + 4 + 1 + 1 + 1 + appId.length + POINT_BYTES);
  out[0] = ATTESTED_KEY_LAYOUT_VERSION;
  new DataView(out.buffer).setUint32(1, k.expiresAt);
  out[5] = ENV_BYTE[k.attestEnvironment];
  out[6] = k.category;
  out[7] = appId.length;
  out.set(appId, 8);
  out.set(k.publicKey, 8 + appId.length);
  return out;
}

type Unpacked = { ok: true; key: AttestedKey } | { ok: false; newer: boolean };

/** Parses layout v1 exactly. */
function unpackAttestedKey(p: Uint8Array): Unpacked {
  const bad = { ok: false, newer: false } as const;
  if (p.length < 1) return bad;
  if (p[0] > ATTESTED_KEY_LAYOUT_VERSION) return { ok: false, newer: true };
  if (p[0] !== ATTESTED_KEY_LAYOUT_VERSION || p.length < 8) return bad;
  const env = p[5] === 0 ? "development" : p[5] === 1 ? "production" : null;
  if (env === null) return bad;
  const n = p[7];
  if (n < 1 || p.length !== 8 + n + POINT_BYTES || p[8 + n] !== 0x04) return bad;
  let appId: string;
  try {
    appId = strictUtf8.decode(p.subarray(8, 8 + n));
  } catch {
    return bad;
  }
  const expiresAt = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(1);
  return { ok: true, key: { expiresAt, attestEnvironment: env, category: p[6], appId, publicKey: p.slice(8 + n) } };
}

/** Seals an attested key under the ring's current key with a fresh IV, as its base64url string. */
export async function sealAttestedKey(ring: SealRing, k: AttestedKey): Promise<string> {
  return encodeBase64url(await seal(ring, "attested-key", packAttestedKey(k)));
}

/** Why a mint refuses the attested key it is given (§ 6.5 step 2), as the route answers it. */
export type AttestedKeyRefusal = "attested_key_invalid" | "attested_key_expired" | "app_not_allowed" | "unavailable";

/**
 * Opens an attested key string, and checks it as a mint does (§ 6.5 step 2): it opens (a newer seal or layout
 * version is `unavailable`), it is in date on the relay's clock, its app is still listed, and its environment
 * and category are still allowed.
 */
export async function openAttestedKey(
  ring: SealRing,
  s: string,
  at: { now: number; appIds: ReadonlySet<string>; policy: AttestPolicy },
): Promise<{ ok: true; key: AttestedKey } | { ok: false; refusal: AttestedKeyRefusal }> {
  const sealed = decodeBase64url(s);
  if (!sealed) return { ok: false, refusal: "attested_key_invalid" };
  const opened = await openSeal(ring, "attested-key", sealed);
  if (!opened.ok) return { ok: false, refusal: opened.refusal === "newer_version" ? "unavailable" : "attested_key_invalid" };
  const unpacked = unpackAttestedKey(opened.plaintext);
  if (!unpacked.ok) return { ok: false, refusal: unpacked.newer ? "unavailable" : "attested_key_invalid" };
  const k = unpacked.key;
  if (at.now > k.expiresAt) return { ok: false, refusal: "attested_key_expired" };
  if (!at.appIds.has(k.appId)) return { ok: false, refusal: "app_not_allowed" };
  if (!policyAllows(k.attestEnvironment, k.category, at.policy)) return { ok: false, refusal: "app_not_allowed" };
  return { ok: true, key: k };
}
