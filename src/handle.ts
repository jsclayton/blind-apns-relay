// The handle (PROTOCOL.md § 5, § 14.2): one device's APNs token, sealed under the relay's key with purpose "handle".
//
// Layout v1:
//
//   layout version (1) = 0x01 | expiresAt u32 | APNs environment u8 | app ID str8 | token (u8 length + bytes)
//
// Layout v2, a keyed handle: the same with 0x02 first, and the sender's Ed25519 public key (32) at the end. The relay
// reads both whatever its settings, and writes v2 only at the v2 routes.

import { decodeBase64url, encodeBase64url } from "./base64.ts";
import { openSeal, seal, type SealRefusal, type SealRing } from "./seal.ts";
import { SENDER_KEY_BYTES } from "./sender-key.ts";

/** A handle's life: 60 days from the relay's clock at the mint. The app renews at 20. */
export const HANDLE_LIFE_S = 60 * 86400;

/** The handle layout versions this relay writes and reads. A higher byte is `newer_version`. */
export const KEYLESS_LAYOUT_VERSION = 1;
export const KEYED_LAYOUT_VERSION = 2;

export type ApnsEnvironment = "development" | "production";

export type Handle = {
  /** Unix seconds. The handle opens up to and including this second. */
  expiresAt: number;
  apnsEnvironment: ApnsEnvironment;
  /** `TEAMID.bundle.id`. */
  appId: string;
  /** The APNs token: 1 to 255 bytes, 32 today. */
  token: Uint8Array;
  /** The sender's public key, in a keyed handle alone: layout v2. */
  senderKey?: Uint8Array;
};

/** Why a handle is refused, in the order the relay checks. */
export type HandleRefusal = "not_base64url" | SealRefusal | "bad_layout" | "expired" | "app_not_listed";

export type OpenedHandle = { ok: true; handle: Handle } | { ok: false; refusal: HandleRefusal };

/** What the push route answers for a handle it refuses (§ 8.3). */
export type PushAnswer = "gone" | "again";

const ENV_BYTE: Record<ApnsEnvironment, number> = { development: 0, production: 1 };
const encoder = new TextEncoder();
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The handle's layout: v2 with a sender's key, v1 without. Throws RangeError for fields the layout can't carry. */
export function packHandle(h: Handle): Uint8Array {
  if (!Number.isInteger(h.expiresAt) || h.expiresAt < 0 || h.expiresAt > 0xffffffff) throw new RangeError("expiresAt is a u32");
  if (!Object.hasOwn(ENV_BYTE, h.apnsEnvironment)) throw new RangeError("unknown APNs environment");
  const appId = encoder.encode(h.appId);
  if (appId.length < 1 || appId.length > 255) throw new RangeError("the app ID is 1 to 255 bytes");
  if (h.token.length < 1 || h.token.length > 255) throw new RangeError("the token is 1 to 255 bytes");
  if (h.senderKey && h.senderKey.length !== SENDER_KEY_BYTES) throw new RangeError("the sender's key is 32 bytes");
  const out = new Uint8Array(1 + 4 + 1 + 1 + appId.length + 1 + h.token.length + (h.senderKey?.length ?? 0));
  const view = new DataView(out.buffer);
  out[0] = h.senderKey ? KEYED_LAYOUT_VERSION : KEYLESS_LAYOUT_VERSION;
  view.setUint32(1, h.expiresAt);
  out[5] = ENV_BYTE[h.apnsEnvironment];
  out[6] = appId.length;
  out.set(appId, 7);
  out[7 + appId.length] = h.token.length;
  out.set(h.token, 8 + appId.length);
  if (h.senderKey) out.set(h.senderKey, 8 + appId.length + h.token.length);
  return out;
}

/** Parses layout v1 or v2 exactly: every length in range and no byte left over. */
function unpackHandle(p: Uint8Array): OpenedHandle {
  const bad = { ok: false, refusal: "bad_layout" } as const;
  if (p.length < 1) return bad;
  if (p[0] > KEYED_LAYOUT_VERSION) return { ok: false, refusal: "newer_version" };
  if (p[0] < KEYLESS_LAYOUT_VERSION) return bad;
  const keyBytes = p[0] === KEYED_LAYOUT_VERSION ? SENDER_KEY_BYTES : 0;
  if (p.length < 7) return bad;
  const env = p[5] === 0 ? "development" : p[5] === 1 ? "production" : null;
  if (env === null) return bad;
  const n = p[6];
  if (n < 1 || p.length < 8 + n) return bad;
  const t = p[7 + n];
  const tokenEnd = 8 + n + t;
  if (t < 1 || p.length !== tokenEnd + keyBytes) return bad;
  let appId: string;
  try {
    appId = strictUtf8.decode(p.subarray(7, 7 + n));
  } catch {
    return bad;
  }
  const expiresAt = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(1);
  return { ok: true, handle: { expiresAt, apnsEnvironment: env, appId, token: p.slice(8 + n, tokenEnd), ...(keyBytes > 0 && { senderKey: p.slice(tokenEnd) }) } };
}

/** Seals a handle under the ring's current key with a fresh IV, as its base64url string. */
export async function sealHandle(ring: SealRing, h: Handle): Promise<string> {
  return encodeBase64url(await seal(ring, "handle", packHandle(h)));
}

/**
 * Opens a handle string, or says why it is refused (§ 5): not base64url, a seal refusal (§ 2), a bad
 * layout, past `expiresAt` on the relay's clock, or an app ID that `appIds` no longer lists.
 */
export async function openHandle(ring: SealRing, handle: string, at: { now: number; appIds: ReadonlySet<string> }): Promise<OpenedHandle> {
  const sealed = decodeBase64url(handle);
  if (!sealed) return { ok: false, refusal: "not_base64url" };
  const opened = await openSeal(ring, "handle", sealed);
  if (!opened.ok) return opened;
  const unpacked = unpackHandle(opened.plaintext);
  if (!unpacked.ok) return unpacked;
  if (at.now > unpacked.handle.expiresAt) return { ok: false, refusal: "expired" };
  if (!at.appIds.has(unpacked.handle.appId)) return { ok: false, refusal: "app_not_listed" };
  return unpacked;
}

/**
 * The push route's answer for a refused handle (§ 8.3): `again` for `newer_version`, which is a newer relay's
 * handle, and for `unknown_key`, a seal key this relay doesn't hold and hasn't retired. Neither is the
 * holder's fault. `gone` for every other refusal, `retired_key` included. Nothing is sent either way.
 */
export function pushAnswerFor(refusal: HandleRefusal): PushAnswer {
  return refusal === "newer_version" || refusal === "unknown_key" ? "again" : "gone";
}
