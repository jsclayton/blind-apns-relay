// The handle (PROTOCOL.md § 5, § 14.2): one device's APNs token, sealed under the relay's key with purpose "handle".
//
// Layout v1:
//
//   layout version (1) = 0x01 | expiresAt u32 | APNs environment u8 | app ID str8 | token (u8 length + bytes)
//
// Layout v2, a keyed handle: the same with 0x02 first, and the sender's Ed25519 public key (32) at the end. The relay
// reads both whatever its settings, and writes v2 only at the v2 routes.

import { decodeBase64url, encodeBase64url } from "./base64.ts";
import { headerRefusal, openSeal, seal, type SealRefusal, type SealRing } from "./seal.ts";
import { SENDER_KEY_BYTES } from "./sender-key.ts";

/** A handle's life from the relay's clock at the mint, unless `HANDLE_DAYS` makes it longer (§ 21.4): 60 days. */
export const HANDLE_LIFE_S = 60 * 86400;

/** The handle layout versions this relay writes and reads. A higher byte is `newer_version`. */
export const KEYLESS_LAYOUT_VERSION = 1;
export const KEYED_LAYOUT_VERSION = 2;

export type ApnsEnvironment = "development" | "production";

/** The longest handle there is, in characters: a keyed one with the longest app ID and token (§ 14.2). */
export const MAX_HANDLE_CHARS = 774;

/** A device, and until when a sealed value is good for it: what a handle and a ticket (§ 18.2) both begin with. */
export type Device = {
  /** Unix seconds. The handle opens up to and including this second. */
  expiresAt: number;
  apnsEnvironment: ApnsEnvironment;
  /** `TEAMID.bundle.id`. */
  appId: string;
  /** The APNs token: 1 to 255 bytes, 32 today. */
  token: Uint8Array;
};

/** A device's handle. The sender's public key is in a keyed one alone: layout v2. */
export type Handle = Device & { senderKey?: Uint8Array };

/** Why a handle is refused, in the order the relay checks. */
export type HandleRefusal = "not_base64url" | "too_long" | SealRefusal | "bad_layout" | "expired" | "app_not_listed";

export type OpenedHandle = { ok: true; handle: Handle } | { ok: false; refusal: HandleRefusal };

/** What the push route answers for a handle it refuses (§ 8.3). */
export type PushAnswer = "gone" | "again";

const ENV_BYTE: Record<ApnsEnvironment, number> = { development: 0, production: 1 };
const encoder = new TextEncoder();
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** A layout's version and device. Throws RangeError for fields it can't carry. */
export function packDevice(version: number, h: Device): Uint8Array {
  if (!Number.isInteger(h.expiresAt) || h.expiresAt < 0 || h.expiresAt > 0xffffffff) throw new RangeError("expiresAt is a u32");
  if (!Object.hasOwn(ENV_BYTE, h.apnsEnvironment)) throw new RangeError("unknown APNs environment");
  const appId = encoder.encode(h.appId);
  if (appId.length < 1 || appId.length > 255) throw new RangeError("the app ID is 1 to 255 bytes");
  if (h.token.length < 1 || h.token.length > 255) throw new RangeError("the token is 1 to 255 bytes");
  const out = new Uint8Array(1 + 4 + 1 + 1 + appId.length + 1 + h.token.length);
  const view = new DataView(out.buffer);
  out[0] = version;
  view.setUint32(1, h.expiresAt);
  out[5] = ENV_BYTE[h.apnsEnvironment];
  out[6] = appId.length;
  out.set(appId, 7);
  out[7 + appId.length] = h.token.length;
  out.set(h.token, 8 + appId.length);
  return out;
}

/** Reads the device after a layout's version byte, and where it ends. Null for one that isn't whole. */
export function unpackDevice(p: Uint8Array): { device: Device; end: number } | null {
  if (p.length < 7) return null;
  const env = p[5] === 0 ? "development" : p[5] === 1 ? "production" : null;
  if (env === null) return null;
  const n = p[6];
  if (n < 1 || p.length < 8 + n) return null;
  const t = p[7 + n];
  const end = 8 + n + t;
  if (t < 1 || p.length < end) return null;
  let appId: string;
  try {
    appId = strictUtf8.decode(p.subarray(7, 7 + n));
  } catch {
    return null;
  }
  const expiresAt = new DataView(p.buffer, p.byteOffset, p.byteLength).getUint32(1);
  return { device: { expiresAt, apnsEnvironment: env, appId, token: p.slice(8 + n, end) }, end };
}

/** The handle's layout: v2 with a sender's key, v1 without. Throws RangeError for fields the layout can't carry. */
export function packHandle({ senderKey, ...device }: Handle): Uint8Array {
  if (!senderKey) return packDevice(KEYLESS_LAYOUT_VERSION, device);
  if (senderKey.length !== SENDER_KEY_BYTES) throw new RangeError("the sender's key is 32 bytes");
  const start = packDevice(KEYED_LAYOUT_VERSION, device);
  const out = new Uint8Array(start.length + SENDER_KEY_BYTES);
  out.set(start);
  out.set(senderKey, start.length);
  return out;
}

/** Parses layout v1 or v2 exactly: every length in range and no byte left over. */
function unpackHandle(p: Uint8Array): OpenedHandle {
  const bad = { ok: false, refusal: "bad_layout" } as const;
  if (p.length < 1) return bad;
  if (p[0] > KEYED_LAYOUT_VERSION) return { ok: false, refusal: "newer_version" };
  if (p[0] < KEYLESS_LAYOUT_VERSION) return bad;
  const keyBytes = p[0] === KEYED_LAYOUT_VERSION ? SENDER_KEY_BYTES : 0;
  const start = unpackDevice(p);
  if (!start || p.length !== start.end + keyBytes) return bad;
  return { ok: true, handle: { ...start.device, ...(keyBytes > 0 && { senderKey: p.slice(start.end) }) } };
}

/** Seals a handle under the ring's current key with a fresh IV, as its base64url string. */
export async function sealHandle(ring: SealRing, h: Handle): Promise<string> {
  return encodeBase64url(await seal(ring, "handle", packHandle(h)));
}

/**
 * Why a string that is too long to be a handle is refused, found without decoding or opening it. The header still
 * counts: a newer relay may make longer handles, and one of those must not read as dead. Only the header can say so,
 * as the layout version is sealed: a layout whose handles can be this long takes a new seal version too (§ 14.2).
 */
function refusalOfTooLong(ring: SealRing, s: string): HandleRefusal {
  // Strict base64url is its alphabet, and a last group that decodes (§ 1).
  const header = /^[A-Za-z0-9_-]+$/.test(s) && decodeBase64url(s.slice(s.length - (s.length % 4 || 4))) ? decodeBase64url(s.slice(0, 4)) : null;
  return header ? (headerRefusal(ring, header) ?? "too_long") : "not_base64url";
}

/**
 * Opens a handle string, or says why it is refused (§ 5): too long, not base64url, a seal refusal (§ 2), a bad
 * layout, past `expiresAt` on the relay's clock, or an app ID that `appIds` no longer lists. Null takes any app: ending
 * a handle doesn't ask (§ 21.2).
 */
export async function openHandle(ring: SealRing, handle: string, at: { now: number; appIds: ReadonlySet<string> | null }): Promise<OpenedHandle> {
  if (handle.length > MAX_HANDLE_CHARS) return { ok: false, refusal: refusalOfTooLong(ring, handle) };
  const sealed = decodeBase64url(handle);
  if (!sealed) return { ok: false, refusal: "not_base64url" };
  const opened = await openSeal(ring, "handle", sealed);
  if (!opened.ok) return opened;
  const unpacked = unpackHandle(opened.plaintext);
  if (!unpacked.ok) return unpacked;
  if (at.now > unpacked.handle.expiresAt) return { ok: false, refusal: "expired" };
  if (at.appIds && !at.appIds.has(unpacked.handle.appId)) return { ok: false, refusal: "app_not_listed" };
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
