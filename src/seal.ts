// The relay seal (PROTOCOL.md § 2), its keys and their rotation (§ 2.1), and the check on the seal settings
// (§ 13). WebCrypto only.
//
// Every value the relay hands out and later takes back is sealed here:
//
//   seal version (1) | key ID (1) | IV (12) | AES-256-GCM ciphertext (n) | tag (16)
//
// key = HKDF-SHA256(ikm = secret, salt = "blind-relay/seal/v1", info = purpose), and the AAD is
// "blind-relay/seal/v1/" + purpose, then the two header bytes.

import { decodeBase64 } from "./base64.ts";

export type Purpose = "challenge" | "attested-key" | "handle" | "ticket";

/** The one seal version this relay writes and reads. A higher byte is `newer_version`. */
export const SEAL_VERSION = 1;

const SEAL_LABEL = "blind-relay/seal/v1";
const COUNT_LABEL = "blind-relay/count/v1";
const HEADER_BYTES = 2;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const MIN_SECRET_BYTES = 32;

/** Why a sealed value doesn't open, in § 2's order. */
export type SealRefusal = "too_short" | "newer_version" | "unknown_version" | "unknown_key" | "retired_key" | "does_not_open";

export type Opened = { ok: true; keyId: number; plaintext: Uint8Array } | { ok: false; refusal: SealRefusal };

/**
 * A purpose's key couldn't be derived: the relay's fault, never the holder's. The routes answer it as
 * `503 unavailable` or, at push, `again`, so it never reads as a dead value.
 */
export class SealKeyUnavailable extends Error {
  constructor() {
    super("a seal key could not be derived");
    this.name = "SealKeyUnavailable";
  }
}

/** One seal secret and the key ID it is known by. */
export type SealSecret = { keyId: number; secret: Uint8Array };

const encoder = new TextEncoder();
const subtle = () => crypto.subtle;

/** The raw AES-256 key for one secret and one purpose. */
export const deriveSealKeyBytes = (secret: Uint8Array, purpose: Purpose): Promise<Uint8Array> => hkdf(secret, SEAL_LABEL, purpose);

async function hkdf(secret: Uint8Array, salt: string, info: string): Promise<Uint8Array> {
  const ikm = await subtle().importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const bits = await subtle().deriveBits({ name: "HKDF", hash: "SHA-256", salt: encoder.encode(salt), info: encoder.encode(info) }, ikm, 256);
  return new Uint8Array(bits);
}

/** The AAD for a purpose and a header: the label's UTF-8, then the seal version and the key ID. */
export function sealAad(purpose: Purpose, keyId: number, sealVersion = SEAL_VERSION): Uint8Array {
  const label = encoder.encode(`${SEAL_LABEL}/${purpose}`);
  const aad = new Uint8Array(label.length + HEADER_BYTES);
  aad.set(label);
  aad[label.length] = sealVersion;
  aad[label.length + 1] = keyId;
  return aad;
}

const validKeyId = (id: number) => Number.isInteger(id) && id >= 1 && id <= 255;
const validSecret = (s: SealSecret) => validKeyId(s.keyId) && s.secret.length >= MIN_SECRET_BYTES;

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * The relay's secrets by key ID: the current one, which seals and opens, and during a rotation the previous
 * one, which only opens. It never holds more than two. In the middle step of a two-step rotation both
 * settings carry the same key ID and the same secret, and the ring holds that one key.
 *
 * It also knows the IDs of the keys the operator has retired. It holds no secret for them: they only tell a
 * value whose key is gone for good (`retired_key`) from one whose key this relay doesn't know (`unknown_key`).
 *
 * Each purpose's AES key is derived once per ring, when it is first used.
 */
export class SealRing {
  readonly #current: SealSecret;
  readonly #secrets: ReadonlyMap<number, Uint8Array>;
  readonly #retired: ReadonlySet<number>;
  readonly #keys = new Map<string, Promise<CryptoKey>>();

  private constructor(current: SealSecret, secrets: ReadonlyMap<number, Uint8Array>, retired: ReadonlySet<number>) {
    this.#current = current;
    this.#secrets = secrets;
    this.#retired = retired;
  }

  /**
   * A ring from the two settings and the retired key IDs, or null when § 13's check fails: a key ID outside 1
   * to 255, a secret under 32 bytes, a previous secret under the current key ID that isn't the same secret, or
   * a retired key ID that one of the two secrets carries.
   */
  static create(current: SealSecret, previous?: SealSecret | null, retired: ReadonlySet<number> = new Set()): SealRing | null {
    if (!validSecret(current)) return null;
    const secrets = new Map([[current.keyId, current.secret.slice()]]);
    if (previous) {
      if (!validSecret(previous)) return null;
      if (previous.keyId === current.keyId) {
        if (!sameBytes(previous.secret, current.secret)) return null;
      } else {
        secrets.set(previous.keyId, previous.secret.slice());
      }
    }
    for (const id of retired) if (!validKeyId(id) || secrets.has(id)) return null;
    return new SealRing({ keyId: current.keyId, secret: secrets.get(current.keyId)! }, secrets, new Set(retired));
  }

  /** The key ID new seals carry. */
  get currentKeyId(): number {
    return this.#current.keyId;
  }

  /** The key IDs the ring opens, in order. */
  get keyIds(): number[] {
    return [...this.#secrets.keys()].sort((a, b) => a - b);
  }

  /** Whether the operator has retired this key ID (`SEAL_KEYS_RETIRED`). The ring never holds its secret. */
  isRetired(keyId: number): boolean {
    return this.#retired.has(keyId);
  }

  /**
   * The AES-GCM key for a key ID and a purpose, or undefined when the ring holds no secret for that key ID.
   * A derivation that fails rejects with `SealKeyUnavailable`, and is forgotten, so the next call tries again.
   */
  key(keyId: number, purpose: Purpose): Promise<CryptoKey> | undefined {
    const secret = this.#secrets.get(keyId);
    if (!secret) return undefined;
    return this.#once(`${keyId}/${purpose}`, async () => subtle().importKey("raw", await deriveSealKeyBytes(secret, purpose), "AES-GCM", false, ["encrypt", "decrypt"]));
  }

  /** The HMAC key that names the counts of § 18.4, from the current secret. It fails as `key` does. */
  countKey(): Promise<CryptoKey> {
    return this.#once("count", async () => subtle().importKey("raw", await hkdf(this.#current.secret, COUNT_LABEL, "ticket"), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]));
  }

  #once(name: string, derive: () => Promise<CryptoKey>): Promise<CryptoKey> {
    let key = this.#keys.get(name);
    if (!key) {
      const derived = derive()
        .catch(() => {
          if (this.#keys.get(name) === derived) this.#keys.delete(name);
          throw new SealKeyUnavailable();
        });
      this.#keys.set(name, derived);
      key = derived;
    }
    return key;
  }
}

/** One seal setting, `<key ID>:<base64 secret>`, or null when it is malformed. */
function parseSetting(setting: string): SealSecret | null {
  const m = /^([1-9][0-9]{0,2}):([A-Za-z0-9+/]+={0,2})$/.exec(setting);
  if (!m) return null;
  const secret = decodeBase64(m[2]);
  if (!secret) return null;
  return { keyId: Number(m[1]), secret };
}

/** The Worker settings the seal reads (§ 13). */
export type SealSettings = { SEAL_KEY_CURRENT?: string; SEAL_KEY_PREVIOUS?: string };

/**
 * The ring from the Worker's settings and the key IDs in `SEAL_KEYS_RETIRED`, which the configuration's check
 * (src/config.ts) has parsed, or null when § 13's check fails: then every route answers
 * `503 unavailable`, and nothing is sealed or opened. A previous setting that is present but empty or
 * malformed fails the check too, rather than being ignored.
 */
export function readSealConfig(env: SealSettings, retired: ReadonlySet<number> = new Set()): SealRing | null {
  if (env.SEAL_KEY_CURRENT === undefined) return null;
  const current = parseSetting(env.SEAL_KEY_CURRENT);
  if (!current) return null;
  let previous: SealSecret | null = null;
  if (env.SEAL_KEY_PREVIOUS !== undefined) {
    previous = parseSetting(env.SEAL_KEY_PREVIOUS);
    if (!previous) return null;
  }
  return SealRing.create(current, previous, retired);
}

/** Seals `plaintext` for `purpose` under the ring's current key, with a fresh random IV. */
export function seal(ring: SealRing, purpose: Purpose, plaintext: Uint8Array): Promise<Uint8Array> {
  return sealWithIv(ring, purpose, plaintext, crypto.getRandomValues(new Uint8Array(IV_BYTES)));
}

/**
 * Seals with a given IV. Only the test vectors give one: the relay itself always calls `seal`, since an IV
 * must never repeat under a key.
 */
export async function sealWithIv(ring: SealRing, purpose: Purpose, plaintext: Uint8Array, iv: Uint8Array): Promise<Uint8Array> {
  if (iv.length !== IV_BYTES) throw new RangeError("the IV is 12 bytes");
  const keyId = ring.currentKeyId;
  const key = await ring.key(keyId, purpose)!;
  const ct = new Uint8Array(await subtle().encrypt({ name: "AES-GCM", iv, additionalData: sealAad(purpose, keyId), tagLength: 128 }, key, plaintext));
  const out = new Uint8Array(HEADER_BYTES + IV_BYTES + ct.length);
  out[0] = SEAL_VERSION;
  out[1] = keyId;
  out.set(iv, HEADER_BYTES);
  out.set(ct, HEADER_BYTES + IV_BYTES);
  return out;
}

/** § 2's checks on the header, in order: whether this relay could open a value that starts so. */
export function headerRefusal(ring: SealRing, [version, keyId]: Uint8Array): SealRefusal | null {
  // A higher version byte is a newer relay's value (a rollback, or two versions serving at once), which the routes
  // treat as "try later", never as a dead value.
  if (version > SEAL_VERSION) return "newer_version";
  if (version !== SEAL_VERSION) return "unknown_version";
  if (ring.keyIds.includes(keyId)) return null;
  return ring.isRetired(keyId) ? "retired_key" : "unknown_key";
}

/** Opens a sealed value for `purpose`, with § 2's checks in order. */
export async function openSeal(ring: SealRing, purpose: Purpose, sealed: Uint8Array): Promise<Opened> {
  if (sealed.length < HEADER_BYTES + IV_BYTES + TAG_BYTES) return { ok: false, refusal: "too_short" };
  // The header is read before the tag.
  const refusal = headerRefusal(ring, sealed);
  if (refusal) return { ok: false, refusal };
  const keyId = sealed[1];
  // The key is awaited before the try: a key that fails to derive is the relay's fault (SealKeyUnavailable,
  // `503` or `again`), never a value that doesn't open, which the push route would answer `gone`.
  const key = await ring.key(keyId, purpose)!;
  try {
    const plaintext = await subtle().decrypt(
      { name: "AES-GCM", iv: sealed.subarray(HEADER_BYTES, HEADER_BYTES + IV_BYTES), additionalData: sealAad(purpose, keyId), tagLength: 128 },
      key,
      sealed.subarray(HEADER_BYTES + IV_BYTES),
    );
    return { ok: true, keyId, plaintext: new Uint8Array(plaintext) };
  } catch {
    return { ok: false, refusal: "does_not_open" };
  }
}
