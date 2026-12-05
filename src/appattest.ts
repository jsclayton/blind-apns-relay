// App Attest: the attestation (PROTOCOL.md § 6.3, step 3) and the assertion (§ 6.5, step 3), as Apple's
// "Validating apps that connect to your server" describes them. WebCrypto for the signatures and hashes, and
// this repository's own CBOR and DER readers for the bytes.
//
// Apple's App Attestation Root CA is pinned below and is the only trust anchor the Worker uses. The chain in
// a request is never trusted on its own.

import { CborError, type CborMap, decodeCbor, decodeCborItem } from "./cbor.ts";
import { type Certificate, type Curve, derSignatureToRaw, OID_ECDSA_SHA256, OID_ECDSA_SHA384, parseCertificate, pemToDer, X509Error } from "./x509.ts";

/**
 * Apple App Attestation Root CA, from https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem.
 * SHA-256 fingerprint 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32,
 * valid from 2020-03-18 to 2045-03-15. A test checks the fingerprint.
 */
export const APPLE_APP_ATTEST_ROOT_PEM = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----
`;

/** The App Attest environment, from the AAGUID. */
export type AttestEnvironment = "development" | "production";

/** Which signing kinds the relay accepts (§ 13). */
export type AttestPolicy = {
  allowDevelopment: boolean;
  allowedCategories: ReadonlySet<number>;
  allowNoCategory: boolean;
};

/**
 * Whether the policy accepts an App Attest environment and a validation category (0: none). The attestation
 * at `attest` and the attested key at `mint` are both judged by it.
 */
export function policyAllows(env: AttestEnvironment, category: number, p: AttestPolicy): boolean {
  if (env === "development" && !p.allowDevelopment) return false;
  if (category === 0) return p.allowNoCategory;
  return p.allowedCategories.has(category) || (category === 3 && p.allowDevelopment);
}

/** Apple's invalid validation categories: never accepted, and never configurable. */
export const INVALID_CATEGORIES: ReadonlySet<number> = new Set([0, 7, 8, 9]);

/** The check that failed, as § 6.3 names it. */
export type AttestationStep = "x5c" | "nonce" | "keyId" | "rpIdHash" | "counter" | "aaguid" | "credentialId" | "coseKey" | "category";

export type Attested = {
  appId: string;
  environment: AttestEnvironment;
  /** Apple's validation category, or 0 when the attestation carried none. */
  category: number;
  /** The key's P-256 point, uncompressed. */
  publicKey: Uint8Array;
};

export type AttestationResult =
  | { ok: true; attested: Attested }
  | { ok: false; refusal: "attestation_invalid"; step: AttestationStep }
  | { ok: false; refusal: "app_not_allowed" };

const subtle = () => crypto.subtle;
const encoder = new TextEncoder();

export async function sha256(...parts: Uint8Array[]): Promise<Uint8Array> {
  const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    all.set(p, o);
    o += p.length;
  }
  return new Uint8Array(await subtle().digest("SHA-256", all));
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

const importPoint = (curve: Curve, point: Uint8Array) => subtle().importKey("raw", point, { name: "ECDSA", namedCurve: curve }, false, ["verify"]);

/** Whether `signer` signed `cert`, under the hash its signature algorithm names. */
async function signedBy(cert: Certificate, signer: CryptoKey, signerCurve: Curve): Promise<boolean> {
  const raw = derSignatureToRaw(cert.signature, signerCurve === "P-256" ? 32 : 48);
  if (!raw) return false;
  const hash = cert.signatureAlgorithm === OID_ECDSA_SHA256 ? "SHA-256" : cert.signatureAlgorithm === OID_ECDSA_SHA384 ? "SHA-384" : null;
  if (!hash) return false;
  return subtle().verify({ name: "ECDSA", hash }, signer, raw, cert.tbs);
}

/**
 * The certificate the chain must end at. The Worker uses Apple's root only; the tests make their own anchor to
 * sign attestations the relay can check end to end.
 */
export class TrustAnchor {
  readonly subject: Uint8Array;
  readonly curve: Curve;
  readonly #point: Uint8Array;
  #key: Promise<CryptoKey> | undefined;

  constructor(certificateDer: Uint8Array) {
    const c = parseCertificate(certificateDer);
    this.subject = c.subject;
    this.curve = c.key.curve;
    this.#point = c.key.point;
  }

  key(): Promise<CryptoKey> {
    this.#key ??= importPoint(this.curve, this.#point);
    return this.#key;
  }
}

/** Apple's root, parsed when the Worker starts so the first attestation doesn't pay for it. */
export const APPLE_ROOT = new TrustAnchor(pemToDer(APPLE_APP_ATTEST_ROOT_PEM));

const NONCE_OID = "1.2.840.113635.100.8.2";
const NONCE_PREFIX = Uint8Array.of(0x30, 0x24, 0xa1, 0x22, 0x04, 0x20);
const AAGUID_DEVELOPMENT = encoder.encode("appattestdevelop");
const AAGUID_PRODUCTION = Uint8Array.of(...encoder.encode("appattest"), 0, 0, 0, 0, 0, 0, 0);
const CATEGORY_KEY = "apple_validation_category_01";

export type AttestationInput = {
  attestation: Uint8Array;
  /** SHA-256 of the UTF-8 of the client data string. */
  clientDataHash: Uint8Array;
  /** The 32-byte key ID the app sent. */
  keyId: Uint8Array;
  /** The listed app IDs, each with its SHA-256 (the rpIdHash it would carry). */
  apps: readonly { appId: string; rpIdHash: Uint8Array }[];
  policy: AttestPolicy;
  /** The relay's clock, Unix seconds. */
  now: number;
  anchor: TrustAnchor;
};

/** § 6.3 step 3, in order. The first failure is the answer. */
export async function verifyAttestation(input: AttestationInput): Promise<AttestationResult> {
  const fail = (step: AttestationStep) => ({ ok: false, refusal: "attestation_invalid", step }) as const;

  // 1. x5c: the object's shape, then the chain to the pinned root.
  let authData: Uint8Array;
  let intermediate: Certificate;
  let leaf: Certificate;
  try {
    const obj = decodeCbor(input.attestation);
    if (!(obj instanceof Map) || obj.get("fmt") !== "apple-appattest") return fail("x5c");
    const stmt = obj.get("attStmt");
    const ad = obj.get("authData");
    if (!(stmt instanceof Map) || !(ad instanceof Uint8Array)) return fail("x5c");
    const x5c = stmt.get("x5c");
    if (!Array.isArray(x5c) || x5c.length !== 2 || !x5c.every((c) => c instanceof Uint8Array)) return fail("x5c");
    leaf = parseCertificate(x5c[0] as Uint8Array);
    intermediate = parseCertificate(x5c[1] as Uint8Array);
    authData = ad;
  } catch (e) {
    if (e instanceof CborError || e instanceof X509Error) return fail("x5c");
    throw e;
  }
  const { anchor, now } = input;
  const inDate = (c: Certificate) => c.notBefore <= now && now <= c.notAfter;
  if (!equal(intermediate.issuer, anchor.subject) || !equal(leaf.issuer, intermediate.subject)) return fail("x5c");
  if (!inDate(intermediate) || !inDate(leaf) || !intermediate.isCA || leaf.key.curve !== "P-256") return fail("x5c");
  if (!(await signedBy(intermediate, await anchor.key(), anchor.curve))) return fail("x5c");
  const intermediateKey = await importPoint(intermediate.key.curve, intermediate.key.point);
  if (!(await signedBy(leaf, intermediateKey, intermediate.key.curve))) return fail("x5c");

  // 2. The nonce, in the leaf's extension, read strictly.
  const nonce = await sha256(authData, input.clientDataHash);
  const ext = leaf.extensions.get(NONCE_OID);
  if (!ext || !equal(ext.value, Uint8Array.of(...NONCE_PREFIX, ...nonce))) return fail("nonce");

  // 3. The key ID.
  if (input.keyId.length !== 32 || !equal(await sha256(leaf.key.point), input.keyId)) return fail("keyId");

  // 4. The app: rpIdHash against each listed app ID. An attestation for an app that isn't listed is
  //    `app_not_allowed`; one too short to hold an rpIdHash is this step's failure.
  if (authData.length < 32) return fail("rpIdHash");
  const rpIdHash = authData.subarray(0, 32);
  const app = input.apps.find((a) => equal(a.rpIdHash, rpIdHash));
  if (!app) return { ok: false, refusal: "app_not_allowed" };

  // 5. The counter.
  if (authData.length < 37) return fail("counter");
  if (authData[33] | authData[34] | authData[35] | authData[36]) return fail("counter");

  // 6. The AAGUID, which sets the environment.
  if (authData.length < 53) return fail("aaguid");
  const aaguid = authData.subarray(37, 53);
  const environment: AttestEnvironment | null = equal(aaguid, AAGUID_DEVELOPMENT) ? "development" : equal(aaguid, AAGUID_PRODUCTION) ? "production" : null;
  if (!environment) return fail("aaguid");
  if (environment === "development" && !input.policy.allowDevelopment) return { ok: false, refusal: "app_not_allowed" };

  // 7. The credential ID, then the COSE key.
  if (authData.length < 55) return fail("credentialId");
  const idLength = (authData[53] << 8) | authData[54];
  if (authData.length < 55 + idLength || !equal(authData.subarray(55, 55 + idLength), input.keyId)) return fail("credentialId");
  let afterKey: number;
  try {
    const { value, end } = decodeCborItem(authData, 55 + idLength);
    if (!(value instanceof Map) || !coseKeyIs(value, leaf.key.point)) return fail("coseKey");
    afterKey = end;
  } catch (e) {
    if (e instanceof CborError) return fail("coseKey");
    throw e;
  }

  // 8. The validation category: whatever follows the key is one CBOR item, Apple's extensions map, which
  //    may come without the extension-data flag set.
  let category = 0;
  if (afterKey < authData.length) {
    let found: number | null;
    try {
      found = categoryIn(decodeCbor(authData.subarray(afterKey)));
    } catch (e) {
      if (e instanceof CborError) return fail("category");
      throw e;
    }
    if (found === null) return fail("category");
    category = found;
  }
  if (!policyAllows(environment, category, input.policy)) return { ok: false, refusal: "app_not_allowed" };

  return { ok: true, attested: { appId: app.appId, environment, category, publicKey: leaf.key.point } };
}

/** The COSE key is EC2, P-256 (and ES256 when it names an algorithm), and its point is the leaf's. */
function coseKeyIs(key: CborMap, point: Uint8Array): boolean {
  const x = key.get(-2);
  const y = key.get(-3);
  if (key.get(1) !== 2 || key.get(-1) !== 1) return false;
  if (key.has(3) && key.get(3) !== -7) return false;
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) return false;
  return equal(Uint8Array.of(0x04, ...x, ...y), point);
}

/**
 * The validation category in Apple's extensions map: 0 when the map doesn't carry one, or null when the map or
 * the value is malformed, or the value is one of Apple's invalid ones or past what the layout holds.
 */
function categoryIn(ext: unknown): number | null {
  if (!(ext instanceof Map)) return null;
  if (!ext.has(CATEGORY_KEY)) return 0;
  const v = ext.get(CATEGORY_KEY);
  if (!(v instanceof Uint8Array) || v.length !== 4) return null;
  const n = v[0] | (v[1] << 8) | (v[2] << 16) | (v[3] << 24);
  if (n < 1 || n > 255 || INVALID_CATEGORIES.has(n)) return null;
  return n;
}

/** The check that failed, as § 6.5 names it. */
export type AssertionStep = "signature" | "rpIdHash" | "authenticatorData";

export type AssertionResult = { ok: true; counter: number } | { ok: false; step: AssertionStep };

export type AssertionInput = {
  assertion: Uint8Array;
  /** SHA-256 of the UTF-8 of the client data string. */
  clientDataHash: Uint8Array;
  /** The attested key's P-256 point. */
  publicKey: Uint8Array;
  /** SHA-256 of the attested key's app ID. */
  rpIdHash: Uint8Array;
};

/** § 6.5 step 3, in order. The counter is read and never compared. */
export async function verifyAssertion(input: AssertionInput): Promise<AssertionResult> {
  let signature: Uint8Array;
  let authenticatorData: Uint8Array;
  try {
    const obj = decodeCbor(input.assertion);
    if (!(obj instanceof Map)) return { ok: false, step: "signature" };
    const s = obj.get("signature");
    const a = obj.get("authenticatorData");
    if (!(a instanceof Uint8Array)) return { ok: false, step: "authenticatorData" };
    if (!(s instanceof Uint8Array)) return { ok: false, step: "signature" };
    signature = s;
    authenticatorData = a;
  } catch (e) {
    if (e instanceof CborError) return { ok: false, step: "signature" };
    throw e;
  }
  // 1 and 2: the nonce, then ECDSA P-256 with SHA-256 over it (so the nonce is hashed once more).
  const nonce = await sha256(authenticatorData, input.clientDataHash);
  const raw = derSignatureToRaw(signature, 32);
  if (!raw) return { ok: false, step: "signature" };
  let key: CryptoKey;
  try {
    key = await importPoint("P-256", input.publicKey);
  } catch {
    return { ok: false, step: "signature" };
  }
  if (!(await subtle().verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, nonce))) return { ok: false, step: "signature" };
  // 3. The app.
  if (!equal(authenticatorData.subarray(0, 32), input.rpIdHash)) return { ok: false, step: "rpIdHash" };
  // 4. At least the 37-byte header; Apple's extensions map may follow it.
  if (authenticatorData.length < 37) return { ok: false, step: "authenticatorData" };
  // 5. The counter, read and never compared: there is nowhere to keep the last one.
  const counter = new DataView(authenticatorData.buffer, authenticatorData.byteOffset).getUint32(33);
  return { ok: true, counter };
}
