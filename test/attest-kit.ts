// A stand-in for Apple, for the tests only: it makes App Attest attestations and assertions under a test root
// of its own, so the relay's routes can be run end to end, and each check refused on its own.
//
// Every key is derived from a label, as in docs/protocol/gen/: the private scalar is the first bytes of a hash
// of the label. Nothing here is a real key.

import { createECDH, createHash } from "node:crypto";
import { TrustAnchor } from "../src/appattest.ts";

const subtle = crypto.subtle;
const enc = new TextEncoder();

export const utf8 = (s: string) => enc.encode(s);
export const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
};
export const sha256 = (...parts: Uint8Array[]) => new Uint8Array(createHash("sha256").update(concat(...parts)).digest());

// ---------- keys ----------

export type Curve = "P-256" | "P-384";
export type KeyPair = { curve: Curve; point: Uint8Array; privateKey: CryptoKey };

const b64u = (b: Uint8Array) => Buffer.from(b).toString("base64url");

// Test keys only: made from a label for these tests and never used anywhere real.
/** A key pair whose scalar is derived from `label`: SHA-256 for P-256, SHA-384 for P-384. */
export async function keyFromLabel(curve: Curve, label: string): Promise<KeyPair> {
  const size = curve === "P-256" ? 32 : 48;
  const d = new Uint8Array(createHash(curve === "P-256" ? "sha256" : "sha384").update(label).digest());
  const ecdh = createECDH(curve === "P-256" ? "prime256v1" : "secp384r1");
  ecdh.setPrivateKey(d);
  const point = new Uint8Array(ecdh.getPublicKey());
  const jwk = { kty: "EC", crv: curve, d: b64u(d), x: b64u(point.subarray(1, 1 + size)), y: b64u(point.subarray(1 + size)) };
  const privateKey = await subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: curve }, false, ["sign"]);
  return { curve, point, privateKey };
}

// Test keys only: the scalar comes from the test vectors, and is never used anywhere real.
/** The private key of a scalar given in hex, as the vectors' stand-in App Attest key is. */
export async function p256FromScalar(scalar: Uint8Array): Promise<KeyPair> {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(scalar);
  const point = new Uint8Array(ecdh.getPublicKey());
  const jwk = { kty: "EC", crv: "P-256", d: b64u(scalar), x: b64u(point.subarray(1, 33)), y: b64u(point.subarray(33)) };
  return { curve: "P-256", point, privateKey: await subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]) };
}

// ---------- DER ----------

function len(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  if (n < 0x100) return Uint8Array.of(0x81, n);
  if (n < 0x10000) return Uint8Array.of(0x82, n >> 8, n & 0xff);
  return Uint8Array.of(0x83, n >> 16, (n >> 8) & 0xff, n & 0xff);
}
export const tlv = (tag: number, ...content: Uint8Array[]) => {
  const c = concat(...content);
  return concat(Uint8Array.of(tag), len(c.length), c);
};
export const seq = (...items: Uint8Array[]) => tlv(0x30, ...items);
const set = (...items: Uint8Array[]) => tlv(0x31, ...items);
const explicit = (n: number, ...items: Uint8Array[]) => tlv(0xa0 + n, ...items);
const octets = (b: Uint8Array) => tlv(0x04, b);
const bits = (b: Uint8Array) => tlv(0x03, Uint8Array.of(0), b);
const bool = (v: boolean) => tlv(0x01, Uint8Array.of(v ? 0xff : 0));
const utf8String = (s: string) => tlv(0x0c, utf8(s));

/** A positive INTEGER in its shortest form. */
export function int(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  let v = b.subarray(i);
  if (v[0] & 0x80) v = concat(Uint8Array.of(0), v);
  return tlv(0x02, v);
}

export function oid(dotted: string): Uint8Array {
  const [a, b, ...rest] = dotted.split(".").map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = Math.floor(n / 128); v > 0; v = Math.floor(v / 128)) chunk.unshift((v & 0x7f) | 0x80);
    out.push(...chunk);
  }
  return tlv(0x06, Uint8Array.from(out));
}

function time(seconds: number): Uint8Array {
  const s = new Date(seconds * 1000).toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const year = Number(s.slice(0, 4));
  return year < 2050 ? tlv(0x17, utf8(s.slice(2) + "Z")) : tlv(0x18, utf8(s + "Z"));
}

/** WebCrypto's raw `r ‖ s` as a DER `ECDSA-Sig-Value`. */
export function rawToDer(raw: Uint8Array): Uint8Array {
  const h = raw.length / 2;
  return seq(int(raw.subarray(0, h)), int(raw.subarray(h)));
}

export async function sign(key: KeyPair, hash: "SHA-256" | "SHA-384", data: Uint8Array): Promise<Uint8Array> {
  return rawToDer(new Uint8Array(await subtle.sign({ name: "ECDSA", hash }, key.privateKey, data)));
}

const OIDS = {
  ecPublicKey: "1.2.840.10045.2.1",
  "P-256": "1.2.840.10045.3.1.7",
  "P-384": "1.3.132.0.34",
  "SHA-256": "1.2.840.10045.4.3.2",
  "SHA-384": "1.2.840.10045.4.3.3",
  commonName: "2.5.4.3",
  basicConstraints: "2.5.29.19",
  keyUsage: "2.5.29.15",
  nonce: "1.2.840.113635.100.8.2",
};

export const name = (cn: string) => seq(set(seq(oid(OIDS.commonName), utf8String(cn))));

export type Ext = { oid: string; critical?: boolean; value: Uint8Array };

export type CertSpec = {
  subject: string;
  issuer: string;
  key: KeyPair;
  signer: KeyPair;
  hash: "SHA-256" | "SHA-384";
  notBefore: number;
  notAfter: number;
  ca?: boolean;
  extensions?: Ext[];
};

export async function makeCert(c: CertSpec): Promise<Uint8Array> {
  const alg = seq(oid(OIDS[c.hash]));
  const exts: Ext[] = [
    { oid: OIDS.basicConstraints, critical: true, value: c.ca ? seq(bool(true)) : seq() },
    { oid: OIDS.keyUsage, critical: true, value: tlv(0x03, Uint8Array.of(c.ca ? 1 : 7, c.ca ? 0x06 : 0x80)) },
    ...(c.extensions ?? []),
  ];
  const tbs = seq(
    explicit(0, int(Uint8Array.of(2))),
    int(sha256(utf8(`serial ${c.subject}`)).subarray(0, 8)),
    alg,
    name(c.issuer),
    seq(time(c.notBefore), time(c.notAfter)),
    name(c.subject),
    seq(seq(oid(OIDS.ecPublicKey), oid(OIDS[c.key.curve])), bits(c.key.point)),
    explicit(3, seq(...exts.map((e) => seq(oid(e.oid), ...(e.critical ? [bool(true)] : []), octets(e.value))))),
  );
  return seq(tbs, alg, bits(await sign(c.signer, c.hash, tbs)));
}

// ---------- CBOR ----------

export type Cbor = number | Uint8Array | string | Cbor[] | Map<number | string, Cbor>;

function head(major: number, n: number): Uint8Array {
  if (n < 24) return Uint8Array.of((major << 5) | n);
  if (n < 0x100) return Uint8Array.of((major << 5) | 24, n);
  if (n < 0x10000) return Uint8Array.of((major << 5) | 25, n >> 8, n & 0xff);
  return Uint8Array.of((major << 5) | 26, n >>> 24, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
}

export function cbor(v: Cbor): Uint8Array {
  if (typeof v === "number") return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  if (typeof v === "string") return concat(head(3, utf8(v).length), utf8(v));
  if (Array.isArray(v)) return concat(head(4, v.length), ...v.map(cbor));
  return concat(head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)]));
}

// ---------- the stand-in for Apple ----------

export type Authority = {
  root: KeyPair;
  rootDer: Uint8Array;
  anchor: TrustAnchor;
  intermediate: KeyPair;
  intermediateDer: Uint8Array;
};

const DAY = 86400;

/** A test root (P-384, as Apple's) and an intermediate CA under it, both valid around `now`. */
export async function makeAuthority(
  now: number,
  label = "blind-relay tests: App Attest root",
  o: { intermediateIsCA?: boolean; intermediateIssuer?: string; intermediateNotBefore?: number; intermediateNotAfter?: number } = {},
): Promise<Authority> {
  const root = await keyFromLabel("P-384", label);
  const intermediate = await keyFromLabel("P-384", `${label}, intermediate`);
  const rootDer = await makeCert({ subject: "Test App Attestation Root CA", issuer: "Test App Attestation Root CA", key: root, signer: root, hash: "SHA-384", notBefore: now - 365 * DAY, notAfter: now + 3650 * DAY, ca: true });
  const intermediateDer = await makeCert({ subject: "Test App Attestation CA 1", issuer: o.intermediateIssuer ?? "Test App Attestation Root CA", key: intermediate, signer: root, hash: "SHA-384", notBefore: o.intermediateNotBefore ?? now - 365 * DAY, notAfter: o.intermediateNotAfter ?? now + 1825 * DAY, ca: o.intermediateIsCA ?? true });
  return { root, rootDer, anchor: new TrustAnchor(rootDer), intermediate, intermediateDer };
}

export const AAGUID = {
  production: concat(utf8("appattest"), new Uint8Array(7)),
  development: utf8("appattestdevelop"),
};

/** Apple's extensions map, with a validation category as a little-endian u32. */
export const extensionsMap = (category: number) =>
  new Map<string, Cbor>([
    ["apple_bundle_version_01", "1"],
    ["apple_validation_category_01", Uint8Array.of(category & 0xff, (category >> 8) & 0xff, (category >> 16) & 0xff, (category >>> 24) & 0xff)],
  ]);

export type AttestationSpec = {
  authority: Authority;
  /** The App Attest key. */
  key: KeyPair;
  clientDataHash: Uint8Array;
  appId: string;
  now: number;
  environment?: "development" | "production";
  /** A category for the extensions map; null for none. Default 4, the App Store. */
  category?: number | null;
  // Knobs for the refusals, each breaking one check:
  aaguid?: Uint8Array;
  counter?: number;
  credentialId?: Uint8Array;
  cosePoint?: Uint8Array;
  /** The COSE key's algorithm; -7 (ES256) by default. */
  coseAlg?: number;
  /** The COSE key's curve; 1 (P-256) by default. */
  coseCrv?: number;
  /** Raw bytes after the COSE key, in place of the extensions map. */
  afterKey?: Uint8Array;
  /** authData exactly, in place of the one built from the fields above. */
  authData?: Uint8Array;
  nonce?: Uint8Array;
  leafNotBefore?: number;
  leafNotAfter?: number;
  /** The issuer the leaf names, in place of the intermediate's subject. The intermediate still signs it. */
  leafIssuer?: string;
  leafKeyCurve?: Curve;
  /** The certificates in x5c, in place of `[leaf, intermediate]`. */
  x5c?: (leaf: Uint8Array, intermediate: Uint8Array) => Uint8Array[];
  fmt?: string;
};

export function buildAuthData(s: Pick<AttestationSpec, "key" | "appId" | "environment" | "category" | "aaguid" | "counter" | "credentialId" | "cosePoint" | "coseAlg" | "coseCrv" | "afterKey">): Uint8Array {
  const keyId = sha256(s.key.point);
  const point = s.cosePoint ?? s.key.point;
  const cose = cbor(new Map<number, Cbor>([[1, 2], [3, s.coseAlg ?? -7], [-1, s.coseCrv ?? 1], [-2, point.slice(1, 33)], [-3, point.slice(33, 65)]]));
  const counter = new Uint8Array(4);
  new DataView(counter.buffer).setUint32(0, s.counter ?? 0);
  const credentialId = s.credentialId ?? keyId;
  const category = s.category === undefined ? 4 : s.category;
  const after = s.afterKey ?? (category === null ? new Uint8Array() : cbor(extensionsMap(category)));
  return concat(
    sha256(utf8(s.appId)),
    Uint8Array.of(0x40),
    counter,
    s.aaguid ?? AAGUID[s.environment ?? "production"],
    Uint8Array.of(credentialId.length >> 8, credentialId.length & 0xff),
    credentialId,
    cose,
    after,
  );
}

/** An attestation object as App Attest returns it, and the key ID the app would send. */
export async function makeAttestation(s: AttestationSpec): Promise<{ attestation: Uint8Array; keyId: Uint8Array }> {
  const authData = s.authData ?? buildAuthData(s);
  const nonce = s.nonce ?? sha256(authData, s.clientDataHash);
  const leafKey = s.leafKeyCurve === "P-384" ? await keyFromLabel("P-384", "blind-relay tests: a P-384 leaf") : s.key;
  const leaf = await makeCert({
    subject: "leaf",
    issuer: s.leafIssuer ?? "Test App Attestation CA 1",
    key: leafKey,
    signer: s.authority.intermediate,
    hash: "SHA-256",
    notBefore: s.leafNotBefore ?? s.now - 3 * DAY,
    notAfter: s.leafNotAfter ?? s.now + DAY,
    extensions: [{ oid: OIDS.nonce, value: seq(explicit(1, octets(nonce))) }],
  });
  const x5c = s.x5c ? s.x5c(leaf, s.authority.intermediateDer) : [leaf, s.authority.intermediateDer];
  const attestation = cbor(
    new Map<string, Cbor>([
      ["fmt", s.fmt ?? "apple-appattest"],
      ["attStmt", new Map<string, Cbor>([["x5c", x5c], ["receipt", utf8("a receipt the relay never reads")]])],
      ["authData", authData],
    ]),
  );
  return { attestation, keyId: sha256(s.key.point) };
}

export type AssertionSpec = {
  key: KeyPair;
  clientDataHash: Uint8Array;
  appId: string;
  counter?: number;
  /** Bytes after the 37-byte header: iOS 27 sends Apple's extensions map there. */
  extra?: Uint8Array;
  /** authenticatorData exactly, in place of the one built above. */
  authenticatorData?: Uint8Array;
};

/** An assertion as App Attest's generateAssertion returns it. */
export async function makeAssertion(s: AssertionSpec): Promise<Uint8Array> {
  const counter = new Uint8Array(4);
  new DataView(counter.buffer).setUint32(0, s.counter ?? 1);
  const authenticatorData = s.authenticatorData ?? concat(sha256(utf8(s.appId)), Uint8Array.of(0x40), counter, s.extra ?? new Uint8Array());
  const nonce = sha256(authenticatorData, s.clientDataHash);
  const signature = await sign(s.key, "SHA-256", nonce);
  return cbor(new Map<string, Cbor>([["signature", signature], ["authenticatorData", authenticatorData]]));
}
