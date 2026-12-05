// A strict DER reader, and the parts of an X.509 certificate (RFC 5280) that App Attest's chain needs. Pure
// code, so it runs the same in the Worker and in Node.
//
// It reads definite lengths in their shortest form, low tag numbers only, and nothing after the outer item.
// Every field the relay uses is read from the signed `tbsCertificate` bytes, so a value that a signature
// covers is the value the relay acts on. A refusal throws X509Error.

export class X509Error extends Error {}

type Tlv = { tag: number; start: number; contentStart: number; end: number };

/** One DER item at `pos`, inside `bytes` up to `limit`. */
function readTlv(bytes: Uint8Array, pos: number, limit = bytes.length): Tlv {
  if (pos + 2 > limit) throw new X509Error("truncated");
  const tag = bytes[pos];
  if ((tag & 0x1f) === 0x1f) throw new X509Error("a high tag number");
  let len = bytes[pos + 1];
  let p = pos + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 3) throw new X509Error("an indefinite or oversized length");
    if (p + n > limit) throw new X509Error("truncated");
    if (bytes[p] === 0) throw new X509Error("a length not in its shortest form");
    len = 0;
    for (let i = 0; i < n; i++) len = (len << 8) | bytes[p + i];
    if (len < 0x80) throw new X509Error("a length not in its shortest form");
    p += n;
  }
  if (p + len > limit) throw new X509Error("truncated");
  return { tag, start: pos, contentStart: p, end: p + len };
}

/** The items inside a constructed item, in order. */
function children(bytes: Uint8Array, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  for (let p = parent.contentStart; p < parent.end; ) {
    const t = readTlv(bytes, p, parent.end);
    out.push(t);
    p = t.end;
  }
  return out;
}

function expect(t: Tlv | undefined, tag: number, what: string): Tlv {
  if (!t || t.tag !== tag) throw new X509Error(`expected ${what}`);
  return t;
}

const SEQUENCE = 0x30;
const INTEGER = 0x02;
const BIT_STRING = 0x03;
const OCTET_STRING = 0x04;
const OID = 0x06;
const BOOLEAN = 0x01;
const UTC_TIME = 0x17;
const GENERALIZED_TIME = 0x18;

/** An OBJECT IDENTIFIER's content as dotted text. */
function oidText(bytes: Uint8Array, t: Tlv): string {
  const c = bytes.subarray(t.contentStart, t.end);
  if (c.length === 0 || c[c.length - 1] & 0x80) throw new X509Error("a bad OID");
  const arcs: number[] = [];
  let v = 0;
  for (let i = 0; i < c.length; i++) {
    if (v === 0 && c[i] === 0x80) throw new X509Error("a bad OID");
    v = v * 128 + (c[i] & 0x7f);
    if (v > Number.MAX_SAFE_INTEGER) throw new X509Error("a bad OID");
    if (!(c[i] & 0x80)) {
      arcs.push(v);
      v = 0;
    }
  }
  const first = arcs[0] < 40 ? 0 : arcs[0] < 80 ? 1 : 2;
  return [first, arcs[0] - first * 40, ...arcs.slice(1)].join(".");
}

/** A BIT STRING's content with no unused bits, as bytes. */
function bitStringBytes(bytes: Uint8Array, t: Tlv): Uint8Array {
  if (t.end - t.contentStart < 1 || bytes[t.contentStart] !== 0) throw new X509Error("a bit string with unused bits");
  return bytes.slice(t.contentStart + 1, t.end);
}

const digits = (s: string, from: number, n: number) => {
  const part = s.slice(from, from + n);
  if (!/^[0-9]+$/.test(part)) throw new X509Error("a bad time");
  return Number(part);
};

/** UTCTime or GeneralizedTime, in RFC 5280's form (`Z`, whole seconds), as Unix seconds. */
function timeSeconds(bytes: Uint8Array, t: Tlv): number {
  const s = String.fromCharCode(...bytes.subarray(t.contentStart, t.end));
  let year: number;
  let rest: number;
  if (t.tag === UTC_TIME) {
    if (s.length !== 13 || s[12] !== "Z") throw new X509Error("a bad time");
    const yy = digits(s, 0, 2);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    rest = 2;
  } else if (t.tag === GENERALIZED_TIME) {
    if (s.length !== 15 || s[14] !== "Z") throw new X509Error("a bad time");
    year = digits(s, 0, 4);
    rest = 4;
  } else {
    throw new X509Error("expected a time");
  }
  const [mo, d, h, mi, se] = [0, 2, 4, 6, 8].map((o) => digits(s, rest + o, 2));
  const ms = Date.UTC(year, mo - 1, d, h, mi, se);
  const back = new Date(ms);
  if (back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d || h > 23 || mi > 59 || se > 59) throw new X509Error("a bad time");
  return ms / 1000;
}

export const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
export const OID_P256 = "1.2.840.10045.3.1.7";
export const OID_P384 = "1.3.132.0.34";
export const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
export const OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_KEY_USAGE = "2.5.29.15";

export type Curve = "P-256" | "P-384";

export type Extension = { critical: boolean; value: Uint8Array };

export type Certificate = {
  /** The DER of `tbsCertificate`: what the issuer signed. */
  tbs: Uint8Array;
  /** The signature algorithm's OID, from `tbsCertificate` (and equal to the outer one). */
  signatureAlgorithm: string;
  /** The DER `ECDSA-Sig-Value`. */
  signature: Uint8Array;
  /** The DER of the issuer's and the subject's names, compared byte for byte. */
  issuer: Uint8Array;
  subject: Uint8Array;
  notBefore: number;
  notAfter: number;
  /** The subject's EC key: its curve and its uncompressed point. */
  key: { curve: Curve; point: Uint8Array };
  /** By OID. */
  extensions: ReadonlyMap<string, Extension>;
  /** True when basicConstraints says `cA`. */
  isCA: boolean;
};

/** An AlgorithmIdentifier's OID, with absent or NULL parameters (an ECDSA signature algorithm's form). */
function algorithmOid(bytes: Uint8Array, t: Tlv): string {
  const parts = children(bytes, expect(t, SEQUENCE, "an algorithm"));
  const oid = oidText(bytes, expect(parts[0], OID, "an algorithm OID"));
  if (parts.length > 2 || (parts.length === 2 && !(parts[1].tag === 0x05 && parts[1].end === parts[1].contentStart))) {
    throw new X509Error("unexpected algorithm parameters");
  }
  return oid;
}

function ecKey(bytes: Uint8Array, t: Tlv): { curve: Curve; point: Uint8Array } {
  const [alg, bits, ...extra] = children(bytes, expect(t, SEQUENCE, "a public key"));
  if (extra.length) throw new X509Error("a public key with extra fields");
  const [algOid, params, ...more] = children(bytes, expect(alg, SEQUENCE, "a key algorithm"));
  if (more.length || oidText(bytes, expect(algOid, OID, "a key algorithm OID")) !== OID_EC_PUBLIC_KEY) throw new X509Error("not an EC key");
  const curveOid = oidText(bytes, expect(params, OID, "a named curve"));
  const curve: Curve | null = curveOid === OID_P256 ? "P-256" : curveOid === OID_P384 ? "P-384" : null;
  if (!curve) throw new X509Error("an unknown curve");
  const point = bitStringBytes(bytes, expect(bits, BIT_STRING, "a key"));
  const size = curve === "P-256" ? 32 : 48;
  if (point.length !== 1 + 2 * size || point[0] !== 0x04) throw new X509Error("not an uncompressed point");
  return { curve, point };
}

/** Parses one DER certificate, strictly. Only v3 certificates with an EC key and an ECDSA signature. */
export function parseCertificate(der: Uint8Array): Certificate {
  const outer = readTlv(der, 0);
  if (outer.tag !== SEQUENCE || outer.end !== der.length) throw new X509Error("not one certificate");
  const [tbsT, sigAlgT, sigT, ...extra] = children(der, outer);
  if (extra.length) throw new X509Error("a certificate with extra fields");
  expect(tbsT, SEQUENCE, "tbsCertificate");
  const outerAlg = algorithmOid(der, sigAlgT);
  const signature = bitStringBytes(der, expect(sigT, BIT_STRING, "a signature"));

  const f = children(der, tbsT);
  let i = 0;
  // version [0] EXPLICIT INTEGER 2 (v3)
  const v = expect(f[i++], 0xa0, "a v3 version");
  const vi = children(der, v);
  if (vi.length !== 1 || vi[0].tag !== INTEGER || vi[0].end - vi[0].contentStart !== 1 || der[vi[0].contentStart] !== 2) throw new X509Error("not a v3 certificate");
  expect(f[i++], INTEGER, "a serial number");
  const tbsAlg = algorithmOid(der, f[i++]);
  if (tbsAlg !== outerAlg) throw new X509Error("two signature algorithms");
  if (tbsAlg !== OID_ECDSA_SHA256 && tbsAlg !== OID_ECDSA_SHA384) throw new X509Error("not an ECDSA signature");
  const issuerT = expect(f[i++], SEQUENCE, "an issuer");
  const validity = children(der, expect(f[i++], SEQUENCE, "a validity"));
  if (validity.length !== 2) throw new X509Error("a bad validity");
  const subjectT = expect(f[i++], SEQUENCE, "a subject");
  const key = ecKey(der, f[i++]);
  // issuerUniqueID [1] and subjectUniqueID [2] are not allowed here; extensions [3] are required.
  const extsT = expect(f[i++], 0xa3, "extensions");
  if (i !== f.length) throw new X509Error("unexpected fields");

  const extensions = new Map<string, Extension>();
  const extList = children(der, extsT);
  if (extList.length !== 1) throw new X509Error("bad extensions");
  for (const e of children(der, expect(extList[0], SEQUENCE, "extensions"))) {
    const parts = children(der, expect(e, SEQUENCE, "an extension"));
    const oid = oidText(der, expect(parts[0], OID, "an extension OID"));
    let critical = false;
    let k = 1;
    if (parts[k]?.tag === BOOLEAN) {
      if (parts[k].end - parts[k].contentStart !== 1 || der[parts[k].contentStart] !== 0xff) throw new X509Error("a bad critical flag");
      critical = true;
      k++;
    }
    const value = expect(parts[k++], OCTET_STRING, "an extension value");
    if (k !== parts.length) throw new X509Error("a bad extension");
    if (extensions.has(oid)) throw new X509Error("a repeated extension");
    extensions.set(oid, { critical, value: der.slice(value.contentStart, value.end) });
  }

  // RFC 5280 § 4.2: a critical extension this reader doesn't know refuses the certificate.
  for (const [oid, e] of extensions) {
    if (e.critical && oid !== OID_BASIC_CONSTRAINTS && oid !== OID_KEY_USAGE) throw new X509Error("an unknown critical extension");
  }

  let isCA = false;
  const bc = extensions.get(OID_BASIC_CONSTRAINTS);
  if (bc) {
    const seq = readTlv(bc.value, 0);
    if (seq.tag !== SEQUENCE || seq.end !== bc.value.length) throw new X509Error("bad basic constraints");
    const first = children(bc.value, seq)[0];
    if (first?.tag === BOOLEAN) {
      if (first.end - first.contentStart !== 1) throw new X509Error("bad basic constraints");
      isCA = bc.value[first.contentStart] === 0xff;
    }
  }

  return {
    tbs: der.slice(tbsT.start, tbsT.end),
    signatureAlgorithm: tbsAlg,
    signature,
    issuer: der.slice(issuerT.start, issuerT.end),
    subject: der.slice(subjectT.start, subjectT.end),
    notBefore: timeSeconds(der, validity[0]),
    notAfter: timeSeconds(der, validity[1]),
    key,
    extensions,
    isCA,
  };
}

/**
 * A DER `ECDSA-Sig-Value` as the fixed-width `r ‖ s` WebCrypto verifies, or null when it isn't one: two
 * positive INTEGERs in their shortest form, each no wider than the curve.
 */
export function derSignatureToRaw(sig: Uint8Array, size: number): Uint8Array | null {
  try {
    const seq = readTlv(sig, 0);
    if (seq.tag !== SEQUENCE || seq.end !== sig.length) return null;
    const ints = children(sig, seq);
    if (ints.length !== 2) return null;
    const out = new Uint8Array(2 * size);
    for (let n = 0; n < 2; n++) {
      const t = ints[n];
      if (t.tag !== INTEGER) return null;
      let v = sig.subarray(t.contentStart, t.end);
      if (v.length === 0 || v[0] & 0x80) return null;
      if (v.length > 1 && v[0] === 0 && !(v[1] & 0x80)) return null;
      if (v[0] === 0 && v.length > 1) v = v.subarray(1);
      if (v.length > size) return null;
      out.set(v, n * size + size - v.length);
    }
    return out;
  } catch {
    return null;
  }
}

/** The body of a PEM block (one certificate), as DER. */
export function pemToDer(pem: string): Uint8Array {
  const m = /^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)\n-----END CERTIFICATE-----\n?$/.exec(pem);
  if (!m) throw new X509Error("not a PEM certificate");
  const bin = atob(m[1].replaceAll("\n", ""));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
