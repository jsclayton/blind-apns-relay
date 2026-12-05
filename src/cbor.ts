// A strict reader for the small part of CBOR (RFC 8949) that App Attest uses: unsigned and negative
// integers, byte strings, text strings, arrays and maps. Pure code, so it runs the same in the Worker and in
// Node.
//
// It refuses what App Attest never sends: indefinite lengths, tags, floats and simple values, integers past
// 2^53, a duplicate map key, and nesting deeper than 8. It doesn't insist on the shortest form of a length:
// the signatures cover the raw bytes, and a longer length form changes no value, so refusing it would only
// risk refusing a real device. A refusal throws CborError, which the caller turns into its own refusal.

export class CborError extends Error {}

export type CborValue = number | Uint8Array | string | CborValue[] | CborMap;
/** A CBOR map. Its keys are integers or text strings. */
export type CborMap = Map<number | string, CborValue>;

const MAX_DEPTH = 8;
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Reads the one item at `offset`, and the offset just past it. */
export function decodeCborItem(bytes: Uint8Array, offset = 0): { value: CborValue; end: number } {
  const r = { bytes, pos: offset };
  const value = readItem(r, 0);
  return { value, end: r.pos };
}

/** Reads exactly one item that fills `bytes`, with nothing after it. */
export function decodeCbor(bytes: Uint8Array): CborValue {
  const { value, end } = decodeCborItem(bytes);
  if (end !== bytes.length) throw new CborError("bytes after the item");
  return value;
}

type Reader = { bytes: Uint8Array; pos: number };

function byte(r: Reader): number {
  if (r.pos >= r.bytes.length) throw new CborError("truncated");
  return r.bytes[r.pos++];
}

/** The argument of a head whose low five bits are `info`. */
function argument(r: Reader, info: number): number {
  if (info < 24) return info;
  if (info === 24) return byte(r);
  if (info === 25) return (byte(r) << 8) | byte(r);
  if (info === 26) return u32(r);
  if (info === 27) {
    const hi = u32(r);
    const lo = u32(r);
    if (hi > 0x1fffff) throw new CborError("integer past 2^53");
    return hi * 0x100000000 + lo;
  }
  throw new CborError("indefinite length or reserved head");
}

function u32(r: Reader): number {
  return byte(r) * 0x1000000 + ((byte(r) << 16) | (byte(r) << 8) | byte(r));
}

function take(r: Reader, n: number): Uint8Array {
  if (n > r.bytes.length - r.pos) throw new CborError("truncated");
  const out = r.bytes.subarray(r.pos, r.pos + n);
  r.pos += n;
  return out;
}

function readItem(r: Reader, depth: number): CborValue {
  if (depth > MAX_DEPTH) throw new CborError("nested too deep");
  const head = byte(r);
  const major = head >> 5;
  const info = head & 31;
  switch (major) {
    case 0:
      return argument(r, info);
    case 1:
      return -1 - argument(r, info);
    case 2:
      return take(r, argument(r, info)).slice();
    case 3:
      try {
        return strictUtf8.decode(take(r, argument(r, info)));
      } catch (e) {
        if (e instanceof CborError) throw e;
        throw new CborError("text that isn't UTF-8");
      }
    case 4: {
      const n = argument(r, info);
      // Each item is at least one byte, so a count past what is left can't be real.
      if (n > r.bytes.length - r.pos) throw new CborError("truncated");
      const out: CborValue[] = [];
      for (let i = 0; i < n; i++) out.push(readItem(r, depth + 1));
      return out;
    }
    case 5: {
      const n = argument(r, info);
      if (n > (r.bytes.length - r.pos) / 2) throw new CborError("truncated");
      const out: CborMap = new Map();
      for (let i = 0; i < n; i++) {
        const key = readItem(r, depth + 1);
        if (typeof key !== "number" && typeof key !== "string") throw new CborError("a map key that isn't an integer or text");
        if (out.has(key)) throw new CborError("duplicate map key");
        out.set(key, readItem(r, depth + 1));
      }
      return out;
    }
    default:
      throw new CborError("a tag, float or simple value");
  }
}
