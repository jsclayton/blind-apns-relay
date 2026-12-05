// Strict base64 for the relay (PROTOCOL.md § 1). Pure code, so it runs the same in the Worker and in Node.
//
// A reader refuses any other alphabet, padding where none belongs, whitespace, and a string that doesn't
// encode back to itself (spare bits set in the last character). Each decoder answers null for a refusal.

const URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const STD_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function encode(bytes: Uint8Array, alphabet: string, pad: boolean): string {
  let out = "";
  let i = 0;
  for (; i + 3 <= bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += alphabet[n >>> 18] + alphabet[(n >>> 12) & 63] + alphabet[(n >>> 6) & 63] + alphabet[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += alphabet[n >>> 18] + alphabet[(n >>> 12) & 63] + (pad ? "==" : "");
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += alphabet[n >>> 18] + alphabet[(n >>> 12) & 63] + alphabet[(n >>> 6) & 63] + (pad ? "=" : "");
  }
  return out;
}

/** Decodes unpadded base64 in `alphabet`, or null. The caller strips and checks any padding first. */
function decode(s: string, alphabet: string): Uint8Array | null {
  if (s.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((s.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < s.length; i++) {
    const v = alphabet.indexOf(s[i]);
    if (v < 0) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >>> bits) & 0xff;
    }
  }
  // The bits left over must be zero, or the string doesn't encode back to itself.
  if ((acc & ((1 << bits) - 1)) !== 0) return null;
  return out;
}

/** base64url with no padding (RFC 4648 § 5). */
export const encodeBase64url = (bytes: Uint8Array): string => encode(bytes, URL_ALPHABET, false);

/** Strict base64url with no padding, or null. */
export function decodeBase64url(s: string): Uint8Array | null {
  return decode(s, URL_ALPHABET);
}

/** Strict standard base64 with its padding (RFC 4648 § 4), or null. The seal settings use it (§ 13). */
export function decodeBase64(s: string): Uint8Array | null {
  if (s.length % 4 !== 0) return null;
  const body = s.replace(/={1,2}$/, "");
  const bytes = decode(body, STD_ALPHABET);
  if (bytes === null || encode(bytes, STD_ALPHABET, true) !== s) return null;
  return bytes;
}
