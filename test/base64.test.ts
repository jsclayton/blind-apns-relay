import assert from "node:assert/strict";
import { test } from "node:test";
import { decodeBase64, decodeBase64url, encodeBase64url } from "../src/base64.ts";
import { hex, toB64, toB64url } from "./vectors.ts";

// PROTOCOL.md § 1: base64url with no padding. A reader refuses any other alphabet, padding, or a string that
// doesn't encode back to itself.

test("base64url round-trips every length, and matches Node's encoder", () => {
  for (let n = 0; n <= 70; n++) {
    const bytes = new Uint8Array(n).map((_, i) => (i * 151 + n * 7) & 0xff);
    const s = encodeBase64url(bytes);
    assert.equal(s, toB64url(bytes));
    assert.equal(hex(decodeBase64url(s)!), hex(bytes));
  }
});

test("base64url refuses another alphabet, padding, whitespace and a string that doesn't encode back", () => {
  for (const s of [
    "not+base64/url==", // the vector's case
    "AQ==", // padding
    "AQ=",
    "ab+c", // the standard alphabet
    "ab/c",
    "AQ\n", // whitespace
    " AQ",
    "A", // a length that no bytes encode to
    "AQIDB",
    "AR", // the last character's spare bits are set: decodes to 01, which encodes back as "AQ"
    "AQJ",
  ]) {
    assert.equal(decodeBase64url(s), null, JSON.stringify(s));
  }
  assert.equal(decodeBase64url("")?.length, 0);
});

test("base64 (the seal settings) round-trips with padding, and refuses what isn't canonical", () => {
  for (let n = 1; n <= 40; n++) {
    const bytes = new Uint8Array(n).map((_, i) => (i * 97 + n) & 0xff);
    assert.equal(hex(decodeBase64(toB64(bytes))!), hex(bytes));
  }
  for (const s of ["AQ", "AQ=", "AQ-_", "AR==", "AQ==\n", "AQ== ", "A===", "=AQ="]) {
    assert.equal(decodeBase64(s), null, JSON.stringify(s));
  }
});
