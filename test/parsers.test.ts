// The CBOR and DER readers: what they read, and what they refuse.

import assert from "node:assert/strict";
import { test } from "node:test";
import { CborError, decodeCbor, decodeCborItem } from "../src/cbor.ts";
import { derSignatureToRaw, parseCertificate, pemToDer, X509Error } from "../src/x509.ts";
import { APPLE_APP_ATTEST_ROOT_PEM } from "../src/appattest.ts";
import { cbor, concat, int, keyFromLabel, makeCert, seq, tlv } from "./attest-kit.ts";
import { hex, unhex } from "./vectors.ts";

// ---------- CBOR ----------

test("cbor: reads integers, byte and text strings, arrays and maps", () => {
  assert.equal(decodeCbor(unhex("00")), 0);
  assert.equal(decodeCbor(unhex("17")), 23);
  assert.equal(decodeCbor(unhex("1818")), 24);
  assert.equal(decodeCbor(unhex("1903e8")), 1000);
  assert.equal(decodeCbor(unhex("1a000f4240")), 1000000);
  assert.equal(decodeCbor(unhex("1b001fffffffffffff")), Number.MAX_SAFE_INTEGER);
  assert.equal(decodeCbor(unhex("20")), -1);
  assert.equal(decodeCbor(unhex("26")), -7);
  assert.equal(hex(decodeCbor(unhex("4401020304")) as Uint8Array), "01020304");
  assert.equal(decodeCbor(unhex("6449455446")), "IETF");
  assert.deepEqual(decodeCbor(unhex("83010203")), [1, 2, 3]);
  assert.deepEqual(decodeCbor(unhex("a201020304")), new Map([[1, 2], [3, 4]]));
  // A longer form than needed changes no meaning.
  assert.equal(decodeCbor(unhex("1800")), 0);
});

test("cbor: one item and where it ends", () => {
  const bytes = concat(cbor(new Map([[1, 2]])), unhex("ff"));
  assert.deepEqual(decodeCborItem(bytes), { value: new Map([[1, 2]]), end: 3 });
});

test("cbor: refuses what App Attest never sends", () => {
  for (const [label, h] of [
    ["empty", ""],
    ["bytes after the item", "0000"],
    ["truncated integer", "19 01"],
    ["truncated bytes", "44 0102"],
    ["an indefinite byte string", "5f 41 01 ff"],
    ["an indefinite map", "bf 01 02 ff"],
    ["a tag", "c1 00"],
    ["a float", "f9 3c00"],
    ["true", "f5"],
    ["null", "f6"],
    ["a duplicate map key", "a2 01 02 01 03"],
    ["a byte string as a map key", "a1 41 00 01"],
    ["an integer past 2^53", "1b 0020000000000000"],
    ["text that isn't UTF-8", "62 c328"],
    ["an array longer than the bytes", "9a ffffffff"],
    ["nested too deep", "81".repeat(10) + "00"],
  ] as const) {
    assert.throws(() => decodeCbor(unhex(h.replaceAll(" ", ""))), CborError, label);
  }
});

// ---------- DER and X.509 ----------

test("x509: reads Apple's root", () => {
  const c = parseCertificate(pemToDer(APPLE_APP_ATTEST_ROOT_PEM));
  assert.equal(c.key.curve, "P-384");
  assert.equal(c.key.point.length, 97);
  assert.equal(c.isCA, true);
  assert.equal(c.notBefore, Date.parse("2020-03-18T18:32:53Z") / 1000);
  assert.equal(c.notAfter, Date.parse("2045-03-15T00:00:00Z") / 1000);
  assert.deepEqual(c.issuer, c.subject);
});

test("x509: refuses a certificate it can't read strictly", async () => {
  const key = await keyFromLabel("P-256", "blind-relay tests: a parser key");
  const good = await makeCert({ subject: "a", issuer: "a", key, signer: key, hash: "SHA-256", notBefore: 1e9, notAfter: 2e9 });
  assert.doesNotThrow(() => parseCertificate(good));
  const unknownCritical = await makeCert({ subject: "a", issuer: "a", key, signer: key, hash: "SHA-256", notBefore: 1e9, notAfter: 2e9, extensions: [{ oid: "1.2.3.4", critical: true, value: seq() }] });
  const longForm = (() => {
    // The outer length in a longer form than needed.
    const body = good.subarray(good[1] & 0x80 ? 2 + (good[1] & 0x7f) : 2);
    return concat(Uint8Array.of(0x30, 0x83, 0, body.length >> 8, body.length & 0xff), body);
  })();
  for (const [label, der] of [
    ["empty", new Uint8Array()],
    ["bytes after it", concat(good, Uint8Array.of(0))],
    ["truncated", good.subarray(0, good.length - 1)],
    ["a length not in its shortest form", longForm],
    ["an unknown critical extension", unknownCritical],
    ["not a sequence", concat(Uint8Array.of(0x31), good.subarray(1))],
  ] as const) {
    assert.throws(() => parseCertificate(der), X509Error, label);
  }
});

test("x509: a DER ECDSA signature as raw r ‖ s, and only a well-formed one", () => {
  const r = unhex("01".repeat(32));
  const sHigh = unhex("80".repeat(32)); // needs a 0x00 in DER
  assert.equal(hex(derSignatureToRaw(seq(int(r), int(sHigh)), 32)!), hex(concat(r, sHigh)));
  assert.equal(hex(derSignatureToRaw(seq(int(unhex("05")), int(unhex("07"))), 32)!), "00".repeat(31) + "05" + "00".repeat(31) + "07");
  for (const [label, der] of [
    ["a negative r", seq(tlv(0x02, unhex("80")), int(r))],
    ["a padded r", seq(tlv(0x02, unhex("0001")), int(r))],
    ["r wider than the curve", seq(int(unhex("01".repeat(33))), int(r))],
    ["three integers", seq(int(r), int(r), int(r))],
    ["bytes after it", concat(seq(int(r), int(r)), Uint8Array.of(0))],
    ["an empty integer", seq(tlv(0x02), int(r))],
  ] as const) {
    assert.equal(derSignatureToRaw(der, 32), null, label);
  }
});
