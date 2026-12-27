import assert from "node:assert/strict";
import { test } from "node:test";
import { deriveSealKeyBytes, openSeal, type Purpose, readSealConfig, seal, sealAad, SealKeyUnavailable, SealRing, sealWithIv } from "../src/seal.ts";
import { hex, loadVector, toB64, toB64url, unhex } from "./vectors.ts";

type SealVectors = {
  ring: { current: number; previous: number };
  keys: Record<string, { secretHex: string; aes256KeyHexByPurpose: Record<Purpose, string> }>;
  example: { purpose: Purpose; keyId: number; plaintextHex: string; ivHex: string; aadHex: string; sealedHex: string; sealedB64url: string };
  configCases: { cases: { name: string; SEAL_KEY_CURRENT: string | null; SEAL_KEY_PREVIOUS: string | null; expect: "ok" | "unavailable" }[] };
};

const v = loadVector<SealVectors>("seal.json");
const secret1 = unhex(v.keys.keyId1.secretHex);
const secret2 = unhex(v.keys.keyId2.secretHex);
const secret3 = new Uint8Array(32).fill(0x33);
const ringOf = (current: [number, Uint8Array], previous?: [number, Uint8Array]) => {
  const ring = SealRing.create({ keyId: current[0], secret: current[1] }, previous ? { keyId: previous[0], secret: previous[1] } : null);
  assert.ok(ring, "a valid ring");
  return ring;
};
const env = (current: string | null | undefined, previous?: string | null) => ({
  ...(current == null ? {} : { SEAL_KEY_CURRENT: current }),
  ...(previous == null ? {} : { SEAL_KEY_PREVIOUS: previous }),
});

// ---------- the vectors ----------

test("seal.json: each secret derives the vector's AES key for each purpose", async () => {
  for (const k of Object.values(v.keys)) {
    for (const [purpose, keyHex] of Object.entries(k.aes256KeyHexByPurpose) as [Purpose, string][]) {
      assert.equal(hex(await deriveSealKeyBytes(unhex(k.secretHex), purpose)), keyHex, purpose);
    }
  }
});

test("seal.json: the example's AAD, and its sealed bytes byte for byte", async () => {
  const e = v.example;
  assert.equal(e.keyId, v.ring.current);
  assert.equal(hex(sealAad(e.purpose, e.keyId)), e.aadHex);
  const ring = ringOf([2, secret2], [1, secret1]);
  const sealed = await sealWithIv(ring, e.purpose, unhex(e.plaintextHex), unhex(e.ivHex));
  assert.equal(hex(sealed), e.sealedHex);
  assert.equal(toB64url(sealed), e.sealedB64url);
});

test("seal.json: the example opens to its plaintext under key ID 2", async () => {
  const opened = await openSeal(ringOf([2, secret2], [1, secret1]), "handle", unhex(v.example.sealedHex));
  assert.deepEqual(opened.ok && { keyId: opened.keyId, plaintext: hex(opened.plaintext) }, { keyId: 2, plaintext: v.example.plaintextHex });
});

test("seal.json: every configCase", () => {
  assert.ok(v.configCases.cases.length >= 8);
  for (const c of v.configCases.cases) {
    const ring = readSealConfig(env(c.SEAL_KEY_CURRENT, c.SEAL_KEY_PREVIOUS));
    assert.equal(ring === null ? "unavailable" : "ok", c.expect, c.name);
  }
});

// ---------- the rotation (§ 2.1) ----------

test("the rotation's middle state holds one key: it seals and opens under the current key ID", async () => {
  const setting = `2:${toB64(secret2)}`;
  const ring = readSealConfig(env(setting, setting));
  assert.ok(ring);
  assert.deepEqual(ring.keyIds, [2]);
  assert.equal(ring.currentKeyId, 2);
  const opened = await openSeal(ring, "handle", unhex(v.example.sealedHex));
  assert.equal(opened.ok && hex(opened.plaintext), v.example.plaintextHex);
  assert.deepEqual([...(await seal(ring, "handle", new Uint8Array([1]))).subarray(0, 2)], [1, 2]);
});

test("after a rotation the new current seals, and the previous only opens", async () => {
  const ring = readSealConfig(env(`3:${toB64(secret3)}`, `2:${toB64(secret2)}`));
  assert.ok(ring);
  assert.equal(ring.currentKeyId, 3);
  assert.deepEqual(ring.keyIds, [2, 3]);
  const opened = await openSeal(ring, "handle", unhex(v.example.sealedHex));
  assert.equal(opened.ok && opened.keyId, 2);
  const fresh = await seal(ring, "handle", new Uint8Array([7]));
  assert.equal(fresh[1], 3);
  const reopened = await openSeal(ring, "handle", fresh);
  assert.equal(reopened.ok && reopened.keyId, 3);
});

// ---------- § 13's check, beyond the vectors ----------

test("§ 13 refuses every malformed seal setting", () => {
  const good = toB64(secret2);
  const ok = `2:${good}`;
  for (const [name, current, previous] of [
    ["key ID 256", `256:${good}`, null],
    ["key ID with a leading zero", `02:${good}`, null],
    ["a negative key ID", `-2:${good}`, null],
    ["a key ID with a space", ` 2:${good}`, null],
    ["a key ID that isn't a number", `x:${good}`, null],
    ["no key ID", `:${good}`, null],
    ["no colon", good, null],
    ["two colons", `2:${good}:`, null],
    ["an empty secret", "2:", null],
    ["a secret in base64url", `2:${toB64url(secret2)}`, null],
    ["a secret without its padding", `2:${good.replace(/=+$/, "")}`, null],
    ["a trailing newline", `${ok}\n`, null],
    ["an empty current setting", "", null],
    ["previous: key ID 0", ok, `0:${toB64(secret1)}`],
    ["previous: a secret under 32 bytes", ok, `1:${toB64(secret1.subarray(0, 31))}`],
    ["previous: malformed", ok, "1:not base64"],
    ["previous: empty", ok, ""],
  ] as [string, string, string | null][]) {
    assert.equal(readSealConfig(env(current, previous)), null, name);
  }
});

test("§ 13 accepts a secret longer than 32 bytes, and key IDs 1 and 255", () => {
  assert.ok(readSealConfig(env(`255:${toB64(new Uint8Array(64).fill(9))}`)));
  assert.ok(readSealConfig(env(`1:${toB64(secret1)}`, `255:${toB64(secret2)}`)));
});

test("SealRing.create applies the same check", () => {
  assert.equal(SealRing.create({ keyId: 0, secret: secret2 }), null);
  assert.equal(SealRing.create({ keyId: 2, secret: secret2.subarray(0, 31) }), null);
  assert.equal(SealRing.create({ keyId: 2, secret: secret2 }, { keyId: 2, secret: secret1 }), null);
  assert.equal(SealRing.create({ keyId: 2.5, secret: secret2 }), null);
  for (const retired of [[2], [1], [7, 2], [0], [256], [1.5]]) {
    assert.equal(SealRing.create({ keyId: 2, secret: secret2 }, { keyId: 1, secret: secret1 }, new Set(retired)), null, `retired ${retired}`);
  }
  assert.ok(SealRing.create({ keyId: 2, secret: secret2 }, { keyId: 1, secret: secret1 }, new Set([3, 255])));
  assert.ok(SealRing.create({ keyId: 2, secret: secret2 }, { keyId: 2, secret: secret2.slice() }));
});

// ---------- sealing and opening (§ 2) ----------

test("every seal takes a fresh IV, and is the header, the IV, the ciphertext and a 16-byte tag", async () => {
  const ring = ringOf([2, secret2]);
  const plaintext = new Uint8Array([1, 2, 3, 4, 5]);
  const a = await seal(ring, "handle", plaintext);
  const b = await seal(ring, "handle", plaintext);
  assert.equal(a.length, 2 + 12 + plaintext.length + 16);
  assert.deepEqual([...a.subarray(0, 2)], [1, 2]);
  assert.notEqual(hex(a.subarray(2, 14)), hex(b.subarray(2, 14)));
  for (const s of [a, b]) {
    const opened = await openSeal(ring, "handle", s);
    assert.equal(opened.ok && hex(opened.plaintext), hex(plaintext));
  }
});

test("a value sealed for one purpose never opens as another", async () => {
  const ring = ringOf([2, secret2]);
  const purposes: Purpose[] = ["challenge", "attested-key", "handle"];
  for (const from of purposes) {
    const sealed = await seal(ring, from, new Uint8Array([1]));
    for (const as of purposes) {
      const opened = await openSeal(ring, as, sealed);
      assert.equal(opened.ok ? "opens" : opened.refusal, from === as ? "opens" : "does_not_open", `${from} as ${as}`);
    }
  }
});

test("opening checks in § 2's order", async () => {
  const ring = ringOf([2, secret2], [1, secret1]);
  const example = unhex(v.example.sealedHex);
  const withBytes = (b0: number, b1: number, from = example) => {
    const s = from.slice();
    s[0] = b0;
    s[1] = b1;
    return s;
  };
  const changedIv = example.slice();
  changedIv[5] ^= 0x80;
  const changedTag = example.slice();
  changedTag[changedTag.length - 1] ^= 0x01;
  const emptyPlaintext = await seal(ring, "handle", new Uint8Array(0));
  for (const [name, sealed, want] of [
    ["29 bytes", example.subarray(0, 29), "too_short"],
    ["29 bytes, even with a newer version byte", withBytes(2, 2).subarray(0, 29), "too_short"],
    ["no bytes", new Uint8Array(0), "too_short"],
    ["30 bytes: an empty plaintext opens", emptyPlaintext, "opens"],
    ["seal version 2", withBytes(2, 2), "newer_version"],
    ["seal version 255", withBytes(255, 2), "newer_version"],
    ["seal version 0", withBytes(0, 2), "unknown_version"],
    ["the version is checked before the key ID", withBytes(2, 9), "newer_version"],
    ["key ID 9", withBytes(1, 9), "unknown_key"],
    ["key ID 0", withBytes(1, 0), "unknown_key"],
    ["a changed IV", changedIv, "does_not_open"],
    ["a changed tag", changedTag, "does_not_open"],
  ] as [string, Uint8Array, string][]) {
    const opened = await openSeal(ring, "handle", sealed);
    assert.equal(opened.ok ? "opens" : opened.refusal, want, name);
  }
  assert.equal(emptyPlaintext.length, 30);
  // With key ID 9 retired, only the refusal of a value that names it changes, and only once the version is known.
  const retired = SealRing.create({ keyId: 2, secret: secret2 }, { keyId: 1, secret: secret1 }, new Set([9]))!;
  for (const [name, sealed, want] of [
    ["retired: key ID 9", withBytes(1, 9), "retired_key"],
    ["retired: key ID 8 is still unknown", withBytes(1, 8), "unknown_key"],
    ["retired: the version is checked first", withBytes(2, 9), "newer_version"],
    ["retired: the length is checked first", withBytes(1, 9).subarray(0, 29), "too_short"],
    ["retired: the current key opens", example, "opens"],
  ] as [string, Uint8Array, string][]) {
    const opened = await openSeal(retired, "handle", sealed);
    assert.equal(opened.ok ? "opens" : opened.refusal, want, name);
  }
});

test("sealWithIv takes only a 12-byte IV", async () => {
  const ring = ringOf([2, secret2]);
  await assert.rejects(sealWithIv(ring, "handle", new Uint8Array([1]), new Uint8Array(11)), RangeError);
});

test("a key that fails to derive throws SealKeyUnavailable, never does_not_open, and isn't remembered", async () => {
  const ring = ringOf([2, secret2]);
  const sealed = unhex(v.example.sealedHex);
  const proto = Object.getPrototypeOf(crypto.subtle) as SubtleCrypto;
  const deriveBits = proto.deriveBits;
  proto.deriveBits = () => Promise.reject(new Error("derivation failed"));
  try {
    await assert.rejects(openSeal(ring, "handle", sealed), SealKeyUnavailable);
    await assert.rejects(seal(ring, "handle", new Uint8Array([1])), SealKeyUnavailable);
  } finally {
    proto.deriveBits = deriveBits;
  }
  const opened = await openSeal(ring, "handle", sealed);
  assert.ok(opened.ok, "the ring derives the key again once derivation works");
});
