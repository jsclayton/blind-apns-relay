import assert from "node:assert/strict";
import { test } from "node:test";
import {
  type ApnsEnvironment,
  type Handle,
  HANDLE_LIFE_S,
  type HandleRefusal,
  openHandle,
  packHandle,
  pushAnswerFor,
  sealHandle,
} from "../src/handle.ts";
import { openSeal, seal, SealRing, sealWithIv } from "../src/seal.ts";
import { concat } from "./attest-kit.ts";
import { fromB64url, hex, loadVector, toB64url, unhex } from "./vectors.ts";

type Fields = { expiresAt: number; apnsEnvironment: ApnsEnvironment; appId: string; tokenHex: string };
type HandleVectors = {
  now: number;
  listedAppIds: string[];
  ring: { current: { keyId: number; secretHex: string }; previous: { keyId: number; secretHex: string } };
  valid: { fields: Fields; layoutHex: string; keyId: number; ivHex: string; sealedHex: string; sealedB64url: string; sealedBytes: number; sealedChars: number };
  previousKey: { fields: Fields; layoutHex: string; keyId: number; ivHex: string; sealedB64url: string };
  cases: { name: string; sealedB64url: string; layoutHex?: string; ring: "current and previous" | "current only"; retiredKeyIds?: number[]; expect: string; pushAnswer: string }[];
};

const v = loadVector<HandleVectors>("handle.json");
const current = { keyId: v.ring.current.keyId, secret: unhex(v.ring.current.secretHex) };
const previous = { keyId: v.ring.previous.keyId, secret: unhex(v.ring.previous.secretHex) };
const bothKeys = SealRing.create(current, previous)!;
const currentOnly = SealRing.create(current)!;
const listed: ReadonlySet<string> = new Set(v.listedAppIds);
const at = { now: v.now, appIds: listed };

const handleOf = (f: Fields): Handle => ({ expiresAt: f.expiresAt, apnsEnvironment: f.apnsEnvironment, appId: f.appId, token: unhex(f.tokenHex) });
const fieldsOf = (h: Handle): Fields => ({ expiresAt: h.expiresAt, apnsEnvironment: h.apnsEnvironment, appId: h.appId, tokenHex: hex(h.token) });
const resultOf = async (ring: SealRing, s: string, when = at) => {
  const r = await openHandle(ring, s, when);
  return r.ok ? "opens" : r.refusal;
};

// ---------- the vectors ----------

test("handle.json: the valid handle's layout, and its seal byte for byte", async () => {
  const layout = packHandle(handleOf(v.valid.fields));
  assert.equal(hex(layout), v.valid.layoutHex);
  assert.equal(v.valid.keyId, current.keyId);
  const sealed = await sealWithIv(bothKeys, "handle", layout, unhex(v.valid.ivHex));
  assert.equal(hex(sealed), v.valid.sealedHex);
  assert.equal(sealed.length, v.valid.sealedBytes);
  assert.equal(v.valid.sealedB64url.length, v.valid.sealedChars);
});

test("handle.json: the previous key's handle, its layout and its seal byte for byte", async () => {
  const layout = packHandle(handleOf(v.previousKey.fields));
  assert.equal(hex(layout), v.previousKey.layoutHex);
  const previousCurrent = SealRing.create(previous)!;
  const sealed = await sealWithIv(previousCurrent, "handle", layout, unhex(v.previousKey.ivHex));
  assert.equal(toB64url(sealed), v.previousKey.sealedB64url);
});

test("handle.json: every case, its refusal and its push answer", async () => {
  assert.ok(v.cases.length >= 21);
  const fieldsBySealed = new Map([
    [v.valid.sealedB64url, v.valid.fields],
    [v.previousKey.sealedB64url, v.previousKey.fields],
  ]);
  for (const c of v.cases) {
    const ring = SealRing.create(current, c.ring === "current only" ? null : previous, new Set(c.retiredKeyIds))!;
    const r = await openHandle(ring, c.sealedB64url, at);
    assert.equal(r.ok ? "opens" : r.refusal, c.expect, c.name);
    assert.equal(r.ok ? "opens" : pushAnswerFor(r.refusal), c.pushAnswer, c.name);
    if (r.ok) assert.deepEqual(fieldsOf(r.handle), fieldsBySealed.get(c.sealedB64url), c.name);
    if (c.layoutHex) {
      // The case's plaintext, byte for byte: it opens under the seal and only the layout refuses it.
      const opened = await openSeal(ring, "handle", fromB64url(c.sealedB64url));
      assert.equal(opened.ok && hex(opened.plaintext), c.layoutHex, c.name);
    }
  }
});

// ---------- beyond the vectors ----------

test("every mint seals a fresh IV: two handles for one token differ, and both open to it", async () => {
  const h = handleOf(v.valid.fields);
  const a = await sealHandle(bothKeys, h);
  const b = await sealHandle(bothKeys, h);
  assert.notEqual(a, b);
  for (const s of [a, b]) {
    const r = await openHandle(bothKeys, s, at);
    assert.deepEqual(r.ok && fieldsOf(r.handle), v.valid.fields);
  }
  assert.equal(fromB64url(a)[1], current.keyId);
});

test("a handle opens up to its expiresAt second, and is expired the second after", async () => {
  const s = await sealHandle(currentOnly, { ...handleOf(v.valid.fields), expiresAt: v.now });
  assert.equal(await resultOf(currentOnly, s, { now: v.now, appIds: listed }), "opens");
  assert.equal(await resultOf(currentOnly, s, { now: v.now + 1, appIds: listed }), "expired");
});

test("HANDLE_LIFE_S is 60 days", () => {
  assert.equal(HANDLE_LIFE_S, 60 * 86400);
  assert.equal(v.valid.fields.expiresAt, v.now + HANDLE_LIFE_S);
});

test("the rotation: a handle survives the middle state and a one-step rotation, and dies with its key", async () => {
  const middle = SealRing.create(current, { ...current, secret: current.secret.slice() })!;
  const next = SealRing.create({ keyId: 3, secret: new Uint8Array(32).fill(3) }, current)!;
  assert.equal(await resultOf(middle, v.valid.sealedB64url), "opens");
  assert.equal(await resultOf(next, v.valid.sealedB64url), "opens");
  assert.equal(await resultOf(next, v.previousKey.sealedB64url), "unknown_key");
  const retired = SealRing.create({ keyId: 3, secret: new Uint8Array(32).fill(3) }, current, new Set([previous.keyId]))!;
  assert.equal(await resultOf(retired, v.previousKey.sealedB64url), "retired_key");
  const fresh = await sealHandle(next, handleOf(v.valid.fields));
  assert.equal(await resultOf(next, fresh), "opens");
  assert.equal(await resultOf(currentOnly, fresh), "unknown_key");
});

test("layouts the vectors don't hold are refused as § 5 says", async () => {
  const valid = unhex(v.valid.layoutHex);
  const appIdLen = valid[6];
  const withByte = (i: number, b: number) => {
    const p = valid.slice();
    p[i] = b;
    return p;
  };
  const badUtf8 = valid.slice();
  badUtf8[7] = 0xff;
  const longToken = packHandle({ ...handleOf(v.valid.fields), token: new Uint8Array(255).fill(0xab) });
  // A byte-order mark is kept, not stripped, so it never turns into a listed app ID.
  const withBom = packHandle({ ...handleOf(v.valid.fields), appId: `﻿${v.valid.fields.appId}` });
  for (const [name, layout, want] of [
    ["an empty plaintext", new Uint8Array(0), "bad_layout"],
    ["the version byte only", valid.subarray(0, 1), "bad_layout"],
    ["cut after the environment", valid.subarray(0, 6), "bad_layout"],
    ["cut inside the app ID", valid.subarray(0, 7 + appIdLen - 1), "bad_layout"],
    ["cut before the token's length", valid.subarray(0, 7 + appIdLen), "bad_layout"],
    ["cut inside the token", valid.subarray(0, valid.length - 1), "bad_layout"],
    ["an app ID length of 0", withByte(6, 0), "bad_layout"],
    ["an app ID that isn't UTF-8", badUtf8, "bad_layout"],
    ["an environment byte of 255", withByte(5, 255), "bad_layout"],
    ["layout version 255", withByte(0, 255), "newer_version"],
    ["a newer layout version on a plaintext that's otherwise junk", new Uint8Array([3]), "newer_version"],
    ["layout 2's version byte only", new Uint8Array([2]), "bad_layout"],
    ["layout 2 on layout 1's fields, with no key", withByte(0, 2), "bad_layout"],
    ["layout 1 with a key after it", concat(valid, new Uint8Array(32)), "bad_layout"],
    ["a 255-byte token", longToken, "opens"],
    ["a listed app ID behind a byte-order mark", withBom, "app_not_listed"],
  ] as [string, Uint8Array, string][]) {
    assert.equal(await resultOf(currentOnly, toB64url(await seal(currentOnly, "handle", layout))), want, name);
  }
});

test("layout 2: a keyed handle is layout 1's fields and 32 bytes more, and opens to its key (§ 14.2)", async () => {
  const h = handleOf(v.valid.fields);
  const senderKey = new Uint8Array(32).fill(0xc4);
  const layout = packHandle({ ...h, senderKey });
  assert.equal(hex(layout), `02${v.valid.layoutHex.slice(2)}${hex(senderKey)}`);
  const opened = await openHandle(currentOnly, await sealHandle(currentOnly, { ...h, senderKey }), at);
  assert.deepEqual(opened, { ok: true, handle: { ...h, senderKey } });
  // A keyless one has no such field at all.
  const keyless = await openHandle(currentOnly, v.valid.sealedB64url, at);
  assert.ok(keyless.ok && !("senderKey" in keyless.handle));
  for (const cut of [1, 31, 32, 33]) assert.equal(await resultOf(currentOnly, toB64url(await seal(currentOnly, "handle", layout.slice(0, -cut)))), "bad_layout", `${cut} bytes short`);
  assert.equal(await resultOf(currentOnly, toB64url(await seal(currentOnly, "handle", concat(layout, new Uint8Array(1))))), "bad_layout", "a byte too many");
  for (const n of [0, 31, 33]) assert.throws(() => packHandle({ ...h, senderKey: new Uint8Array(n) }), RangeError);
});

test("a value sealed for another purpose is never a handle", async () => {
  const layout = unhex(v.valid.layoutHex);
  for (const purpose of ["challenge", "attested-key"] as const) {
    const s = toB64url(await seal(currentOnly, purpose, layout));
    assert.equal(await resultOf(currentOnly, s), "does_not_open", purpose);
  }
});

test("a handle string that isn't strict base64url is refused before it is opened", async () => {
  const s = v.valid.sealedB64url;
  for (const [name, bad] of [
    ["padding", `${s}==`],
    ["a leading space", ` ${s}`],
    ["a trailing newline", `${s}\n`],
    ["the standard alphabet", s.replace(/-/g, "+").replace(/_/g, "/")],
  ]) {
    assert.equal(await resultOf(bothKeys, bad), "not_base64url", name);
  }
  // An empty string is valid base64url for no bytes, so the seal refuses it.
  assert.equal(await resultOf(bothKeys, ""), "too_short");
});

test("packHandle refuses fields the layout can't carry", () => {
  const h = handleOf(v.valid.fields);
  for (const [name, bad] of [
    ["an empty token", { ...h, token: new Uint8Array(0) }],
    ["a 256-byte token", { ...h, token: new Uint8Array(256) }],
    ["an empty app ID", { ...h, appId: "" }],
    ["a 256-byte app ID", { ...h, appId: "a".repeat(256) }],
    ["expiresAt past u32", { ...h, expiresAt: 2 ** 32 }],
    ["a negative expiresAt", { ...h, expiresAt: -1 }],
    ["a fractional expiresAt", { ...h, expiresAt: 1.5 }],
    ["an unknown environment", { ...h, apnsEnvironment: "staging" as ApnsEnvironment }],
  ] as [string, Handle][]) {
    assert.throws(() => packHandle(bad), RangeError, name);
  }
});

test("pushAnswerFor: newer_version and unknown_key are `again`, every other refusal `gone`", () => {
  const all: HandleRefusal[] = [
    "not_base64url",
    "too_short",
    "newer_version",
    "unknown_version",
    "unknown_key",
    "retired_key",
    "does_not_open",
    "bad_layout",
    "expired",
    "app_not_listed",
  ];
  assert.deepEqual(
    Object.fromEntries(all.map((r) => [r, pushAnswerFor(r)])),
    Object.fromEntries(all.map((r) => [r, r === "newer_version" || r === "unknown_key" ? "again" : "gone"])),
  );
});
