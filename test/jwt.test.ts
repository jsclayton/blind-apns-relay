// The APNs provider token (PROTOCOL.md § 7), against docs/protocol/vectors/jwt.json: RFC 6979 nonces, low S,
// and one token per 20-minute window.

import assert from "node:assert/strict";
import { test } from "node:test";
import { ProviderTokens, signEs256, signProviderToken, windowIat } from "../src/apns.ts";
import { checkConfig } from "../src/config.ts";
import { ENV } from "./relay-env.ts";
import { hex, loadVector, unhex } from "./vectors.ts";

type JwtVector = {
  rfc6979: { privateKeyHex: string; rHex: string; sHex: string; lowSHex: string };
  key: { scalarHex: string; keyId: string; teamId: string };
  now: number;
  iat: number;
  headerJson: string;
  claimsJson: string;
  token: string;
  sameTokenUntil: number;
  nextWindow: { iat: number; token: string };
  highSWindow: { iat: number; rawToken: string; token: string; sHex: string };
};
const v = loadVector<JwtVector>("jwt.json");
const scalar = unhex(v.key.scalarHex);

test("jwt: the signer's nonce is RFC 6979's (§ A.2.5), and its S is normalised low", () => {
  const sig = signEs256(unhex(v.rfc6979.privateKeyHex), new TextEncoder().encode("sample"));
  assert.equal(sig.length, 64);
  assert.equal(hex(sig.subarray(0, 32)), v.rfc6979.rHex, "r: the deterministic nonce");
  assert.equal(hex(sig.subarray(32)), v.rfc6979.lowSHex, "s: RFC 6979's high S, sent as n - s");
});

test("jwt: iat is the start of the 20-minute window", () => {
  assert.equal(windowIat(v.now), v.iat);
  assert.equal(windowIat(v.iat), v.iat);
  assert.equal(windowIat(v.sameTokenUntil), v.iat);
  assert.equal(windowIat(v.sameTokenUntil + 1), v.nextWindow.iat);
});

test("jwt: the token for the vectors' window, byte for byte", () => {
  const t = signProviderToken(scalar, v.key.keyId, v.key.teamId, v.iat);
  assert.equal(t, v.token);
  const [h, c] = t.split(".");
  assert.equal(Buffer.from(h, "base64url").toString(), v.headerJson);
  assert.equal(Buffer.from(c, "base64url").toString(), v.claimsJson);
  assert.equal(signProviderToken(scalar, v.key.keyId, v.key.teamId, v.nextWindow.iat), v.nextWindow.token);
});

test("jwt: a window whose raw signature is high-S sends the normalised token, never the raw one", () => {
  const t = signProviderToken(scalar, v.key.keyId, v.key.teamId, v.highSWindow.iat);
  assert.equal(t, v.highSWindow.token);
  assert.notEqual(t, v.highSWindow.rawToken);
  assert.equal(hex(Buffer.from(t.split(".")[2], "base64url").subarray(32)), v.highSWindow.sHex);
});

test("jwt: one token for the whole window, a new one at the next, from the relay's configured key", async () => {
  const config = await checkConfig(ENV);
  assert.ok(config);
  const tokens = config.providerTokens;
  assert.ok(tokens instanceof ProviderTokens);
  assert.equal(tokens.at(v.now), v.token);
  assert.equal(tokens.at(v.iat), v.token);
  assert.equal(tokens.at(v.sameTokenUntil), v.token);
  assert.equal(tokens.at(v.sameTokenUntil + 1), v.nextWindow.token);
  // Going back a window (two isolates' clocks a little apart) gives that window's token again, not a stale one.
  assert.equal(tokens.at(v.now), v.token);
});
