// What the v2 tests share: a sender's keys and its signature (PROTOCOL.md § 15.2), written here from the text and
// apart from the relay's own code, and a stand-in for Apple that answers as APNs does.
//
// Every key is the first bytes of a hash of a label, as in docs/protocol/gen/. None is a real key.

import { createHash, createPrivateKey, createPublicKey, type KeyObject, sign } from "node:crypto";
import type { ApnsFetch } from "../src/apns.ts";
import type { Env } from "../src/config.ts";
import { type ApnsEnvironment, HANDLE_LIFE_S, sealHandle } from "../src/handle.ts";
import { readSealConfig } from "../src/seal.ts";
import { APP_ID, ENV, NOW } from "./relay-env.ts";
import { fromB64url, hex } from "./vectors.ts";

/** An instance that serves both versions and takes every push type. */
export const V2: Env = { ...ENV, VERSIONS: "1,2", PUSH_TYPES: "*" };
export const BUNDLE = "com.example.pushapp";

const PKCS8_ED25519 = Buffer.from("302e020100300506032b657004220420", "hex");
export type SenderKey = { privateKey: KeyObject; publicKey: Uint8Array };

// Test keys only: made from a label for these tests and never used anywhere real.
export function senderKey(label: string): SenderKey {
  const seed = createHash("sha256").update(`blind-relay tests: a sender's key, ${label}`).digest();
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seed]), format: "der", type: "pkcs8" });
  return { privateKey, publicKey: fromB64url(createPublicKey(privateKey).export({ format: "jwk" }).x as string) };
}

export const tokenOf = (label: string): Uint8Array => new Uint8Array(createHash("sha256").update(`blind-relay tests: an APNs token, ${label}`).digest());

const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!;
/** A handle for the device `label`; keyed when it is given a sender's key. */
export const handleOf = (label: string, key?: SenderKey, o: { apnsEnvironment?: ApnsEnvironment; appId?: string; expiresAt?: number } = {}) =>
  sealHandle(ring, {
    expiresAt: o.expiresAt ?? NOW + HANDLE_LIFE_S,
    apnsEnvironment: o.apnsEnvironment ?? "production",
    appId: o.appId ?? APP_ID,
    token: tokenOf(label),
    ...(key && { senderKey: key.publicKey }),
  });

export type Note = { handle: string; headers: Record<string, string>; payload: string; signature?: string | null };

export function signed(note: Note, key: SenderKey, at: number = NOW): Note {
  const headers = Object.keys(note.headers).sort().map((name) => `${name}:${note.headers[name]}\n`);
  const text = `blind-relay/push/v2\n${at}\n${note.handle}\n${headers.join("")}\n${note.payload}`;
  return { ...note, signature: `${at}.${sign(null, Buffer.from(text, "utf8"), key.privateKey).toString("base64url")}` };
}

export const ALERT = { "apns-push-type": "alert", "apns-priority": "10" };
export const QUIET = { "apns-push-type": "background", "apns-priority": "5" };
export const SILENT = `{"aps":{"content-available":1}}`;

export type Reply = { status: number; reason?: string } | { network: true } | ((signal: AbortSignal) => Promise<Response>);
export type Sent = { url: string; headers: Record<string, string>; body: string; apnsId: string };

/** A stand-in for Apple: answers each device token from `replies` (else 200), each time with an `apns-id` of its own. */
export function apple(replies: Record<string, Reply> = {}) {
  const sent: Sent[] = [];
  const fetch: ApnsFetch = async (url, init) => {
    const apnsId = `00000000-0000-0000-0000-${String(sent.length).padStart(12, "0")}`;
    sent.push({ url, headers: { ...init.headers }, body: init.body, apnsId });
    const reply = replies[url.slice(url.lastIndexOf("/") + 1)] ?? { status: 200 };
    if (typeof reply === "function") return reply(init.signal);
    if ("network" in reply) throw new TypeError("network connection lost");
    // A 410 carries a `timestamp`, which the relay never passes on (§ 15.3).
    const body = reply.reason ? JSON.stringify({ reason: reply.reason, ...(reply.status === 410 && { timestamp: 1796151000123 }) }) : null;
    return new Response(body, { status: reply.status, headers: { "apns-id": apnsId } });
  };
  return { fetch, sent };
}

export const tokenHex = (label: string): string => hex(tokenOf(label));
