// The v2 push route's work (PROTOCOL.md § 15): Apple's own headers and payload, passed on. Every check on every
// notification comes before the first push goes out. Nothing is kept or logged.
//
// `status`, `reason` and `apns-id` in a result are Apple's words, and `error` is the relay's: Apple gave no answer.

import { type AppleAnswer, bundleIdOf, type Push, sendAll } from "./apns.ts";
import { decodeBase64url } from "./base64.ts";
import { asObject, isCompact, parseObject } from "./compact-json.ts";
import type { V2Settings } from "./config.ts";
import { type Handle, openHandle, pushAnswerFor } from "./handle.ts";
import { deviceOf, type PushContext } from "./push.ts";
import { SIGNATURE_BYTES, signatureVerifies } from "./sender-key.ts";

/** A request's limits (§ 15.1, § 9). */
export const PUSH_V2_BODY_LIMIT = 1024 * 1024;
export const MAX_NOTIFICATIONS = 100;
/** Apple's most, for VoIP. Apple holds the other push types to 4,096. */
export const MAX_PAYLOAD_BYTES = 5120;
/** A signature is good this long either way of the relay's clock (§ 15.2). */
export const SIGNATURE_WINDOW_S = 300;
/** `sealed` is at least a version byte, HPKE's `enc` and a tag, and its first byte is in this range (§ 20). */
const MIN_SEALED_BYTES = 50;
const MAX_SEALED_FIRST_BYTE = 0x1f;

const SIGNING_LABEL = "blind-relay/push/v2";
const HEADER_NAMES: ReadonlySet<string> = new Set(["apns-push-type", "apns-priority", "apns-expiration", "apns-collapse-id", "apns-id", "apns-topic"]);
/** 1 or more characters from 0x20 to 0x7e, with no space at either end. */
const HEADER_VALUE = /^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/;
const SIGNATURE = /^(0|[1-9][0-9]*)\.([A-Za-z0-9_-]+)$/;
const BACKGROUND = "background";
const BACKGROUND_APS = `{"content-available":1}`;

export type Notification = { handle: string; headers: Record<string, string>; payload: string; signature: string | null };
export type PushRequest = { notifications: Notification[]; onePerDevice: boolean };

type RelayError = "handle_dead" | "try_again" | "signature" | "not_allowed" | "bad_notification";
export type Result = { status: number; "apns-id"?: string; reason?: string; retryAfter?: number } | { error: RelayError; retryAfter?: number };

/** § 15.1's checks on the request as a whole, in the order written. The body's size was checked as it was read. */
export function readPushRequest(body: Record<string, unknown>): PushRequest | "too_many" | "bad_request" {
  const list: unknown = body.notifications;
  if (!Array.isArray(list) || list.length === 0) return "bad_request";
  if (list.length > MAX_NOTIFICATIONS) return "too_many";
  const notifications: Notification[] = [];
  for (const item of list) {
    const n = asObject(item);
    const headers = asObject(n?.headers);
    if (!n || !headers || typeof n.handle !== "string" || typeof n.payload !== "string") return "bad_request";
    if (Object.values(headers).some((v) => typeof v !== "string")) return "bad_request";
    const signature = n.signature ?? null;
    if (signature !== null && typeof signature !== "string") return "bad_request";
    notifications.push({ handle: n.handle, headers: headers as Record<string, string>, payload: n.payload, signature });
  }
  const onePerDevice = body.onePerDevice ?? false;
  if (typeof onePerDevice !== "boolean") return "bad_request";
  // Dropping one of two for a device would lose a message, unless both are background pushes (§ 15.4).
  if (onePerDevice && notifications.some((n) => n.headers["apns-push-type"] !== BACKGROUND)) return "bad_request";
  return { notifications, onePerDevice };
}

const encoder = new TextEncoder();
const TRY_NOW: Result = { error: "try_again", retryAfter: 0 };
const TRY_LATER: Result = { error: "try_again", retryAfter: 60 };

/** The form: the headers' names and values, and a payload that is a JSON object of a size Apple could take. */
function payloadOf({ headers, payload }: Notification): Record<string, unknown> | null {
  for (const [name, value] of Object.entries(headers)) if (!HEADER_NAMES.has(name) || !HEADER_VALUE.test(value)) return null;
  if (headers["apns-push-type"] === undefined) return null;
  // UTF-8 is never shorter than the string, so the first check spares encoding a payload that is far too long.
  if (payload.length > MAX_PAYLOAD_BYTES || !payload.isWellFormed() || encoder.encode(payload).length > MAX_PAYLOAD_BYTES) return null;
  return parseObject(payload);
}

/** § 15.2: what a sender signs. `seconds` is as the sender wrote it. */
function signedText(n: Notification, seconds: string): string {
  const headers = Object.keys(n.headers).sort().map((name) => `${name}:${n.headers[name]}\n`);
  return `${SIGNING_LABEL}\n${seconds}\n${n.handle}\n${headers.join("")}\n${n.payload}`;
}

async function signatureHolds(n: Notification, key: Uint8Array, now: number): Promise<boolean> {
  const m = SIGNATURE.exec(n.signature ?? "");
  if (!m || Math.abs(now - Number(m[1])) > SIGNATURE_WINDOW_S) return false;
  const signature = decodeBase64url(m[2]);
  return signature?.length === SIGNATURE_BYTES && (await signatureVerifies(key, signature, encoder.encode(signedText(n, m[1]))));
}

/** § 20: base64url of a length and a first byte that text rarely has. */
function sealedPasses(sealed: unknown): boolean {
  const bytes = typeof sealed === "string" ? decodeBase64url(sealed) : null;
  return bytes !== null && bytes.length >= MIN_SEALED_BYTES && bytes[0] >= 1 && bytes[0] <= MAX_SEALED_FIRST_BYTE;
}

/** § 20: the outer `aps` of a push that shows, under `SEALED_ONLY`. */
function outerApsPasses(value: unknown, outerAlert: string | null): boolean {
  const aps = asObject(value);
  if (!aps || JSON.stringify(aps.alert) !== outerAlert) return false;
  return Object.entries(aps).every(([k, v]) => k === "alert" || (k === "mutable-content" && v === 1) || (k === "sound" && v === "default"));
}

/** What is allowed: the push type, by the instance and by the handle, and what a payload that the relay judges holds. */
function allowed(n: Notification, payload: Record<string, unknown>, handle: Handle, settings: V2Settings): boolean {
  const type = n.headers["apns-push-type"];
  const topic = n.headers["apns-topic"];
  const background = type === BACKGROUND;
  if (settings.pushTypes !== "*" && !settings.pushTypes.has(type)) return false;
  if (!background && !handle.senderKey) return false;
  // Never by another push type's topic.
  if (background && topic !== undefined && topic !== bundleIdOf(handle.appId)) return false;
  if (!background && !settings.sealedOnly) return true;
  if (!isCompact(n.payload, payload)) return false;
  if (background && JSON.stringify(payload.aps) !== BACKGROUND_APS) return false;
  if (!settings.sealedOnly) return true;
  if (Object.keys(payload).some((k) => k !== "aps" && k !== "sealed")) return false;
  if (Object.hasOwn(payload, "sealed") && !sealedPasses(payload.sealed)) return false;
  return background || outerApsPasses(payload.aps, settings.outerAlert);
}

/** One notification's checks, in § 15.1's order. Its open handle, or the result of the first check that fails. */
async function check(n: Notification, ctx: PushContext, settings: V2Settings): Promise<{ handle: Handle } | { result: Result }> {
  const opened = await openHandle(ctx.ring, n.handle, { now: ctx.now, appIds: ctx.appIds });
  if (!opened.ok) return { result: pushAnswerFor(opened.refusal) === "again" ? TRY_LATER : { error: "handle_dead" } };
  const { handle } = opened;
  const payload = payloadOf(n);
  if (!payload) return { result: { error: "bad_notification" } };
  if (handle.senderKey && !(await signatureHolds(n, handle.senderKey, ctx.now))) return { result: { error: "signature" } };
  // After the signature, or a stolen handle would tell, by a guess at the topic, which app it is for.
  const bundleId = bundleIdOf(handle.appId);
  const topic = n.headers["apns-topic"] ?? bundleId;
  if (topic !== bundleId && !topic.startsWith(`${bundleId}.`)) return { result: { error: "bad_notification" } };
  if (!allowed(n, payload, handle, settings)) return { result: { error: "not_allowed" } };
  return { handle };
}

/** § 15.3's table: the seconds until a sender sends again, or undefined when it doesn't. */
function retryAfterFor(status: number, reason: string | null): number | undefined {
  if (status === 200 || status === 410 || status === 413) return undefined;
  if (status === 400) return reason === "IdleTimeout" ? 60 : undefined;
  return status === 429 && reason === "TooManyRequests" ? 1200 : 60;
}

/** Apple's answer as a result. In `onePerDevice` it has no `apns-id`: a repeated one would tie two handles together. */
function resultOf(a: AppleAnswer, onePerDevice: boolean): Result {
  if ("network" in a) return TRY_LATER;
  const retryAfter = retryAfterFor(a.status, a.reason);
  return {
    status: a.status,
    ...(!onePerDevice && a.apnsId != null && { "apns-id": a.apnsId }),
    ...(a.reason !== null && { reason: a.reason }),
    ...(retryAfter !== undefined && { retryAfter }),
  };
}

/** § 15, for a request that passed `readPushRequest`: a result for each notification, in order. */
export async function pushV2({ notifications, onePerDevice }: PushRequest, ctx: PushContext, settings: V2Settings): Promise<Result[]> {
  const results = new Array<Result>(notifications.length).fill(TRY_NOW);

  // Every check, for each notification up to MAX_OPEN. Later ones are never opened.
  const passed: { i: number; handle: Handle }[] = [];
  for (const [i, n] of notifications.slice(0, ctx.maxOpen).entries()) {
    try {
      const checked = await check(n, ctx, settings);
      if ("result" in checked) results[i] = checked.result;
      else passed.push({ i, handle: checked.handle });
    } catch {
      // A key that failed to derive, or WebCrypto itself: the relay's fault, never the handle's or the signature's.
      results[i] = TRY_LATER;
    }
  }

  // The window is the first SEND_BUDGET that passed, by position (§ 15.4). Each is sent; or, with `onePerDevice`, the
  // first for a device stands for the later ones.
  const firstOf = new Map<string, number>();
  const standsFor = new Map<number, number>();
  const sends: { i: number; push: Push }[] = [];
  for (const { i, handle } of passed.slice(0, ctx.sendBudget)) {
    if (onePerDevice) {
      const device = deviceOf(handle);
      const first = firstOf.get(device);
      if (first !== undefined) {
        standsFor.set(i, first);
        continue;
      }
      firstOf.set(device, i);
    }
    const { headers, payload } = notifications[i];
    sends.push({ i, push: { apnsEnvironment: handle.apnsEnvironment, token: handle.token, headers: { "apns-topic": bundleIdOf(handle.appId), ...headers }, body: payload } });
  }

  const answers = await sendAll(
    ctx.fetch,
    sends.map((s) => s.push),
    // A 200 says it all. Any other answer's reason is passed on.
    { token: ctx.providerToken, deadlineMs: ctx.deadlineMs, readsReason: (status) => status !== 200 },
  );
  sends.forEach((s, k) => (results[s.i] = resultOf(answers[k], onePerDevice)));
  for (const [i, first] of standsFor) results[i] = results[first];
  return results;
}
