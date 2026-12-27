// The relay's APNs client: the provider token (PROTOCOL.md § 7), one background push (§ 8.4), and Apple's
// answer mapped to the relay's (§ 8.3, step 6).
//
// The token is signed deterministically (RFC 6979, then low S) over the start of the current 20-minute window,
// so every isolate, everywhere, sends the same bytes for the whole window. Apple refuses a third distinct token
// on one HTTP/2 connection (`429 TooManyProviderTokenUpdates`), and the relay can't see or choose its
// connections. WebCrypto's ECDSA draws a random nonce, so the signature comes from @noble/curves.
//
// `fetch` from Cloudflare's edge reaches APNs over HTTP/2. Local `workerd` speaks only HTTP/1.1, which APNs
// closes without an answer, so the tests use a stand-in for Apple.
//
// Nothing about a push is logged: not the token, the handle, the blob, the key or Apple's answer.

import { p256 } from "@noble/curves/nist.js";
import { encodeBase64url } from "./base64.ts";
import type { ApnsEnvironment } from "./handle.ts";

/** The provider token's window: a token is 0 to 20 minutes old, inside Apple's hour. */
export const TOKEN_WINDOW_S = 20 * 60;

/** `apns-expiration` is the relay's clock plus this. */
export const PUSH_EXPIRATION_S = 3600;

/**
 * At most this many sends to Apple are in flight at once, started in order. A Worker holds at most six open
 * connections per invocation, and queues the rest; the relay queues them itself so the deadline below counts
 * only time spent sending.
 */
export const MAX_CONCURRENT_SENDS = 6;

/**
 * How long the sends of one request may take, in all. A send not started by then is not sent, and one still
 * running is abandoned; both answer `again`. It keeps the answer inside the 60 seconds a sender
 * waits (§ 8.2), so the pushes Apple is known to have taken aren't sent again.
 */
export const SEND_DEADLINE_MS = 30_000;

// P-256's base-point tables, built when the module loads: in a Worker that is the isolate's start, not a
// request. Left lazy, noble builds its default 8-bit tables at the first signature, about 20 ms of CPU inside
// the first push an isolate serves, twice Workers Free's 10 ms. A 4-bit window builds in about 9 ms, and a
// signature then takes under 1 ms, which the relay spends once per window per isolate.
p256.Point.BASE.precompute(4, false);

export const APNS_HOST: Record<ApnsEnvironment, string> = {
  production: "api.push.apple.com",
  development: "api.sandbox.push.apple.com",
};

const encoder = new TextEncoder();

/** The start of the 20-minute window that holds `now`. */
export const windowIat = (now: number): number => Math.floor(now / TOKEN_WINDOW_S) * TOKEN_WINDOW_S;

/** ES256 over `message`: SHA-256, the RFC 6979 nonce, then low S. The raw 64-byte `r ‖ s`. */
export function signEs256(scalar: Uint8Array, message: Uint8Array): Uint8Array {
  return p256.sign(message, scalar, { prehash: true, lowS: true, format: "compact" });
}

/** The provider token for one window, exactly as § 7 lays it out. */
export function signProviderToken(scalar: Uint8Array, keyId: string, teamId: string, iat: number): string {
  const header = encodeBase64url(encoder.encode(`{"alg":"ES256","kid":${JSON.stringify(keyId)}}`));
  const claims = encodeBase64url(encoder.encode(`{"iss":${JSON.stringify(teamId)},"iat":${iat}}`));
  const input = `${header}.${claims}`;
  return `${input}.${encodeBase64url(signEs256(scalar, encoder.encode(input)))}`;
}

/** The relay's provider tokens: one per window, signed once per isolate and kept until the window moves. */
export class ProviderTokens {
  readonly #scalar: Uint8Array;
  readonly #keyId: string;
  readonly #teamId: string;
  #last: { iat: number; token: string } | undefined;

  constructor(scalar: Uint8Array, keyId: string, teamId: string) {
    this.#scalar = scalar.slice();
    this.#keyId = keyId;
    this.#teamId = teamId;
  }

  /** The token for the window that holds `now`. */
  at(now: number): string {
    const iat = windowIat(now);
    if (this.#last?.iat !== iat) this.#last = { iat, token: signProviderToken(this.#scalar, this.#keyId, this.#teamId, iat) };
    return this.#last.token;
  }
}

/** The relay's four answers for a pair (§ 8.2). */
export type PushAnswer = "accepted" | "gone" | "again" | "refused";

/** An answer and the `retryAfter` it needs: 0 unless the answer is `again`. */
export type Outcome = { answer: PushAnswer; retryAfter: number };

/** What Apple said: a status and its `reason`, when the body named one. Or no answer at all. */
export type AppleAnswer = { status: number; reason: string | null } | { network: true };

const GONE_400 = new Set(["BadDeviceToken", "DeviceTokenNotForTopic", "MissingDeviceToken"]);

/** § 8.3's table. Anything the table doesn't name is the relay's or Apple's trouble, never the device's: `again`. */
export function answerFor(a: AppleAnswer): Outcome {
  if ("network" in a) return { answer: "again", retryAfter: 60 };
  const { status, reason } = a;
  if (status === 200) return { answer: "accepted", retryAfter: 0 };
  if (status === 410) return { answer: "gone", retryAfter: 0 };
  if (status === 400 && reason !== null && GONE_400.has(reason)) return { answer: "gone", retryAfter: 0 };
  if (status === 413 || (status === 400 && reason === "PayloadEmpty")) return { answer: "refused", retryAfter: 0 };
  if (status === 429 && reason === "TooManyRequests") return { answer: "again", retryAfter: 1200 };
  return { answer: "again", retryAfter: 60 };
}

/** The APNs payload: exactly this, with no spaces (§ 8.4). `blob` is already strict base64url. */
export const apnsPayload = (blob: string): string => `{"aps":{"content-available":1},"v":1,"blob":"${blob}"}`;

/** The `fetch` the relay sends with. The Worker's own; the tests give a stand-in for Apple. */
export type ApnsFetch = (url: string, init: { method: "POST"; headers: Record<string, string>; body: string; signal: AbortSignal }) => Promise<Response>;

/** One push to send: the handle's fields and the pair's blob. */
export type Push = { apnsEnvironment: ApnsEnvironment; appId: string; token: Uint8Array; blob: string };

const hexOf = (b: Uint8Array): string => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

/** Apple's `reason`, when its body is JSON that names one. Any body it can't read has none. Read only for a 400 or a 429. */
async function reasonOf(response: Response): Promise<string | null> {
  try {
    const body: unknown = JSON.parse(await response.text());
    const reason = typeof body === "object" && body !== null ? (body as { reason?: unknown }).reason : undefined;
    return typeof reason === "string" ? reason : null;
  } catch {
    return null;
  }
}

/** A promise that rejects once `signal` aborts, and never settles otherwise. */
function untilAborted(signal: AbortSignal): Promise<never> {
  const p = new Promise<never>((_, reject) => {
    if (signal.aborted) reject(signal.reason);
    else signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
  p.catch(() => {});
  return p;
}

/**
 * Sends one background push (§ 8.4), and maps Apple's answer. A send that throws, or that is still running
 * when `signal` aborts (`aborted` rejects then, even if `fetch` ignores the signal), is `again`.
 */
export async function sendPush(fetch: ApnsFetch, push: Push, at: { token: string; now: number; signal: AbortSignal; aborted: Promise<never> }): Promise<Outcome> {
  const attempt = (async (): Promise<AppleAnswer> => {
    const response = await fetch(`https://${APNS_HOST[push.apnsEnvironment]}/3/device/${hexOf(push.token)}`, {
      method: "POST",
      headers: {
        authorization: `bearer ${at.token}`,
        "apns-push-type": "background",
        "apns-priority": "5",
        "apns-topic": push.appId.slice(push.appId.indexOf(".") + 1),
        "apns-expiration": String(at.now + PUSH_EXPIRATION_S),
        "content-type": "application/json",
      },
      body: apnsPayload(push.blob),
      signal: at.signal,
    });
    const { status } = response;
    if (status === 400 || status === 429) return { status, reason: await reasonOf(response) };
    // Every other status decides the answer by itself (§ 8.3), so its body is never waited for: a 200 or a 410
    // whose body is slow is still `accepted` or `gone`. The body is let go, not left open, so it doesn't hold
    // one of the invocation's connections.
    response.body?.cancel().catch(() => {});
    return { status, reason: null };
  })();
  attempt.catch(() => {});
  let answer: AppleAnswer;
  try {
    answer = await Promise.race([attempt, at.aborted]);
  } catch {
    answer = { network: true };
  }
  return answerFor(answer);
}

/**
 * Sends each push, at most `MAX_CONCURRENT_SENDS` at a time, started in order, and gives each one's outcome
 * in the same order. A push not started by the deadline is not sent, and one still running then is abandoned:
 * both are `again`.
 */
export async function sendAll(fetch: ApnsFetch, pushes: readonly Push[], at: { token: string; now: number; deadlineMs: number }): Promise<Outcome[]> {
  if (pushes.length === 0) return [];
  const signal = AbortSignal.timeout(at.deadlineMs);
  const aborted = untilAborted(signal);
  const outcomes: Outcome[] = pushes.map(() => ({ answer: "again", retryAfter: 60 }));
  let next = 0;
  const worker = async () => {
    while (next < pushes.length && !signal.aborted) {
      const i = next++;
      outcomes[i] = await sendPush(fetch, pushes[i], { token: at.token, now: at.now, signal, aborted });
    }
  };
  await Promise.all(Array.from({ length: Math.min(MAX_CONCURRENT_SENDS, pushes.length) }, worker));
  return outcomes;
}
