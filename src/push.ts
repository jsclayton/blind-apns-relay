// The push route's work (PROTOCOL.md § 8.3), in order: open each pair up to MAX_OPEN, check its blob, take the
// send window by position, dedupe inside it by device, send one push per device, and answer every pair.
//
// The answers never say which pairs share a device. A pair's answer depends only on its position, its own
// handle and blob, and, inside the window, on the pair that stood for its device. Nothing is kept or logged.

import { type ApnsFetch, answerFor, backgroundPush, type Outcome, type PushAnswer, type Push, sendAll } from "./apns.ts";
import { decodeBase64url } from "./base64.ts";
import { type Handle, openHandle, pushAnswerFor } from "./handle.ts";
import { encodeHex } from "./hex.ts";
import type { SealRing } from "./seal.ts";

/** A request's limits (§ 8.1, § 9). */
export const PUSH_BODY_LIMIT = 512 * 1024;
export const MAX_PAIRS = 100;
/** A blob is 1 to 3,000 bytes at the relay: the APNs payload then stays under Apple's 4,096. */
export const MAX_BLOB_BYTES = 3000;

export type Pair = { handle: string; blob: string };

export type PushResult = { answers: PushAnswer[]; retryAfter: number };

export type PushContext = {
  ring: SealRing;
  appIds: ReadonlySet<string>;
  now: number;
  sendBudget: number;
  maxOpen: number;
  /** Those of these handles that were ended, by one look at the list; null when it can't be read (§ 21.3). */
  endedAmong: (handles: readonly string[]) => Promise<ReadonlySet<string> | null>;
  /** The provider token for this request: one token for every send in it. */
  providerToken: string;
  fetch: ApnsFetch;
  deadlineMs: number;
};

/** The device a handle names: its APNs environment, app ID and token. */
export const deviceOf = (h: Handle): string => `${h.apnsEnvironment}\u0000${h.appId}\u0000${encodeHex(h.token)}`;

/** A blob that § 8.3 step 2 accepts: strict base64url of 1 to 3,000 bytes. */
function blobPasses(blob: string): boolean {
  const bytes = decodeBase64url(blob);
  return bytes !== null && bytes.length >= 1 && bytes.length <= MAX_BLOB_BYTES;
}

const AGAIN_NOW: Outcome = { answer: "again", retryAfter: 0 };
const AGAIN_LATER: Outcome = { answer: "again", retryAfter: 60 };

/** A string that opens no handle to send by: a dead one, or one that may be good later. */
export type Unopened = "dead" | "later";

/**
 * Opens each handle, up to MAX_OPEN and in order, and then asks the list of ended handles once about all that opened
 * (§ 21.3), before any other check on what came with them. A fault of the relay's own is `later`, never `dead`: a seal
 * key that fails to derive, and a list that can't be read, which holds back every handle that opened.
 */
export async function openAll(handles: readonly string[], ctx: PushContext): Promise<(Handle | Unopened)[]> {
  const out: (Handle | Unopened)[] = [];
  for (const s of handles.slice(0, ctx.maxOpen)) {
    try {
      const opened = await openHandle(ctx.ring, s, { now: ctx.now, appIds: ctx.appIds });
      out.push(opened.ok ? opened.handle : pushAnswerFor(opened.refusal) === "again" ? "later" : "dead");
    } catch {
      out.push("later");
    }
  }
  const ended = await ctx.endedAmong(handles.filter((_, i) => typeof out[i] === "object"));
  return out.map((o, i) => (typeof o === "string" ? o : !ended ? "later" : ended.has(handles[i]) ? "dead" : o));
}

/** § 8.3, steps 1 to 7, for a request that passed § 8.1's checks. */
export async function push(pairs: readonly Pair[], ctx: PushContext): Promise<PushResult> {
  const outcomes: (Outcome | undefined)[] = pairs.map(() => undefined);

  // Steps 1 and 2: open each pair up to MAX_OPEN, by position, and check its blob. Past MAX_OPEN, `again`
  // without opening.
  const passed: { i: number; handle: Handle }[] = [];
  const opened = await openAll(pairs.map((p) => p.handle), ctx);
  for (let i = 0; i < pairs.length; i++) {
    if (i >= ctx.maxOpen) {
      outcomes[i] = AGAIN_NOW;
      continue;
    }
    const handle = opened[i];
    if (typeof handle === "string") {
      outcomes[i] = handle === "dead" ? { answer: "gone", retryAfter: 0 } : AGAIN_LATER;
      continue;
    }
    if (!blobPasses(pairs[i].blob)) {
      outcomes[i] = { answer: "refused", retryAfter: 0 };
      continue;
    }
    passed.push({ i, handle });
  }

  // Step 3: the send window is the first SEND_BUDGET pairs that passed, by position. Every later one is
  // `again`, duplicates included.
  const window = passed.slice(0, ctx.sendBudget);
  for (const p of passed.slice(ctx.sendBudget)) outcomes[p.i] = AGAIN_NOW;

  // Step 4: dedupe inside the window. The first pair with a device stands for it; a duplicate's blob is never sent.
  const firstOf = new Map<string, number>();
  const standsFor = new Map<number, number>();
  const sends: { i: number; push: Push }[] = [];
  for (const p of window) {
    const device = deviceOf(p.handle);
    const first = firstOf.get(device);
    if (first !== undefined) {
      standsFor.set(p.i, first);
      continue;
    }
    firstOf.set(device, p.i);
    sends.push({ i: p.i, push: backgroundPush(p.handle, pairs[p.i].blob, ctx.now) });
  }

  // Steps 5 and 6: one push per device, in order of first appearance, and Apple's answers mapped.
  const sent = await sendAll(
    ctx.fetch,
    sends.map((s) => s.push),
    // Only for these does the answer depend on the reason (§ 8.3's table).
    { token: ctx.providerToken, deadlineMs: ctx.deadlineMs, readsReason: (status) => status === 400 || status === 429 },
  );
  sends.forEach((s, k) => (outcomes[s.i] = answerFor(sent[k])));
  for (const [i, first] of standsFor) outcomes[i] = outcomes[first];

  // Step 7: answer. retryAfter is the largest any `again` needs, or 0.
  const answers: PushAnswer[] = [];
  let retryAfter = 0;
  for (const o of outcomes) {
    const outcome = o ?? AGAIN_LATER;
    answers.push(outcome.answer);
    if (outcome.answer === "again") retryAfter = Math.max(retryAfter, outcome.retryAfter);
  }
  return { answers, retryAfter };
}
