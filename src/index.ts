// The relay's entry point, and its routes: challenge, attest and mint (PROTOCOL.md § 6), and push (§ 8). An instance
// may serve them at v2 too, where the client data and the push are others (§ 14, § 15). At v2 it may also turn on
// `prove` and `handles` (§ 18), and `end` (§ 21), which need a store (§ 22).
//
// An instance's Worker re-exports the default handler, and gives every setting in its Wrangler file and its
// secrets (§ 13, § 20): `export { default } from "blind-apns-relay";`. `makeHandler` is for tests and for an
// instance that wraps the relay; its dependencies are the clock, Apple's root, the way to reach Apple and the store.
//
// Nothing about a request is logged, written to the console or echoed in an answer (§ 11), and nothing is kept but what
// § 19 names, at an instance that asks for it. Every answer is built here from fixed codes and from values the relay
// itself sealed.

import { type ApnsFetch, SEND_DEADLINE_MS, sendAll } from "./apns.ts";
import { APPLE_ROOT, type AttestationStep, type AssertionStep, sha256, type TrustAnchor, verifyAssertion, verifyAttestation } from "./appattest.ts";
import { ATTESTED_KEY_LIFE_S, openAttestedKey, sealAttestedKey } from "./attested-key.ts";
import { decodeBase64url } from "./base64.ts";
import { type ChallengeRefusal, issueChallenge, openChallenge } from "./challenge.ts";
import { type ClientData, type ClientDataV2, parseApnsToken, parseClientData, parseClientDataV2 } from "./client-data.ts";
import { type Config, type Env as Settings, readConfig, type Version } from "./config.ts";
import { endedAmong, fingerprintOf, untilOf } from "./ended.ts";
import { type Device, openHandle, pushAnswerFor, sealHandle } from "./handle.ts";
import { encodeHex } from "./hex.ts";
import { MAX_PAIRS, type Pair, push, PUSH_BODY_LIMIT, type PushContext } from "./push.ts";
import { PUSH_V2_BODY_LIMIT, pushV2, readPushRequest } from "./push-v2.ts";
import { SealKeyUnavailable } from "./seal.ts";
import { isSenderKey } from "./sender-key.ts";
import { d1Store } from "./store-d1.ts";
import { boundedStore, type Store, STORE_DEADLINE_MS, StoreUnavailable } from "./store.ts";
import { countOf, openTicket, parseProve, TICKET_DEADLINE_MS, ticketPush, type TicketRefusal, TICKETS_PER_MINUTE } from "./ticket.ts";

export type { Store } from "./store.ts";

/** The Worker's settings, and the D1 database that § 18's proof and `ENDED_HANDLES` need. */
export type Env = Settings & { STORE?: D1Database };

type ErrorCode =
  | "bad_request"
  | "challenge_invalid"
  | "challenge_expired"
  | "attestation_invalid"
  | "assertion_invalid"
  | "attested_key_invalid"
  | "attested_key_expired"
  | "ticket_invalid"
  | "ticket_expired"
  | "app_not_allowed"
  | "unknown_version"
  | "not_found"
  | "method_not_allowed"
  | "too_large"
  | "too_many_pairs"
  | "too_many"
  | "internal"
  | "unavailable";

const STATUS: Record<ErrorCode, number> = {
  bad_request: 400,
  challenge_invalid: 401,
  challenge_expired: 401,
  attestation_invalid: 401,
  assertion_invalid: 401,
  attested_key_invalid: 401,
  attested_key_expired: 401,
  ticket_invalid: 401,
  ticket_expired: 401,
  app_not_allowed: 403,
  unknown_version: 404,
  not_found: 404,
  method_not_allowed: 405,
  too_large: 413,
  too_many_pairs: 413,
  too_many: 413,
  internal: 500,
  unavailable: 503,
};

const HEADERS = { "content-type": "application/json", "cache-control": "no-store" };

function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: HEADERS });
}

/** An error answer: the code, and only `step` or `supported` beside it. Never a value from the request. */
function refuse(code: ErrorCode, extra: { step?: AttestationStep | AssertionStep; supported?: readonly number[] } = {}): Response {
  return json(STATUS[code], { error: code, ...extra });
}

/** A refusal raised inside a route, answered as it stands. */
class Refusal {
  readonly response: Response;
  constructor(response: Response) {
    this.response = response;
  }
}
const fail = (code: ErrorCode, extra?: Parameters<typeof refuse>[1]): never => {
  throw new Refusal(refuse(code, extra));
};

/** The body, read up to `limit` bytes: past it is `413 too_large`, before anything is parsed. */
async function readBody(request: Request, limit: number): Promise<Uint8Array> {
  const declared = request.headers.get("content-length");
  if (declared !== null && Number(declared) > limit) fail("too_large");
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      fail("too_large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.byteLength;
  }
  return out;
}

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The body as a JSON object, or `400 bad_request`. */
function jsonObject(body: Uint8Array): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(strictUtf8.decode(body));
  } catch {
    return fail("bad_request");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) fail("bad_request");
  return parsed as Record<string, unknown>;
}

/** The named fields, each a string, or `400 bad_request`. */
function strings<K extends string>(o: Record<string, unknown>, ...keys: K[]): Record<K, string> {
  const out = {} as Record<K, string>;
  for (const k of keys) {
    const v = o[k];
    if (typeof v !== "string") fail("bad_request");
    out[k] = v as string;
  }
  return out;
}

/** A base64url field's bytes, or `400 bad_request`. */
function bytesOf(s: string): Uint8Array {
  return decodeBase64url(s) ?? fail("bad_request");
}

/** Client data of the route's version that passes § 6.4 or § 14, with its challenge open and in date. */
async function checkClientData({ config, now, version }: Context, s: string): Promise<ClientData | ClientDataV2> {
  const d = (version === 2 ? parseClientDataV2(s) : parseClientData(s)) ?? fail("bad_request");
  const opened = await openChallenge(config.ring, d.challenge, now);
  if (!opened.ok) fail(opened.refusal satisfies ChallengeRefusal);
  return d;
}

const encoder = new TextEncoder();

/** New handles for a device whose token was proved: `count` keyless ones, or a keyed one for each sender's key, in order. */
async function sealHandles({ config, now }: Context, { appId, apnsEnvironment, token }: Omit<Device, "expiresAt">, each: { count: number } | { senderKeys: Uint8Array[] }) {
  const handleExpiresAt = now + config.handleLifeS;
  const device = { expiresAt: handleExpiresAt, apnsEnvironment, appId, token };
  const handles = await Promise.all(
    "senderKeys" in each
      ? // One sender's bad key costs that sender alone its handle (§ 14).
        each.senderKeys.map((senderKey) => (isSenderKey(senderKey) ? sealHandle(config.ring, { ...device, senderKey }) : null))
      : Array.from({ length: each.count }, () => sealHandle(config.ring, device)),
  );
  return { handles, handleExpiresAt };
}

/** The handles that client data asks for, by its version. */
const sealAskedHandles = (ctx: Context, d: ClientData | ClientDataV2, appId: string) =>
  sealHandles(ctx, { appId, apnsEnvironment: d.apnsEnvironment, token: d.apnsToken }, "senderKeys" in d ? d : { count: d.handles });

/** What the relay uses of a host's execution context: a way to go on after the answer (§ 22). */
export type HostContext = { waitUntil(work: Promise<unknown>): void };

type Context = {
  config: Config;
  now: number;
  anchor: TrustAnchor;
  fetch: ApnsFetch;
  sendDeadlineMs: number;
  version: Version;
  store: Store;
  host: HostContext | undefined;
};

/**
 * Work for after the answer, which nothing in the answer shows: it begins in a later turn, so none of it, not even the
 * part before its first `await`, holds the answer up. Whether it fails is nobody's to know.
 */
function later({ host }: Context, work: () => Promise<unknown>): void {
  const done = new Promise<void>((resolve) => {
    setTimeout(() => work().then(() => resolve(), () => resolve()), 0);
  });
  // At a host with no such way it goes on as long as the host lets it. Only `end` comes here then, to forget.
  host?.waitUntil(done);
}

/** § 6.2. */
async function challengeRoute(body: Uint8Array, { config, now }: Context): Promise<Response> {
  if (body.length > 0) jsonObject(body);
  return json(200, await issueChallenge(config.ring, now));
}

/** § 6.3, in order. */
async function attestRoute(body: Uint8Array, ctx: Context): Promise<Response> {
  const { config, now, anchor } = ctx;
  // 1. At most 16 KB (read before), and three strings.
  const f = strings(jsonObject(body), "keyId", "attestation", "clientData");
  // 2. Client data, and its challenge.
  const d = await checkClientData(ctx, f.clientData);
  // 3. The attestation, over SHA-256 of the exact client data string.
  const result = await verifyAttestation({
    attestation: bytesOf(f.attestation),
    clientDataHash: await sha256(encoder.encode(f.clientData)),
    keyId: bytesOf(f.keyId),
    apps: config.attestApps,
    policy: config.policy,
    now,
    anchor,
  });
  if (!result.ok) return result.refusal === "app_not_allowed" ? refuse("app_not_allowed") : refuse("attestation_invalid", { step: result.step });
  // 4. The attested key, and the first handles.
  const a = result.attested;
  const attestedKeyExpiresAt = now + ATTESTED_KEY_LIFE_S;
  const attestedKey = await sealAttestedKey(config.ring, { expiresAt: attestedKeyExpiresAt, attestEnvironment: a.environment, category: a.category, appId: a.appId, publicKey: a.publicKey });
  const { handles, handleExpiresAt } = await sealAskedHandles(ctx, d, a.appId);
  return json(200, {
    attestedKey,
    attestedKeyExpiresAt,
    handles,
    handleExpiresAt,
    attestEnvironment: a.environment,
    validationCategory: a.category === 0 ? null : a.category,
  });
}

/** § 6.5, in order. */
async function mintRoute(body: Uint8Array, ctx: Context): Promise<Response> {
  const { config, now } = ctx;
  // 1. At most 4 KB (read before), and three strings.
  const f = strings(jsonObject(body), "attestedKey", "assertion", "clientData");
  // 2. The attested key: it opens, is in date, and its app and signing kind are still allowed.
  const opened = await openAttestedKey(config.ring, f.attestedKey, { now, appIds: config.attestAppIds, policy: config.policy });
  if (!opened.ok) return refuse(opened.refusal);
  const key = opened.key;
  // 3. The assertion, over SHA-256 of the exact client data string, under the attested key.
  const result = await verifyAssertion({
    assertion: bytesOf(f.assertion),
    clientDataHash: await sha256(encoder.encode(f.clientData)),
    publicKey: key.publicKey,
    rpIdHash: await sha256(encoder.encode(key.appId)),
  });
  if (!result.ok) return refuse("assertion_invalid", { step: result.step });
  // 4. Client data, and its challenge.
  const d = await checkClientData(ctx, f.clientData);
  // 5. The handles, and the attested key re-sealed for another 365 days under the current secret.
  const { handles, handleExpiresAt } = await sealAskedHandles(ctx, d, key.appId);
  const attestedKeyExpiresAt = now + ATTESTED_KEY_LIFE_S;
  const attestedKey = await sealAttestedKey(config.ring, { ...key, expiresAt: attestedKeyExpiresAt });
  return json(200, { handles, handleExpiresAt, attestedKey, attestedKeyExpiresAt });
}

/** § 8.1's checks, in order, before any pair is opened. The body's size was checked as it was read. */
function pushPairs(body: Uint8Array): Pair[] {
  const pairs = jsonObject(body).pairs;
  if (!Array.isArray(pairs) || pairs.length === 0) fail("bad_request");
  const list = pairs as unknown[];
  if (list.length > MAX_PAIRS) fail("too_many_pairs");
  return list.map((p) => {
    if (typeof p !== "object" || p === null || Array.isArray(p)) return fail("bad_request");
    const { handle, blob } = strings(p as Record<string, unknown>, "handle", "blob");
    return { handle, blob };
  });
}

const NONE_ENDED: ReadonlySet<string> = new Set();

const pushContext = ({ config, now, fetch, sendDeadlineMs, store }: Context): PushContext => ({
  ring: config.ring,
  appIds: config.appIds,
  now,
  sendBudget: config.sendBudget,
  maxOpen: config.maxOpen,
  endedAmong: async (handles) => (config.endedHandles ? endedAmong(store, handles) : NONE_ENDED),
  providerToken: config.providerTokens.at(now),
  fetch,
  deadlineMs: sendDeadlineMs,
});

/** § 8: one push per device, and an answer for every pair. */
async function pushRoute(body: Uint8Array, ctx: Context): Promise<Response> {
  const pairs = pushPairs(body);
  return json(200, await push(pairs, pushContext(ctx)));
}

/** § 15: Apple's notifications, passed on, and a result for each. */
async function pushV2Route(body: Uint8Array, ctx: Context): Promise<Response> {
  const settings = ctx.config.v2 ?? fail("unavailable");
  const request = readPushRequest(jsonObject(body));
  if (typeof request === "string") return refuse(request);
  return json(200, { results: await pushV2(request, pushContext(ctx), settings) });
}

/** § 18.1, in order. The answer says nothing about the token, not even by the time it takes. */
async function proveRoute(body: Uint8Array, ctx: Context): Promise<Response> {
  const { config, now, store } = ctx;
  // 1. At most 4 KB (read before), and each field in its form.
  const asked = parseProve(jsonObject(body)) ?? fail("bad_request");
  // 2. The app.
  if (!config.ticketAppIds.has(asked.appId)) return refuse("app_not_allowed");
  // 3. The token's count, at a host that lets the push go out after the answer.
  const alert = config.v2?.proofAlert;
  if (!ctx.host || !alert) return refuse("unavailable");
  const { name, until } = await countOf(config.ring, asked.token, now);
  const count = await store.count(name, until);
  // 5. After the answer, and whatever Apple says.
  const send = async () => {
    if (count > TICKETS_PER_MINUTE) return;
    const push = await ticketPush(config.ring, asked, alert, now);
    await sendAll(ctx.fetch, [push], { token: config.providerTokens.at(now), deadlineMs: Math.min(TICKET_DEADLINE_MS, ctx.sendDeadlineMs), readsReason: () => false });
  };
  later(ctx, () => Promise.allSettled([send(), store.forget(now)]));
  // 4. The answer.
  return json(200, {});
}

/** § 18.5, in order. */
async function handlesRoute(body: Uint8Array, ctx: Context): Promise<Response> {
  const { config, now } = ctx;
  const opened = await openTicket(config.ring, strings(jsonObject(body), "ticket").ticket, now);
  if (!opened.ok) return refuse(opened.refusal satisfies TicketRefusal);
  const { ticket } = opened;
  if (!config.ticketAppIds.has(ticket.appId)) return refuse("app_not_allowed");
  return json(200, await sealHandles(ctx, ticket, ticket));
}

/** § 21.2, in order. The answer is the same for a handle that was ended, a dead one and a wrong token. */
async function endRoute(body: Uint8Array, ctx: Context): Promise<Response> {
  const { config, now, store } = ctx;
  // 1. At most 4 KB (read before), a string and a token.
  const f = strings(jsonObject(body), "handle", "apnsToken");
  const token = parseApnsToken(f.apnsToken) ?? fail("bad_request");
  // 2. The handle, for any app. One that may work again later isn't dead.
  const opened = await openHandle(config.ring, f.handle, { now, appIds: null });
  if (!opened.ok) return pushAnswerFor(opened.refusal) === "again" ? refuse("unavailable") : json(200, {});
  // 3. Into the list, or for a wrong token a look at it, so that a store that fails answers the same for both.
  const fingerprint = await fingerprintOf(f.handle);
  if (encodeHex(opened.handle.token) === encodeHex(token)) {
    await store.addEnded(fingerprint, untilOf(opened.handle.expiresAt));
    later(ctx, () => store.forget(now));
  } else {
    await store.findEnded([fingerprint]);
  }
  // 4. The answer.
  return json(200, {});
}

/** A route: its body limit (§ 9), and its work. The challenge route's limit is the relay's own: its body is empty or `{}`. `served`: whether this instance has it, when not every one does. */
type Route = { limit: number; run: (body: Uint8Array, ctx: Context) => Promise<Response>; served?: (config: Config) => boolean };

const SHARED_ROUTES = {
  challenge: { limit: 4096, run: challengeRoute },
  attest: { limit: 16384, run: attestRoute },
  mint: { limit: 4096, run: mintRoute },
};
const ROUTES: Record<Version, Record<string, Route>> = {
  1: { ...SHARED_ROUTES, push: { limit: PUSH_BODY_LIMIT, run: pushRoute } },
  2: {
    ...SHARED_ROUTES,
    push: { limit: PUSH_V2_BODY_LIMIT, run: pushV2Route },
    prove: { limit: 4096, run: proveRoute, served: (config) => config.ticketAppIds.size > 0 },
    handles: { limit: 4096, run: handlesRoute, served: (config) => config.ticketAppIds.size > 0 },
    end: { limit: 4096, run: endRoute, served: (config) => config.endedHandles },
  },
};

/** `application/json`, in any case, with or without parameters. */
function isJson(request: Request): boolean {
  const type = request.headers.get("content-type");
  return type !== null && type.split(";")[0].trim().toLowerCase() === "application/json";
}

/** Which route a path names under the mount, or the refusal for it (§ 6.1, § 20). */
function route(pathname: string, config: Config): (Route & { version: Version }) | Response {
  const prefix = `${config.basePath}/`;
  if (!pathname.startsWith(prefix)) return refuse("not_found");
  const m = /^v([0-9]+)\/(.*)$/.exec(pathname.slice(prefix.length));
  if (!m) return refuse("not_found");
  const version = config.versions.find((v) => String(v) === m[1]);
  if (!version) return refuse("unknown_version", { supported: config.versions });
  // A v2 setting out of form does to every v2 path what a v1 setting does to every path.
  if (version === 2 && !config.v2) return refuse("unavailable");
  const found = Object.hasOwn(ROUTES[version], m[2]) ? ROUTES[version][m[2]] : null;
  return found && (found.served?.(config) ?? true) ? { ...found, version } : refuse("not_found");
}

export type Dependencies = {
  /** The root an attestation's chain must end at. The Worker pins Apple's. */
  anchor: TrustAnchor;
  /** The relay's clock, Unix seconds. */
  now: () => number;
  /** How the push route reaches Apple. The Worker's own `fetch`; the tests give a stand-in. */
  fetch: ApnsFetch;
  /** How long one request's sends may take, in all. */
  sendDeadlineMs: number;
  /** The store (§ 22), asked for only by a request that needs it. The Worker's is D1, bound as `STORE`. */
  store?: (env: Env) => Store | undefined;
  /** How long one call to the store may take: 5 seconds, but in the tests. */
  storeDeadlineMs?: number;
};

export function makeHandler(deps: Dependencies) {
  return {
    async fetch(request: Request, env: Env, host?: HostContext): Promise<Response> {
      try {
        const config = await readConfig(env);
        if (!config) return refuse("unavailable");
        const r = route(new URL(request.url).pathname, config);
        if (r instanceof Response) return r;
        if (request.method !== "POST" || !isJson(request)) return refuse("method_not_allowed");
        const body = await readBody(request, r.limit);
        const store = boundedStore(() => deps.store?.(env), deps.storeDeadlineMs ?? STORE_DEADLINE_MS);
        return await r.run(body, { config, now: deps.now(), anchor: deps.anchor, fetch: deps.fetch, sendDeadlineMs: deps.sendDeadlineMs, version: r.version, store, host });
      } catch (e) {
        if (e instanceof Refusal) return e.response;
        // A seal key that failed to derive is the relay's fault: try later, never a dead value.
        if (e instanceof SealKeyUnavailable || e instanceof StoreUnavailable) return refuse("unavailable");
        return refuse("internal");
      }
    },
  };
}

const handler = makeHandler({
  anchor: APPLE_ROOT,
  now: () => Math.floor(Date.now() / 1000),
  fetch: (url, init) => fetch(url, init),
  sendDeadlineMs: SEND_DEADLINE_MS,
  store: (env) => env.STORE && d1Store(env.STORE),
}) satisfies ExportedHandler<Env>;

export default handler;
