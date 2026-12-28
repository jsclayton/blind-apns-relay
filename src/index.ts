// The relay's entry point, and its routes: challenge, attest and mint (PROTOCOL.md § 6), and push (§ 8). An instance
// may serve them at v2 too, where the client data and the push are others (§ 14, § 15).
//
// An instance's Worker re-exports the default handler, and gives every setting in its Wrangler file and its
// secrets (§ 13, § 20): `export { default } from "blind-apns-relay";`. `makeHandler` is for tests and for an
// instance that wraps the relay; its dependencies are the clock, Apple's root and the way to reach Apple.
//
// Nothing about a request is logged, written to the console, kept, or echoed in an answer (§ 11). Every
// answer is built here from fixed codes and from values the relay itself sealed.

import { type ApnsFetch, SEND_DEADLINE_MS } from "./apns.ts";
import { APPLE_ROOT, type AttestationStep, type AssertionStep, sha256, type TrustAnchor, verifyAssertion, verifyAttestation } from "./appattest.ts";
import { ATTESTED_KEY_LIFE_S, openAttestedKey, sealAttestedKey } from "./attested-key.ts";
import { decodeBase64url } from "./base64.ts";
import { type ChallengeRefusal, issueChallenge, openChallenge } from "./challenge.ts";
import { type ClientData, type ClientDataV2, parseClientData, parseClientDataV2 } from "./client-data.ts";
import { type Config, type Env, readConfig, type Version } from "./config.ts";
import { HANDLE_LIFE_S, sealHandle } from "./handle.ts";
import { MAX_PAIRS, type Pair, push, PUSH_BODY_LIMIT, type PushContext } from "./push.ts";
import { PUSH_V2_BODY_LIMIT, pushV2, readPushRequest } from "./push-v2.ts";
import { SealKeyUnavailable } from "./seal.ts";

export type { Env } from "./config.ts";

type ErrorCode =
  | "bad_request"
  | "challenge_invalid"
  | "challenge_expired"
  | "attestation_invalid"
  | "assertion_invalid"
  | "attested_key_invalid"
  | "attested_key_expired"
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

/** As many keyless handles as v1's client data asks for, or a keyed one for each sender's key in v2's, in order. */
async function sealHandles({ config, now }: Context, d: ClientData | ClientDataV2, appId: string): Promise<{ handles: string[]; handleExpiresAt: number }> {
  const handleExpiresAt = now + HANDLE_LIFE_S;
  const fields = { expiresAt: handleExpiresAt, apnsEnvironment: d.apnsEnvironment, appId, token: d.apnsToken };
  const each = "senderKeys" in d ? d.senderKeys.map((senderKey) => ({ ...fields, senderKey })) : Array.from({ length: d.handles }, () => fields);
  const handles = await Promise.all(each.map((h) => sealHandle(config.ring, h)));
  return { handles, handleExpiresAt };
}

type Context = { config: Config; now: number; anchor: TrustAnchor; fetch: ApnsFetch; sendDeadlineMs: number; version: Version };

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
    apps: config.apps,
    policy: config.policy,
    now,
    anchor,
  });
  if (!result.ok) return result.refusal === "app_not_allowed" ? refuse("app_not_allowed") : refuse("attestation_invalid", { step: result.step });
  // 4. The attested key, and the first handles.
  const a = result.attested;
  const attestedKeyExpiresAt = now + ATTESTED_KEY_LIFE_S;
  const attestedKey = await sealAttestedKey(config.ring, { expiresAt: attestedKeyExpiresAt, attestEnvironment: a.environment, category: a.category, appId: a.appId, publicKey: a.publicKey });
  const { handles, handleExpiresAt } = await sealHandles(ctx, d, a.appId);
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
  const opened = await openAttestedKey(config.ring, f.attestedKey, { now, appIds: config.appIds, policy: config.policy });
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
  const { handles, handleExpiresAt } = await sealHandles(ctx, d, key.appId);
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

const pushContext = ({ config, now, fetch, sendDeadlineMs }: Context): PushContext => ({
  ring: config.ring,
  appIds: config.appIds,
  now,
  sendBudget: config.sendBudget,
  maxOpen: config.maxOpen,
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

/** A route: its body limit (§ 9), and its work. The challenge route's limit is the relay's own: its body is empty or `{}`. */
type Route = { limit: number; run: (body: Uint8Array, ctx: Context) => Promise<Response> };

const SHARED_ROUTES = {
  challenge: { limit: 4096, run: challengeRoute },
  attest: { limit: 16384, run: attestRoute },
  mint: { limit: 4096, run: mintRoute },
};
const ROUTES: Record<Version, Record<string, Route>> = {
  1: { ...SHARED_ROUTES, push: { limit: PUSH_BODY_LIMIT, run: pushRoute } },
  2: { ...SHARED_ROUTES, push: { limit: PUSH_V2_BODY_LIMIT, run: pushV2Route } },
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
  return Object.hasOwn(ROUTES[version], m[2]) ? { ...ROUTES[version][m[2]], version } : refuse("not_found");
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
};

export function makeHandler(deps: Dependencies) {
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      try {
        const config = await readConfig(env);
        if (!config) return refuse("unavailable");
        const r = route(new URL(request.url).pathname, config);
        if (r instanceof Response) return r;
        if (request.method !== "POST" || !isJson(request)) return refuse("method_not_allowed");
        const body = await readBody(request, r.limit);
        return await r.run(body, { config, now: deps.now(), anchor: deps.anchor, fetch: deps.fetch, sendDeadlineMs: deps.sendDeadlineMs, version: r.version });
      } catch (e) {
        if (e instanceof Refusal) return e.response;
        // A seal key that failed to derive is the relay's fault: try later, never a dead value.
        if (e instanceof SealKeyUnavailable) return refuse("unavailable");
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
}) satisfies ExportedHandler<Env>;

export default handler;
