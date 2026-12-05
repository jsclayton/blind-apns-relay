// The relay's entry point, and its routes: challenge, attest and mint (PROTOCOL.md § 6), and push (§ 8).
//
// An instance's Worker re-exports the default handler, and gives every setting in its Wrangler file and its
// secrets (§ 13): `export { default } from "blind-apns-relay";`. `makeHandler` is for tests and for an
// instance that wraps the relay; its dependencies are the clock, Apple's root and the way to reach Apple.
//
// Nothing about a request is logged, written to the console, kept, or echoed in an answer (§ 11). Every
// answer is built here from fixed codes and from values the relay itself sealed.

import { type ApnsFetch, SEND_DEADLINE_MS } from "./apns.ts";
import { APPLE_ROOT, type AttestationStep, type AssertionStep, sha256, type TrustAnchor, verifyAssertion, verifyAttestation } from "./appattest.ts";
import { ATTESTED_KEY_LIFE_S, openAttestedKey, sealAttestedKey } from "./attested-key.ts";
import { decodeBase64url } from "./base64.ts";
import { type ChallengeRefusal, issueChallenge, openChallenge } from "./challenge.ts";
import { type ClientData, parseClientData } from "./client-data.ts";
import { type Config, type Env, readConfig } from "./config.ts";
import { type ApnsEnvironment, HANDLE_LIFE_S, sealHandle } from "./handle.ts";
import { MAX_PAIRS, type Pair, push, PUSH_BODY_LIMIT } from "./push.ts";
import { SealKeyUnavailable } from "./seal.ts";

export type { Env } from "./config.ts";

/** The route versions this relay serves (§ 10). */
export const SUPPORTED_VERSIONS = [1] as const;

/** Body limits (§ 9). The challenge route's is the relay's own: its body is empty or `{}`. */
const LIMITS = { challenge: 4096, attest: 16384, mint: 4096, push: PUSH_BODY_LIMIT } as const;
type Route = keyof typeof LIMITS;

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

/** Client data that passes § 6.4, with its challenge open and in date. */
async function checkClientData(config: Config, s: string, now: number): Promise<ClientData> {
  const d = parseClientData(s) ?? fail("bad_request");
  const opened = await openChallenge(config.ring, d.challenge, now);
  if (!opened.ok) fail(opened.refusal satisfies ChallengeRefusal);
  return d;
}

const encoder = new TextEncoder();

async function sealHandles(config: Config, d: ClientData, appId: string, now: number): Promise<{ handles: string[]; handleExpiresAt: number }> {
  const handleExpiresAt = now + HANDLE_LIFE_S;
  const apnsEnvironment: ApnsEnvironment = d.apnsEnvironment;
  const handles = await Promise.all(Array.from({ length: d.handles }, () => sealHandle(config.ring, { expiresAt: handleExpiresAt, apnsEnvironment, appId, token: d.apnsToken })));
  return { handles, handleExpiresAt };
}

type Context = { config: Config; now: number; anchor: TrustAnchor; fetch: ApnsFetch; sendDeadlineMs: number };

/** § 6.2. */
async function challengeRoute(body: Uint8Array, { config, now }: Context): Promise<Response> {
  if (body.length > 0) jsonObject(body);
  return json(200, await issueChallenge(config.ring, now));
}

/** § 6.3, in order. */
async function attestRoute(body: Uint8Array, { config, now, anchor }: Context): Promise<Response> {
  // 1. At most 16 KB (read before), and three strings.
  const f = strings(jsonObject(body), "keyId", "attestation", "clientData");
  // 2. Client data, and its challenge.
  const d = await checkClientData(config, f.clientData, now);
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
  const { handles, handleExpiresAt } = await sealHandles(config, d, a.appId, now);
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
async function mintRoute(body: Uint8Array, { config, now }: Context): Promise<Response> {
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
  const d = await checkClientData(config, f.clientData, now);
  // 5. The handles, and the attested key re-sealed for another 365 days under the current secret.
  const { handles, handleExpiresAt } = await sealHandles(config, d, key.appId, now);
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

/** § 8: one push per device, and an answer for every pair. */
async function pushRoute(body: Uint8Array, { config, now, fetch, sendDeadlineMs }: Context): Promise<Response> {
  const pairs = pushPairs(body);
  const result = await push(pairs, {
    ring: config.ring,
    appIds: config.appIds,
    now,
    sendBudget: config.sendBudget,
    maxOpen: config.maxOpen,
    providerToken: config.providerTokens.at(now),
    fetch,
    deadlineMs: sendDeadlineMs,
  });
  return json(200, result);
}

const ROUTES: Record<Route, (body: Uint8Array, ctx: Context) => Promise<Response>> = {
  challenge: challengeRoute,
  attest: attestRoute,
  mint: mintRoute,
  push: pushRoute,
};

/** `application/json`, in any case, with or without parameters. */
function isJson(request: Request): boolean {
  const type = request.headers.get("content-type");
  return type !== null && type.split(";")[0].trim().toLowerCase() === "application/json";
}

/** Which route a path names under the mount, or the refusal for it (§ 6.1). */
function route(pathname: string, basePath: string): Route | Response {
  const prefix = `${basePath}/`;
  if (!pathname.startsWith(prefix)) return refuse("not_found");
  const m = /^v([0-9]+)\/(.*)$/.exec(pathname.slice(prefix.length));
  if (!m) return refuse("not_found");
  if (m[1] !== "1") return refuse("unknown_version", { supported: SUPPORTED_VERSIONS });
  return Object.hasOwn(ROUTES, m[2]) ? (m[2] as Route) : refuse("not_found");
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
        const r = route(new URL(request.url).pathname, config.basePath);
        if (r instanceof Response) return r;
        if (request.method !== "POST" || !isJson(request)) return refuse("method_not_allowed");
        const body = await readBody(request, LIMITS[r]);
        return await ROUTES[r](body, { config, now: deps.now(), anchor: deps.anchor, fetch: deps.fetch, sendDeadlineMs: deps.sendDeadlineMs });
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
