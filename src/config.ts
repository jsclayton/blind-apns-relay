// The relay's configuration (PROTOCOL.md § 13, § 20), and its check. When any setting fails the check, every route
// answers `503 unavailable` and nothing is sealed, opened or sent, so a setting that fails the check never
// makes a handle or an attested key look dead. One that passes it still can: § 2.2 lists those mistakes.
// The settings that only v2 reads are the exception: one that fails its check does so to the v2 routes alone.
//
// The check runs once per isolate for a given set of settings: the parsed configuration is kept in memory
// until the settings change. Nothing is ever written anywhere.

import { ProviderTokens } from "./apns.ts";
import { type AttestPolicy, INVALID_CATEGORIES } from "./appattest.ts";
import { decodeBase64, decodeBase64url } from "./base64.ts";
import { isCompact, parseObject } from "./compact-json.ts";
import { readSealConfig, type SealRing } from "./seal.ts";

/** A Worker setting: a string from a secret or a variable, or a JSON value from `vars`. */
type Setting = string | number | boolean | undefined;

/** The Worker's settings, as § 13 and § 20 name them. */
export type Env = {
  APP_IDS?: Setting;
  SEAL_KEY_CURRENT?: Setting;
  SEAL_KEY_PREVIOUS?: Setting;
  SEAL_KEYS_RETIRED?: Setting;
  APNS_KEY?: Setting;
  APNS_KEY_ID?: Setting;
  APNS_TEAM_ID?: Setting;
  ALLOW_DEVELOPMENT?: Setting;
  ALLOWED_CATEGORIES?: Setting;
  ALLOW_NO_CATEGORY?: Setting;
  SEND_BUDGET?: Setting;
  MAX_OPEN?: Setting;
  BASE_PATH?: Setting;
  VERSIONS?: Setting;
  PUSH_TYPES?: Setting;
  SEALED_ONLY?: Setting;
  OUTER_ALERT?: Setting;
};

/** A route version this relay can serve (§ 10). */
export type Version = 1 | 2;

/** The settings that only v2 reads (§ 20). */
export type V2Settings = {
  /** The push types taken, or `*` for any. */
  pushTypes: ReadonlySet<string> | "*";
  sealedOnly: boolean;
  /** The one outer `alert`, as compact JSON. */
  outerAlert: string | null;
};

export type Config = {
  ring: SealRing;
  /** The listed app IDs, each with the SHA-256 an attestation's rpIdHash would carry. */
  apps: readonly { appId: string; rpIdHash: Uint8Array }[];
  appIds: ReadonlySet<string>;
  policy: AttestPolicy;
  /** The APNs provider tokens, signed with `APNS_KEY` under `APNS_KEY_ID` and `APNS_TEAM_ID` (§ 7). */
  providerTokens: ProviderTokens;
  teamId: string;
  sendBudget: number;
  maxOpen: number;
  /** The mount, `""` or a path such as `/apns` with no trailing slash. */
  basePath: string;
  /** The route versions served, in order. */
  versions: readonly Version[];
  /** Null when one of them is out of form: the v2 routes then answer `503 unavailable`. */
  v2: V2Settings | null;
};

export const DEFAULTS = {
  ALLOWED_CATEGORIES: "2,4",
  ALLOW_DEVELOPMENT: "false",
  ALLOW_NO_CATEGORY: "true",
  SEND_BUDGET: "48",
  MAX_OPEN: "100",
  BASE_PATH: "",
  VERSIONS: "1",
  PUSH_TYPES: "background",
  SEALED_ONLY: "false",
} as const;

const KEYS = [
  "APP_IDS",
  "SEAL_KEY_CURRENT",
  "SEAL_KEY_PREVIOUS",
  "SEAL_KEYS_RETIRED",
  "APNS_KEY",
  "APNS_KEY_ID",
  "APNS_TEAM_ID",
  "ALLOW_DEVELOPMENT",
  "ALLOWED_CATEGORIES",
  "ALLOW_NO_CATEGORY",
  "SEND_BUDGET",
  "MAX_OPEN",
  "BASE_PATH",
  "VERSIONS",
  "PUSH_TYPES",
  "SEALED_ONLY",
  "OUTER_ALERT",
] as const satisfies readonly (keyof Env)[];

const TEAM_ID = /^[A-Z0-9]{10}$/;
const KEY_ID = /^[A-Z0-9]{10}$/;
const BUNDLE_ID = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/;
const BASE_PATH = /^(?:\/[A-Za-z0-9._~-]+)*$/;
const PUSH_TYPES = /^[a-z]+(?:,[a-z]+)*$/;
const VERSIONS: ReadonlyMap<string, readonly Version[]> = new Map([
  ["1", [1]],
  ["1,2", [1, 2]],
]);
const encoder = new TextEncoder();

const text = (v: Setting): string | undefined => (v === undefined ? undefined : String(v));

function flag(v: Setting, fallback: string): boolean | null {
  const s = text(v) ?? fallback;
  return s === "true" ? true : s === "false" ? false : null;
}

function positiveInteger(v: Setting, fallback: string): number | null {
  const s = text(v) ?? fallback;
  if (!/^[1-9][0-9]{0,8}$/.test(s)) return null;
  return Number(s);
}

/** Integers from 1 to 255, comma-separated: the form of `ALLOWED_CATEGORIES` and `SEAL_KEYS_RETIRED`. */
function byteList(s: string): Set<number> | null {
  const out = new Set<number>();
  for (const p of s.split(",").map((p) => p.trim())) {
    if (!/^[1-9][0-9]{0,2}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.add(n);
  }
  return out;
}

/** `ALLOWED_CATEGORIES`: a list with none of Apple's invalid values in it. */
function categories(v: Setting): Set<number> | null {
  const out = byteList(text(v) ?? DEFAULTS.ALLOWED_CATEGORIES);
  return out && [...out].some((n) => INVALID_CATEGORIES.has(n)) ? null : out;
}

/** `SEAL_KEYS_RETIRED`: the IDs of the seal keys retired for good (§ 2.1). Absent, there are none. */
function retiredKeys(v: Setting): Set<number> | null {
  const s = text(v);
  return s === undefined ? new Set() : byteList(s);
}

/** `APP_IDS`: `TEAMID.bundle.id`, comma-separated, each under the APNs key's own team. */
function appIdList(v: Setting, teamId: string): string[] | null {
  const s = text(v);
  if (s === undefined) return null;
  const out: string[] = [];
  for (const raw of s.split(",")) {
    const id = raw.trim();
    const dot = id.indexOf(".");
    if (dot < 0 || id.slice(0, dot) !== teamId || !BUNDLE_ID.test(id.slice(dot + 1))) return null;
    if (encoder.encode(id).length > 255) return null;
    if (!out.includes(id)) out.push(id);
  }
  return out.length ? out : null;
}

/**
 * `APNS_KEY`: the `.p8`'s base64 body (line breaks allowed), which must import as a P-256 signing key. Its
 * private scalar, read through WebCrypto's JWK export, signs the provider token deterministically (§ 7).
 */
async function apnsScalar(v: Setting): Promise<Uint8Array | null> {
  const s = text(v);
  if (s === undefined) return null;
  const der = decodeBase64(s.replace(/\s+/g, ""));
  if (!der) return null;
  try {
    const key = await crypto.subtle.importKey("pkcs8", der, { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
    const jwk = (await crypto.subtle.exportKey("jwk", key)) as JsonWebKey;
    const scalar = typeof jwk.d === "string" ? decodeBase64url(jwk.d) : null;
    return scalar?.length === 32 ? scalar : null;
  } catch {
    return null;
  }
}

/** `OUTER_ALERT`: a JSON object in the one form that a checked payload can hold it in. */
function isOuterAlert(s: string): boolean {
  const alert = parseObject(s);
  return alert !== null && isCompact(s, alert);
}

/** § 20's check on the settings that only v2 reads. Null when one is out of form, or needed and missing. */
function v2Settings(env: Env): V2Settings | null {
  const types = text(env.PUSH_TYPES) ?? DEFAULTS.PUSH_TYPES;
  if (types !== "*" && !PUSH_TYPES.test(types)) return null;
  const pushTypes = types === "*" ? types : new Set(types.split(","));
  const sealedOnly = flag(env.SEALED_ONLY, DEFAULTS.SEALED_ONLY);
  if (sealedOnly === null) return null;
  const outerAlert = text(env.OUTER_ALERT) ?? null;
  if (outerAlert !== null && !isOuterAlert(outerAlert)) return null;
  const backgroundAlone = pushTypes !== "*" && pushTypes.size === 1 && pushTypes.has("background");
  if (sealedOnly && !backgroundAlone && outerAlert === null) return null;
  return { pushTypes, sealedOnly, outerAlert };
}

async function sha256(s: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(s)));
}

/** § 13's check. The configuration, or null when any setting fails it. */
export async function checkConfig(env: Env): Promise<Config | null> {
  const retired = retiredKeys(env.SEAL_KEYS_RETIRED);
  if (!retired) return null;
  const ring = readSealConfig({ SEAL_KEY_CURRENT: text(env.SEAL_KEY_CURRENT), SEAL_KEY_PREVIOUS: text(env.SEAL_KEY_PREVIOUS) }, retired);
  if (!ring) return null;
  const teamId = text(env.APNS_TEAM_ID);
  if (teamId === undefined || !TEAM_ID.test(teamId)) return null;
  const apnsKeyId = text(env.APNS_KEY_ID);
  if (apnsKeyId === undefined || !KEY_ID.test(apnsKeyId)) return null;
  const ids = appIdList(env.APP_IDS, teamId);
  if (!ids) return null;
  const allowDevelopment = flag(env.ALLOW_DEVELOPMENT, DEFAULTS.ALLOW_DEVELOPMENT);
  const allowNoCategory = flag(env.ALLOW_NO_CATEGORY, DEFAULTS.ALLOW_NO_CATEGORY);
  const allowedCategories = categories(env.ALLOWED_CATEGORIES);
  if (allowDevelopment === null || allowNoCategory === null || !allowedCategories) return null;
  const sendBudget = positiveInteger(env.SEND_BUDGET, DEFAULTS.SEND_BUDGET);
  const maxOpen = positiveInteger(env.MAX_OPEN, DEFAULTS.MAX_OPEN);
  if (sendBudget === null || maxOpen === null) return null;
  const basePath = text(env.BASE_PATH) ?? DEFAULTS.BASE_PATH;
  if (!BASE_PATH.test(basePath)) return null;
  const versions = VERSIONS.get(text(env.VERSIONS) ?? DEFAULTS.VERSIONS);
  if (!versions) return null;
  const scalar = await apnsScalar(env.APNS_KEY);
  if (!scalar) return null;
  const apps = await Promise.all(ids.map(async (appId) => ({ appId, rpIdHash: await sha256(appId) })));
  return {
    ring,
    apps,
    appIds: new Set(ids),
    policy: { allowDevelopment, allowedCategories, allowNoCategory },
    providerTokens: new ProviderTokens(scalar, apnsKeyId, teamId),
    teamId,
    sendBudget,
    maxOpen,
    basePath,
    versions,
    v2: v2Settings(env),
  };
}

let cached: { settings: string; config: Promise<Config | null> } | undefined;

/** The configuration for these settings, checked once per isolate while they stay the same. */
export function readConfig(env: Env): Promise<Config | null> {
  const settings = JSON.stringify(KEYS.map((k) => text(env[k]) ?? null));
  if (cached?.settings !== settings) cached = { settings, config: checkConfig(env) };
  return cached.config;
}
