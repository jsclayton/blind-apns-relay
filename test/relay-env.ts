// The Worker settings the route tests run under: the vectors' seal secrets and test APNs key, and the
// vectors' made-up app ID. Nothing here is a real key.

import type { Env } from "../src/config.ts";
import { type ApnsFetch, SEND_DEADLINE_MS } from "../src/apns.ts";
import { type Dependencies, type HostContext, makeHandler } from "../src/index.ts";
import type { TrustAnchor } from "../src/appattest.ts";
import { loadVector, toB64, unhex } from "./vectors.ts";

type Ring = { current: { keyId: number; secretHex: string }; previous: { keyId: number; secretHex: string } };
const ring = loadVector<{ ring: Ring }>("handle.json").ring;
const jwt = loadVector<{ key: { p8: string } }>("jwt.json");

export const NOW = 1796151700;
export const APP_ID = "ABCDE12345.com.example.pushapp";
export const OTHER_LISTED_APP_ID = "ABCDE12345.com.example.second";
export const BASE = "https://relay.example.com/apns";

// Test keys only: the vectors' seal secrets and APNs key, made for the vectors and never used anywhere real.
export const SEAL_KEY_CURRENT = `${ring.current.keyId}:${toB64(unhex(ring.current.secretHex))}`;
export const SEAL_KEY_PREVIOUS = `${ring.previous.keyId}:${toB64(unhex(ring.previous.secretHex))}`;
export const APNS_KEY = jwt.key.p8.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");

/** Every setting § 13 checks, valid, with the vectors' policy (the defaults). */
export const ENV: Env = {
  APP_IDS: APP_ID,
  SEAL_KEY_CURRENT,
  SEAL_KEY_PREVIOUS,
  APNS_KEY,
  APNS_KEY_ID: "TESTKEY123",
  APNS_TEAM_ID: "ABCDE12345",
  BASE_PATH: "/apns",
};

/** With no stand-in for Apple, a test never reaches the network: every send fails, and answers `again`. */
const noApple: ApnsFetch = () => Promise.reject(new TypeError("no stand-in for Apple"));

export type Answer = { status: number; body: Record<string, unknown> | null; text: string; headers: Headers };

/** A relay at a fixed clock, trusting `anchor`. `deps` replaces the rest, such as the stand-in for Apple. */
export function relay(anchor: TrustAnchor, now = NOW, deps: Partial<Dependencies> = {}) {
  const handler = makeHandler({ anchor, now: () => now, fetch: noApple, sendDeadlineMs: SEND_DEADLINE_MS, ...deps });
  return async (path: string, init: { method?: string; body?: string | Uint8Array; contentType?: string | null; env?: Env; ctx?: HostContext } = {}): Promise<Answer> => {
    const headers = new Headers();
    if (init.contentType !== null) headers.set("content-type", init.contentType ?? "application/json");
    const request = new Request(`${BASE}${path}`, { method: init.method ?? "POST", headers, body: init.body });
    const response = await handler.fetch(request, init.env ?? ENV, init.ctx);
    const text = await response.text();
    let body: Record<string, unknown> | null = null;
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
    return { status: response.status, body, text, headers: response.headers };
  };
}
