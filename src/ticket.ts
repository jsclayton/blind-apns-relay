// The second proof of a token (PROTOCOL.md § 18): what `prove` takes, the ticket it seals, the push that carries the
// ticket, and the count that limits tickets for each token.
//
// The ticket's layout v1, sealed with purpose "ticket":
//
//   a keyless handle's layout v1 (src/handle.ts) | k u8, 1 to 20 | k senders' keys (32 each)

import { bundleIdOf, type Push } from "./apns.ts";
import { decodeBase64url, encodeBase64url } from "./base64.ts";
import { MAX_HANDLES, parseApnsEnvironment, parseApnsToken, parseSenderKeys } from "./client-data.ts";
import { type ApnsEnvironment, type Device, packDevice, unpackDevice } from "./handle.ts";
import { openSeal, seal, type SealRing } from "./seal.ts";
import { SENDER_KEY_BYTES } from "./sender-key.ts";

/** A ticket's life, from the relay's clock at the `prove`. */
export const TICKET_LIFE_S = 3600;
/** The tickets that one token gets in a minute of the relay's clock. */
export const TICKETS_PER_MINUTE = 3;
/** How long the one try to send a ticket may take. */
export const TICKET_DEADLINE_MS = 10_000;

const TICKET_LAYOUT_VERSION = 1;
const NONCE_BYTES = 16;
const MINUTE_S = 60;

export type Ticket = Device & { senderKeys: Uint8Array[] };

export type ProveRequest = {
  appId: string;
  token: Uint8Array;
  apnsEnvironment: ApnsEnvironment;
  senderKeys: Uint8Array[];
  /** The app's own, as it wrote it: base64url of 16 bytes. */
  nonce: string;
};

/** `prove`'s fields, or null when one breaks its form (§ 18.1, step 1): the route then answers `400 bad_request`. */
export function parseProve({ appId, apnsToken, apnsEnvironment: environment, senderKeys: keys, nonce }: Record<string, unknown>): ProveRequest | null {
  const token = parseApnsToken(apnsToken);
  const apnsEnvironment = parseApnsEnvironment(environment);
  const senderKeys = parseSenderKeys(keys);
  if (typeof appId !== "string" || !token || !apnsEnvironment || !senderKeys) return null;
  if (typeof nonce !== "string" || decodeBase64url(nonce)?.length !== NONCE_BYTES) return null;
  return { appId, token, apnsEnvironment, senderKeys, nonce };
}

/** The ticket's layout v1. Throws RangeError for fields the layout can't carry. */
export function packTicket({ senderKeys, ...device }: Ticket): Uint8Array {
  if (senderKeys.length < 1 || senderKeys.length > MAX_HANDLES) throw new RangeError("a ticket has 1 to 20 keys");
  if (senderKeys.some((k) => k.length !== SENDER_KEY_BYTES)) throw new RangeError("a sender's key is 32 bytes");
  const start = packDevice(TICKET_LAYOUT_VERSION, device);
  const out = new Uint8Array(start.length + 1 + SENDER_KEY_BYTES * senderKeys.length);
  out.set(start);
  out[start.length] = senderKeys.length;
  senderKeys.forEach((k, i) => out.set(k, start.length + 1 + SENDER_KEY_BYTES * i));
  return out;
}

/** Parses layout v1 exactly, or null. The caller has read the version. */
function unpackTicket(p: Uint8Array): Ticket | null {
  const start = unpackDevice(p);
  if (!start) return null;
  const { device, end } = start;
  const k = p[end];
  if (!(k >= 1 && k <= MAX_HANDLES) || p.length !== end + 1 + SENDER_KEY_BYTES * k) return null;
  return { ...device, senderKeys: Array.from({ length: k }, (_, i) => p.slice(end + 1 + SENDER_KEY_BYTES * i, end + 1 + SENDER_KEY_BYTES * (i + 1))) };
}

/** Why `handles` refuses a ticket (§ 18.5, step 2), as the route answers it. */
export type TicketRefusal = "ticket_invalid" | "ticket_expired" | "unavailable";

/** Opens a ticket string and checks that it is in date on the relay's clock. */
export async function openTicket(ring: SealRing, ticket: string, now: number): Promise<{ ok: true; ticket: Ticket } | { ok: false; refusal: TicketRefusal }> {
  const sealed = decodeBase64url(ticket);
  if (!sealed) return { ok: false, refusal: "ticket_invalid" };
  const opened = await openSeal(ring, "ticket", sealed);
  if (!opened.ok) return { ok: false, refusal: opened.refusal === "newer_version" ? "unavailable" : "ticket_invalid" };
  const p = opened.plaintext;
  if (p.length > 0 && p[0] > TICKET_LAYOUT_VERSION) return { ok: false, refusal: "unavailable" };
  const unpacked = p[0] === TICKET_LAYOUT_VERSION ? unpackTicket(p) : null;
  if (!unpacked) return { ok: false, refusal: "ticket_invalid" };
  if (now > unpacked.expiresAt) return { ok: false, refusal: "ticket_expired" };
  return { ok: true, ticket: unpacked };
}

/** Seals a new ticket for what `prove` was asked, and makes the push that carries it, byte for byte as § 18.3 has it. */
export async function ticketPush(ring: SealRing, { nonce, ...asked }: ProveRequest, alert: string, now: number): Promise<Push> {
  const ticket = encodeBase64url(await seal(ring, "ticket", packTicket({ ...asked, expiresAt: now + TICKET_LIFE_S })));
  return {
    apnsEnvironment: asked.apnsEnvironment,
    token: asked.token,
    headers: { "apns-push-type": "alert", "apns-priority": "10", "apns-topic": bundleIdOf(asked.appId), "apns-expiration": "0", "apns-collapse-id": "blind-relay-proof" },
    body: `{"aps":{"alert":${alert},"interruption-level":"passive","mutable-content":1},"proof":{"v":1,"nonce":"${nonce}","ticket":"${ticket}"}}`,
  };
}

/** The name under which a token's tickets are counted in this minute of the clock, and when it is over (§ 18.4). */
export async function countOf(ring: SealRing, token: Uint8Array, now: number): Promise<{ name: Uint8Array; until: number }> {
  const minute = Math.floor(now / MINUTE_S) * MINUTE_S;
  const input = new Uint8Array(4 + token.length);
  new DataView(input.buffer).setUint32(0, minute);
  input.set(token, 4);
  return { name: new Uint8Array(await crypto.subtle.sign("HMAC", await ring.countKey(), input)), until: minute + MINUTE_S };
}
