// The vectors of ending a handle (PROTOCOL.md § 21), which make-vectors.ts writes to ../vectors/ended.json and checks.
// Here too, every key, secret, IV and token is the first bytes of SHA-256 of a label, made for these vectors alone.

import * as L from "./lib.ts";
import { type Apple, type Handle, kit, type LookUp, type Note, openHandle, packHandle2, relay, type Settings } from "./v2.ts";

const { b64url, hex, testBytes, utf8, concat, u8, unb64url } = L;
const { NOW, APP_ID, BUNDLE, LIFE, CURRENT, STRANGER, RETIRED, token, signer, sealHandle, sign, open, alert, quiet, shown, silent } = kit;
/** How many of the self-checks below failed. */
export let failures = 0;
const must = (ok: unknown, what: string) => { if (!ok) { failures++; console.error(`FAIL ended: ${what}`); } };
const same = (a: unknown, b: unknown, what: string) => must(JSON.stringify(a) === JSON.stringify(b), `${what}\n  got  ${JSON.stringify(a)}\n  want ${JSON.stringify(b)}`);

// ---------- § 21.1: what the relay keeps ----------

const DAY = 86400, LABEL = "blind-relay/ended/v1";
const fingerprint = (handle: string) => hex(L.sha256(concat(utf8(LABEL), unb64url(handle))));
const untilOf = (expiresAt: number) => (Math.floor(expiresAt / DAY) + 1) * DAY;
const midnight = untilOf(NOW);
const untils = [NOW + LIFE, NOW + 365 * DAY, midnight - 1, midnight, midnight + 1].map((expiresAt) => ({ expiresAt, until: untilOf(expiresAt) }));
must(untils.every(({ expiresAt, until }) => until > expiresAt && until - expiresAt <= DAY && until % DAY === 0), "until is the first midnight after the handle expires");

// ---------- the handles ----------

// The previous seal secret too, as during a rotation.
const PREVIOUS = { id: 1, secret: testBytes("blind-relay test vectors: seal secret, key ID 1") };
const ring: L.Keyring = new Map([[CURRENT.id, CURRENT.secret], [PREVIOUS.id, PREVIOUS.secret]]);
const senders = { A: signer("ended A"), A2: signer("ended A2"), B: signer("ended B"), C: signer("ended C") };
const base = { expiresAt: NOW + LIFE, apnsEnv: "production" as const, appId: APP_ID };
const phoneA = token("ended phone A"), phoneB = token("ended phone B"), phoneC = token("ended phone C");
const fields = {
  A: { ...base, token: phoneA, key: senders.A.pub }, A2: { ...base, token: phoneA, key: senders.A2.pub }, B: { ...base, token: phoneB, key: senders.B.pub }, C: { ...base, token: phoneC, key: senders.C.pub }, old: { ...base, token: phoneB, key: null },
} satisfies Record<string, Handle>;
const H = { A: await sealHandle(fields.A, "ended A"), A2: await sealHandle(fields.A2, "ended A2"), B: await sealHandle(fields.B, "ended B"), C: await sealHandle(fields.C, "ended C"), old: await sealHandle(fields.old, "ended old") };

// ---------- § 21.2: `end` ----------

type StoreCall = { call: "add"; fingerprint: string; until: number } | { call: "look up"; fingerprints: string[] };
async function endRoute(body: string, storeFails: boolean) {
  const storeCalls: StoreCall[] = [];
  const end = (status: number, error?: string) => ({ storeCalls, status, answer: error ? { error } : {} });
  if (utf8(body).length > 4096) return end(413, "too_large");
  let r: any;
  try { r = JSON.parse(body); } catch { return end(400, "bad_request"); }
  if (typeof r?.handle !== "string" || typeof r.apnsToken !== "string" || !/^([0-9a-f]{2}){1,255}$/.test(r.apnsToken)) return end(400, "bad_request");
  let h: L.Handle;
  try {
    const p = (await L.open(ring, "handle", unb64url(r.handle), [RETIRED.id])).plaintext;
    if (p[0] > 2) return end(503, "unavailable");
    // Layout 2 is layout 1 with a key of 32 bytes at its end.
    h = L.unpackHandle(p[0] === 2 ? concat(u8(1), p.subarray(1, -32)) : p);
  } catch (e) {
    return e instanceof L.SealError && (e.code === "newer_version" || e.code === "unknown_key") ? end(503, "unavailable") : end(200);
  }
  if (NOW > h.expiresAt) return end(200);
  storeCalls.push(hex(h.token) === r.apnsToken ? { call: "add", fingerprint: fingerprint(r.handle), until: untilOf(h.expiresAt) } : { call: "look up", fingerprints: [fingerprint(r.handle)] });
  return storeFails ? end(503, "unavailable") : end(200);
}
const endCases: Record<string, unknown>[] = [];
async function end(name: string, handle: unknown, of: Uint8Array | string, want: string, calls: "add" | "look up" | null, storeFails = false) {
  const request = { handle, apnsToken: typeof of === "string" ? of : hex(of) }, got = await endRoute(JSON.stringify(request), storeFails);
  same("error" in got.answer ? `${got.status} ${got.answer.error}` : `${got.status}`, want, `end '${name}'`);
  same(got.storeCalls[0]?.call ?? null, calls, `what '${name}' asks the store`);
  endCases.push({ name, request, ...(storeFails && { storeFails }), ...got });
}
const GONE_APP = "ZYXWV98765.com.example.other", layoutA = packHandle2(fields.A);
const flipped = unb64url(H.A); flipped[40] ^= 1;
const newerSeal = unb64url(H.A); newerSeal[0] = 2;
const unlisted = await sealHandle({ ...fields.A, appId: GONE_APP }, "ended unlisted"), expired = await sealHandle({ ...fields.A, expiresAt: NOW - 1 }, "ended expired"), stranger = await sealHandle(fields.A, "ended stranger", STRANGER), lastSecond = await sealHandle({ ...fields.A, expiresAt: NOW }, "ended last second");
await end("a keyed handle", H.A, phoneA, "200", "add");
await end("the same again: nothing changes", H.A, phoneA, "200", "add");
await end("a keyless handle", H.old, phoneB, "200", "add");
await end("a handle under the previous seal secret", await sealHandle(fields.A, "ended previous", PREVIOUS), phoneA, "200", "add");
await end("in its last second", lastSecond, phoneA, "200", "add");
await end("a handle for an app that is no longer listed: it may be listed again", unlisted, phoneA, "200", "add");
await end("another device's token: the same answer, and the handle goes on working", H.A, phoneB, "200", "look up");
await end("expired", expired, phoneA, "200", null);
await end("changed", b64url(flipped), phoneA, "200", null);
await end("not base64url", H.A + "=", phoneA, "200", null);
await end("a retired key ID", await sealHandle(fields.A, "ended retired", RETIRED), phoneA, "200", null);
await end("a key ID the relay doesn't hold", stranger, phoneA, "503 unavailable", null);
await end("a newer seal version", b64url(newerSeal), phoneA, "503 unavailable", null);
await end("a newer layout", await sealHandle(fields.A, "ended layout 3", CURRENT, concat(u8(3), layoutA.subarray(1))), phoneA, "503 unavailable", null);
await end("the store fails", H.A, phoneA, "503 unavailable", "add", true);
await end("the store fails, and the token is another's: the same answer", H.A, phoneB, "503 unavailable", "look up", true);
await end("the store fails, and the handle is dead: it isn't asked", expired, phoneA, "200", null, true);
await end("a token in capitals", H.A, hex(phoneA).toUpperCase(), "400 bad_request", null);
await end("an empty token", H.A, "", "400 bad_request", null);
await end("a handle that is a number", 5, phoneA, "400 bad_request", null);
{
  const request = { handle: H.A, apnsToken: hex(phoneA), more: 1 }, got = await endRoute(JSON.stringify(request), false);
  same([got.status, got.storeCalls.length], [200, 1], "a field that nobody knows is ignored");
  endCases.push({ name: "a field that nobody knows is ignored", request, ...got });
}
const requestRefusals: Record<string, unknown>[] = [];
for (const [name, body, want, make] of [["not JSON", "x", "400 bad_request"], ["null", "null", "400 bad_request"], ["no token", JSON.stringify({ handle: H.A }), "400 bad_request"], ["over 4 KB", JSON.stringify({ handle: "A".repeat(4096), apnsToken: hex(phoneA) }), "413 too_large", "the first case's request with a handle of 4,096 × \"A\""]]) {
  const { status, answer } = await endRoute(body!, false);
  same("error" in answer ? `${status} ${answer.error}` : `${status}`, want, `end '${name}'`);
  requestRefusals.push({ name, ...(make ? { make } : { body }), status, answer });
}

// ---------- § 21.3: a push ----------

/** Its notes would be the batch's before it, which says what is sent when the list can be read. */
const SAME = "the same batch, and the list can't be read";
const list = [H.A, H.old, unlisted].map(fingerprint);
/** A store that holds `list`, or fails, and writes down each look. */
function store(fails: boolean): { looks: string[][]; lookUp: LookUp } {
  const looks: string[][] = [];
  return { looks, lookUp: (handles) => { looks.push(handles.map(fingerprint)); return fails ? null : new Set(handles.filter((h) => list.includes(fingerprint(h)))); } };
}
const by = (x: "A" | "A2" | "B" | "C", payload = shown, headers: Record<string, string> = alert): Note => sign({ handle: H[x], headers, payload }, senders[x].seed);
const settings: Settings = { ...open, sendBudget: 2, maxOpen: 11 };
type Row = [name: string, note: Note, listRead: string, listFails: string];
const rows: Row[] = [
  ["phone A by an ended handle", by("A"), "handle_dead", "try_again 60"],
  ["phone A by another handle, which wasn't ended: sent", by("A2"), "200", "try_again 60"],
  ["an ended handle, with a signature that is wrong too: the handle comes first", { ...by("A"), signature: "abc" }, "handle_dead", "try_again 60"],
  ["an ended keyless handle, and a payload of the wrong form", { handle: H.old, headers: quiet, payload: "{" }, "handle_dead", "try_again 60"],
  ["a handle that doesn't open: the list isn't asked about it", { ...by("A"), handle: H.A + "=" }, "handle_dead", "handle_dead"],
  ["a handle under a key ID the relay doesn't hold: the list isn't asked about it", { ...by("A"), handle: stranger }, "try_again 60", "try_again 60"],
  ["a handle of a newer seal version: the same", { ...by("A"), handle: b64url(newerSeal) }, "try_again 60", "try_again 60"],
  ["an ended handle whose app is no longer listed: dead before the list is asked", { ...by("A"), handle: unlisted }, "handle_dead", "handle_dead"],
  ["phone B: sent. An ended handle took no place in the window", by("B"), "200", "try_again 60"],
  ["phone C: past the window", by("C"), "try_again 0", "try_again 60"],
  ["a signature that is wrong, on a handle that wasn't ended", { ...by("C"), signature: "abc" }, "signature", "try_again 60"],
  ["an ended handle past MAX_OPEN: never opened, and the list isn't asked about it", by("A"), "try_again 0", "try_again 0"],
];
const word = (r: Record<string, unknown>) => `${r.error ?? r.status}${r.retryAfter === undefined ? "" : ` ${r.retryAfter}`}`;
async function pushV2(name: string, list: [string, Note, string][], s: Settings, fails: boolean, looks: number, onePerDevice = false) {
  const st = store(fails), request = { notifications: list.map(([, n]) => n), ...(onePerDevice && { onePerDevice }) };
  const { apple, answer } = await relay(request, s, {}, st.lookUp);
  same(answer.results.map(word), list.map(([, , w]) => w), `v2 push '${name}'`);
  same(st.looks.length, looks, `looks in '${name}'`);
  if (fails) same(apple.length, 0, `nothing is sent in '${name}'`);
  return { name, route: "/v2/push", settings: s, ...(fails && { storeFails: true }), request, ...(name !== SAME && { notes: list.map(([n]) => n) }), looks: st.looks, appleRequests: apple, response: answer };
}
const onePhone: [string, Note, string][] = [["phone A by an ended handle", by("A", silent, quiet), "handle_dead"], ["phone A by the other: sent, and it doesn't take the dead one's answer", by("A2", silent, quiet), "200"]];
const pushes: Record<string, unknown>[] = [
  await pushV2("a batch with ended handles in it", rows.map(([n, note, w]) => [n, note, w]), settings, false, 1),
  await pushV2(SAME, rows.map(([n, note, , w]) => [n, note, w]), settings, true, 1),
  await pushV2("one push for each device", onePhone, open, false, 1, true),
  await pushV2("no handle opens: the list isn't asked, so it can't fail", [["not base64url", { ...by("A"), handle: H.A + "=" }, "handle_dead"], ["expired", { ...by("A"), handle: expired }, "handle_dead"]], open, true, 0),
];

/** § 8.3 with § 21.3's look, for pairs whose devices Apple answers with 200. */
async function pushV1(name: string, list: [note: string, handle: string, blob: string, want: string][], s: { sendBudget: number; maxOpen: number }, fails: boolean, retryAfter: number) {
  const st = store(fails), pairs = list.map(([, handle, blob]) => ({ handle, blob })), opened = await Promise.all(pairs.slice(0, s.maxOpen).map((p) => openHandle(p.handle)));
  const live = pairs.filter((_, i) => typeof opened[i] === "object").map((p) => p.handle), ended = live.length ? st.lookUp(live) : new Set<string>();
  const appleRequests: Record<string, unknown>[] = [], sent = new Set<string>();
  let passed = 0, wait = 0;
  const again = (seconds: number) => { wait = Math.max(wait, seconds); return "again"; };
  const answers = pairs.map(({ handle, blob }, i) => {
    const h = opened[i];
    if (h === undefined) return again(0);
    if (typeof h === "string") return h === "try_again" ? again(60) : "gone";
    if (!ended) return again(60);
    if (ended.has(handle)) return "gone";
    let bytes: Uint8Array;
    try { bytes = unb64url(blob); } catch { return "refused"; }
    if (bytes.length < 1 || bytes.length > L.MAX_BLOB_BYTES) return "refused";
    if (++passed > s.sendBudget) return again(0);
    if (!sent.has(hex(h.token))) appleRequests.push({ pair: i, url: `https://${L.APNS_HOST[h.apnsEnv]}/3/device/${hex(h.token)}`, body: L.apnsPayload(bytes) });
    sent.add(hex(h.token));
    return "accepted";
  });
  same(answers, list.map(([, , , w]) => w), `v1 push '${name}'`);
  same(wait, retryAfter, `retryAfter in v1 '${name}'`);
  if (fails) same(appleRequests.length, 0, `nothing is sent in v1 '${name}'`);
  return { name, route: "/v1/push", settings: s, ...(fails && { storeFails: true }), request: { pairs }, ...(name !== SAME && { notes: list.map(([n]) => n) }), looks: st.looks, appleRequests, response: { answers, retryAfter: wait } };
}
const blob = b64url(testBytes("blind-relay test vectors: ended blob"));
const pairs: [string, string, string, string, string][] = [
  ["phone A by an ended keyed handle", H.A, blob, "gone", "again"],
  ["phone A by another handle: sent", H.A2, blob, "accepted", "again"],
  ["an ended keyless handle", H.old, blob, "gone", "again"],
  ["an ended handle with an empty blob: the handle comes first", H.A, "", "gone", "again"],
  ["an empty blob on a handle that wasn't ended", H.C, "", "refused", "again"],
  ["expired: the list isn't asked about it", expired, blob, "gone", "gone"],
  ["under a key ID the relay doesn't hold: the list isn't asked about it", stranger, blob, "again", "again"],
  ["a newer seal version: the same", b64url(newerSeal), blob, "again", "again"],
  ["phone B by a handle that wasn't ended: sent", H.B, blob, "accepted", "again"],
];
pushes.push(await pushV1("a batch with ended handles in it", pairs.map(([n, h, b, w]) => [n, h, b, w]), { sendBudget: 48, maxOpen: 100 }, false, 60));
pushes.push(await pushV1(SAME, pairs.map(([n, h, b, , w]) => [n, h, b, w]), { sendBudget: 48, maxOpen: 100 }, true, 60));

// ---------- § 20: the two settings ----------

type Env = { ENDED_HANDLES?: string; HANDLE_DAYS?: string };
/** The life of a new handle in seconds, or null when a setting is out of form: `503` on every route. */
function lifeOf(env: Env): number | null {
  const ends = env.ENDED_HANDLES ?? "false", days = env.HANDLE_DAYS ?? "60";
  if (!["true", "false"].includes(ends) || !/^[1-9][0-9]{0,2}$/.test(days) || Number(days) < 60 || Number(days) > 365 || (Number(days) > 60 && ends !== "true")) return null;
  return Number(days) * DAY;
}
const settingsCases = ([
  ["neither", {}, 60], ["the list alone", { ENDED_HANDLES: "true" }, 60], ["a year", { ENDED_HANDLES: "true", HANDLE_DAYS: "365" }, 365], ["61 days", { ENDED_HANDLES: "true", HANDLE_DAYS: "61" }, 61], ["60 days without the list", { HANDLE_DAYS: "60" }, 60],
  ["61 days without the list", { HANDLE_DAYS: "61" }, null], ["a year, and the list is turned off", { ENDED_HANDLES: "false", HANDLE_DAYS: "365" }, null], ["366 days", { ENDED_HANDLES: "true", HANDLE_DAYS: "366" }, null], ["59 days", { ENDED_HANDLES: "true", HANDLE_DAYS: "59" }, null],
  ["a leading zero", { ENDED_HANDLES: "true", HANDLE_DAYS: "090" }, null], ["a fraction", { ENDED_HANDLES: "true", HANDLE_DAYS: "90.5" }, null], ["empty", { ENDED_HANDLES: "true", HANDLE_DAYS: "" }, null], ["another word", { ENDED_HANDLES: "yes" }, null], ["an empty flag", { ENDED_HANDLES: "" }, null],
] as [string, Env, number | null][]).map(([name, settings, days]) => { const life = lifeOf(settings); same(life, days && days * DAY, `settings '${name}'`); return { name, settings, ...(life ? { expect: "ok", handleExpiresAt: NOW + life } : { expect: "503 on every route" }) }; });

export const vector = {
  about: "Ending a handle (PROTOCOL.md § 21), with Apple and the store stubbed. The relay's clock is `now`, and ENDED_HANDLES is `true` but where a case says otherwise.",
  now: NOW, listedAppIds: [APP_ID], ring: { current: { keyId: CURRENT.id, secretHex: hex(CURRENT.secret) }, previous: { keyId: PREVIOUS.id, secretHex: hex(PREVIOUS.secret) } }, retiredKeyIds: [RETIRED.id],
  fingerprint: { label: LABEL, handle: H.A, handleBytesHex: hex(unb64url(H.A)), fingerprint: fingerprint(H.A), untils },
  end: { about: "`storeCalls`: what the relay asks the store before it answers.", cases: endCases, requestRefusals },
  pushes: { about: `The list holds \`list\`. \`looks\`: each look at it, with what is asked; there is never more than one. \`appleRequests\` leaves out the headers that v2.json and push.json show. Apple answers each with 200. The cases at \`/v1/push\` hold whatever VERSIONS says. The bundle ID is ${BUNDLE}.`, list, cases: pushes },
  settingsCases: { about: "§ 20. `handleExpiresAt`: that of a handle made at `now`.", cases: settingsCases },
  notServed: { about: "An instance with VERSIONS `1,2` and ENDED_HANDLES off.", settings: {}, routes: ["/v2/end"], status: 404, error: "not_found" },
  versions1: { about: "An instance with VERSIONS `1` and ENDED_HANDLES on: it serves no `end`. The cases at `/v1/push` hold here too, since the list may have been filled before.", settings: { VERSIONS: "1", ENDED_HANDLES: "true" }, routes: ["/v2/end"], status: 404, error: "unknown_version", supported: [1] },
};
