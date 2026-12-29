// Do an attestation and a push fit Workers Free's 10 ms of CPU? Measured in Node, which runs the same WebCrypto and
// the same code.
//
// These figures are diagnostics, not the gate. The real 10 ms gate is the Workers dashboard's CPU time for each
// route after a deploy. Node's figures depend on the machine: a shared CI runner's core is two to three times slower
// than a developer's laptop, and Node's WebCrypto adds thread-pool hops that a Worker doesn't have. So:
//
// - In-process cases assert on CPU (`process.cpuUsage()`, every thread of the process), which a busy neighbour
//   on the runner doesn't inflate, against `WARM_BOUND_MS`, twice the limit: wide enough for a slow core, and
//   still a check against a change that multiplies the work.
// - Fresh-process cases include V8 compiling the code, and their wall time swings with the runner, so they only
//   report. What the fresh-process push guarded, P-256's tables built at load, is checked by counting the curve's
//   point operations instead (the last test), which is exact on any machine.
//
// - Warm: the median of many verifications of a real production attestation (node-app-attest's, a P-384 root
//   and a P-384/SHA-256 leaf link, as every App Attest chain has), and of whole attest requests (the
//   attestation, the attested key's seal and 20 handles).
// - Cold: the first attestation in a fresh process, after the Worker's module has loaded (Apple's root is
//   parsed then, as at a Worker's start).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import type { ApnsFetch } from "../src/apns.ts";
import { APPLE_ROOT, verifyAttestation } from "../src/appattest.ts";
import { HANDLE_LIFE_S, openHandle, sealHandle } from "../src/handle.ts";
import { readSealConfig } from "../src/seal.ts";
import { keyFromLabel, makeAssertion, makeAttestation, makeAuthority, sha256, utf8 } from "./attest-kit.ts";
import { APP_ID, ENV, NOW, relay } from "./relay-env.ts";
import { ALERT, handleOf, senderKey, signed, V2 } from "./v2-kit.ts";
import { toB64url } from "./vectors.ts";

const LIMIT_MS = 10;
/** The bound for a warm case's CPU, at p50. See the note above: the dashboard, not this, is the gate. */
const WARM_BOUND_MS = 2 * LIMIT_MS;
const fixtureFile = join(import.meta.dirname, "fixtures/app-attest/attestation-production.json");
const FIXTURE_APP_ID = "V8H6LQ9448.io.uebelacker.AppAttestExample";
const FIXTURE_AT = "2024-02-07T00:00:00Z";

function stats(samples: number[]) {
  const s = [...samples].sort((a, b) => a - b);
  const at = (q: number) => s[Math.min(s.length - 1, Math.floor(q * s.length))];
  return { n: s.length, p50: +at(0.5).toFixed(3), p90: +at(0.9).toFixed(3), max: +s[s.length - 1].toFixed(3) };
}

/** Wall and CPU samples, in ms. `time` runs `f` once and, unless `keep` is false (a warm-up), records both. */
function sampler() {
  const wall: number[] = [];
  const cpu: number[] = [];
  return {
    async time<T>(f: () => Promise<T>, keep = true): Promise<T> {
      const t0 = performance.now();
      const c0 = process.cpuUsage();
      const r = await f();
      const c = process.cpuUsage(c0);
      if (keep) {
        wall.push(performance.now() - t0);
        cpu.push((c.user + c.system) / 1000);
      }
      return r;
    },
    stats: () => ({ wall: stats(wall), cpu: stats(cpu) }),
  };
}

/** The limit for one fresh process, which takes well under a second. Three in a row stay under a minute. */
const FRESH_LIMIT_MS = 15_000;

/**
 * Runs `script` in a fresh Node process and returns the JSON it prints. The wait blocks this whole process, so the test
 * runner's own time limit can't end it: a process that hangs is killed here, and the error names `what` it measured.
 */
function inFreshProcess(what: string, script: string): unknown {
  let out: string;
  try {
    out = execFileSync(process.execPath, ["--input-type=module", "-e", script], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: FRESH_LIMIT_MS,
      killSignal: "SIGKILL",
    });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ETIMEDOUT") throw error;
    throw new Error(`${what}: the fresh process hung, and was killed after ${FRESH_LIMIT_MS / 1000} s`, { cause: error });
  }
  return JSON.parse(out);
}

test("timing: a warm attestation, and a warm attest request", async (t) => {
  const f = JSON.parse(readFileSync(fixtureFile, "utf8"));
  const input = {
    attestation: new Uint8Array(Buffer.from(f.attestation, "base64")),
    clientDataHash: sha256(new Uint8Array(Buffer.from(f.challenge, "base64"))),
    keyId: new Uint8Array(Buffer.from(f.keyId, "base64")),
    apps: [{ appId: FIXTURE_APP_ID, rpIdHash: sha256(utf8(FIXTURE_APP_ID)) }],
    policy: { allowDevelopment: false, allowedCategories: new Set([2, 4]), allowNoCategory: true },
    now: Date.parse(FIXTURE_AT) / 1000,
    anchor: APPLE_ROOT,
  };
  const samples = sampler();
  for (let i = 0; i < 220; i++) assert.ok((await samples.time(() => verifyAttestation(input), i >= 20)).ok);
  const attestation = samples.stats();
  t.diagnostic(`a production attestation, warm, ms: ${JSON.stringify(attestation)}`);

  const authority = await makeAuthority(NOW);
  const key = await keyFromLabel("P-256", "blind-relay tests: an App Attest key");
  const post = relay(authority.anchor);
  const route = sampler();
  for (let i = 0; i < 120; i++) {
    const challenge = (await post("/v1/challenge")).body!.challenge as string;
    const clientData = JSON.stringify({ v: 1, challenge, apnsToken: "ab".repeat(32), apnsEnvironment: "production", handles: 20 });
    const { attestation: a, keyId } = await makeAttestation({ authority, key, clientDataHash: sha256(utf8(clientData)), appId: APP_ID, now: NOW });
    const body = JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(a), clientData });
    const res = await route.time(() => post("/v1/attest", { body }), i >= 20);
    assert.equal(res.status, 200);
  }
  const request = route.stats();
  t.diagnostic(`a whole attest request (20 handles), warm, ms: ${JSON.stringify(request)}`);

  assert.ok(attestation.cpu.p50 < WARM_BOUND_MS, `attestation CPU p50 ${attestation.cpu.p50} ms`);
  assert.ok(request.cpu.p50 < WARM_BOUND_MS, `attest request CPU p50 ${request.cpu.p50} ms`);
});

test("timing: the first attestation in a fresh process", (t) => {
  const script = `
    const { APPLE_ROOT, verifyAttestation } = await import(${JSON.stringify(join(import.meta.dirname, "../src/appattest.ts"))});
    const { readFileSync } = await import("node:fs");
    const { createHash } = await import("node:crypto");
    const f = JSON.parse(readFileSync(${JSON.stringify(fixtureFile)}, "utf8"));
    const appId = ${JSON.stringify(FIXTURE_APP_ID)};
    const input = {
      attestation: new Uint8Array(Buffer.from(f.attestation, "base64")),
      clientDataHash: new Uint8Array(createHash("sha256").update(Buffer.from(f.challenge, "base64")).digest()),
      keyId: new Uint8Array(Buffer.from(f.keyId, "base64")),
      apps: [{ appId, rpIdHash: new Uint8Array(createHash("sha256").update(appId).digest()) }],
      policy: { allowDevelopment: false, allowedCategories: new Set([2, 4]), allowNoCategory: true },
      now: Date.parse(${JSON.stringify(FIXTURE_AT)}) / 1000,
      anchor: APPLE_ROOT,
    };
    const times = [];
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      const r = await verifyAttestation(input);
      times.push(performance.now() - t0);
      if (!r.ok) throw new Error("refused");
    }
    process.stdout.write(JSON.stringify(times.map((x) => +x.toFixed(3))));
  `;
  const runs = Array.from({ length: 3 }, () => inFreshProcess("the first attestation", script) as number[]);
  // A fresh Node process also compiles the verifier on its first call, which a Worker's isolate shares with
  // its start. A report only: wall time in a fresh process depends on the runner.
  t.diagnostic(`fresh process, first three attestations, ms: ${JSON.stringify(runs)}`);
});

// ---------- push ----------
//
// The largest batch: 100 pairs, each a different device, so every pair is opened and the whole window is sent.
// Apple's stand-in answers at once, so the time measured is the relay's own work: CPU, as Workers count it.

const pushBody = async (n: number) => {
  const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string, SEAL_KEY_PREVIOUS: ENV.SEAL_KEY_PREVIOUS as string })!;
  const blob = toB64url(new Uint8Array(481).fill(0x5a));
  const pairs = [];
  for (let i = 0; i < n; i++) {
    const token = new Uint8Array(32).fill(i + 1);
    pairs.push({ handle: await sealHandle(ring, { expiresAt: NOW + HANDLE_LIFE_S, apnsEnvironment: "production", appId: APP_ID, token }), blob });
  }
  return JSON.stringify({ pairs });
};
const instantApple: ApnsFetch = () => Promise.resolve(new Response(null, { status: 200 }));

test("timing: a warm push of 100 pairs, at Free's window of 48 and at a window of 100", async (t) => {
  const body = await pushBody(100);
  const results: Record<string, ReturnType<ReturnType<typeof sampler>["stats"]>> = {};
  for (const budget of ["48", "100"]) {
    const env = { ...ENV, SEND_BUDGET: budget };
    const post = relay(APPLE_ROOT, NOW, { fetch: instantApple });
    const samples = sampler();
    for (let i = 0; i < 120; i++) {
      const r = await samples.time(() => post("/v1/push", { body, env }), i >= 20);
      assert.equal(r.status, 200);
      assert.equal((r.body!.answers as string[]).filter((a) => a === "accepted").length, Number(budget));
    }
    results[budget] = samples.stats();
    t.diagnostic(`a push of 100 pairs, window ${budget}, warm, ms: ${JSON.stringify(results[budget])}`);
  }
  for (const [budget, s] of Object.entries(results)) assert.ok(s.cpu.p50 < WARM_BOUND_MS, `window ${budget}: push CPU p50 ${s.cpu.p50} ms`);
});

// ---------- push at v2 ----------
//
// Each keyed notification costs an Ed25519 check over its whole payload, and every check comes before the first push
// (PROTOCOL.md § 20). The README's advice on MAX_OPEN comes from a measurement in `workerd`. This one is Node's, and a
// report only: test/v2-push.test.ts counts the checks instead, which is exact on any machine.

const pushV2Body = async (n: number, bytes: number) => {
  const head = `{"aps":{"alert":"`;
  const payload = `${head}${"x".repeat(bytes - head.length - 3)}"}}`;
  const notifications = [];
  for (let i = 0; i < n; i++) {
    const key = senderKey(`timing ${i}`);
    notifications.push(signed({ handle: await handleOf(`timing ${i}`, key), headers: ALERT, payload }, key));
  }
  return JSON.stringify({ notifications });
};

test("timing: a warm v2 push of 25 and 100 keyed notifications, at a small and at a full payload", async (t) => {
  const env = { ...V2, SEND_BUDGET: "100" };
  const post = relay(APPLE_ROOT, NOW, { fetch: instantApple });
  for (const bytes of [300, 4096]) {
    for (const n of [25, 100]) {
      const body = await pushV2Body(n, bytes);
      const samples = sampler();
      for (let i = 0; i < 15; i++) {
        const r = await samples.time(() => post("/v2/push", { body, env }), i >= 5);
        assert.deepEqual((r.body!.results as { status: number }[]).map((x) => x.status), Array(n).fill(200));
      }
      t.diagnostic(`a v2 push of ${n} keyed notifications of ${bytes} bytes, warm, ms: ${JSON.stringify(samples.stats())}`);
    }
  }
});

test("timing: a warm v2 mint for 20 senders' keys", async (t) => {
  const authority = await makeAuthority(NOW);
  const key = await keyFromLabel("P-256", "blind-relay tests: an App Attest key");
  const post = relay(authority.anchor);
  const senderKeys = Array.from({ length: 20 }, (_, i) => toB64url(senderKey(`timing ${i}`).publicKey));
  const clientDataOf = async () => JSON.stringify({ v: 2, challenge: (await post("/v2/challenge", { env: V2 })).body!.challenge, apnsToken: "ab".repeat(32), apnsEnvironment: "production", senderKeys });
  const attest = sampler();
  const mint = sampler();
  for (let i = 0; i < 60; i++) {
    const clientData = await clientDataOf();
    const { attestation, keyId } = await makeAttestation({ authority, key, clientDataHash: sha256(utf8(clientData)), appId: APP_ID, now: NOW });
    const attested = await attest.time(() => post("/v2/attest", { env: V2, body: JSON.stringify({ keyId: toB64url(keyId), attestation: toB64url(attestation), clientData }) }), i >= 20);
    assert.equal(attested.status, 200);
    const assertion = toB64url(await makeAssertion({ key, clientDataHash: sha256(utf8(clientData)), appId: APP_ID }));
    const minted = await mint.time(() => post("/v2/mint", { env: V2, body: JSON.stringify({ attestedKey: attested.body!.attestedKey, assertion, clientData }) }), i >= 20);
    assert.equal(minted.status, 200);
  }
  t.diagnostic(`a v2 attest with 20 keys, warm, ms: ${JSON.stringify(attest.stats())}`);
  t.diagnostic(`a v2 mint with 20 keys, warm, ms: ${JSON.stringify(mint.stats())}`);
  for (const [name, s] of [["attest", attest.stats()], ["mint", mint.stats()]] as const) assert.ok(s.cpu.p50 < WARM_BOUND_MS, `v2 ${name}: CPU p50 ${s.cpu.p50} ms`);
});

test("timing: opening 100 handles on a ring that has derived no key yet, and on a warm one", async (t) => {
  // The configuration, and its ring, live once per isolate (src/config.ts), so a ring derives each purpose's key
  // once per isolate, not once per request. This measures what that first derivation costs.
  const body = JSON.parse(await pushBody(100)) as { pairs: { handle: string }[] };
  const at = { now: NOW, appIds: new Set([APP_ID]) };
  const fresh = sampler();
  const warm = sampler();
  const openAll = async (ring: NonNullable<ReturnType<typeof readSealConfig>>) => {
    for (const p of body.pairs) assert.ok((await openHandle(ring, p.handle, at)).ok);
  };
  for (let i = 0; i < 60; i++) {
    const ring = readSealConfig({ SEAL_KEY_CURRENT: ENV.SEAL_KEY_CURRENT as string })!;
    for (const sample of [fresh, warm]) await sample.time(() => openAll(ring), i >= 10);
  }
  t.diagnostic(`100 handles, a ring's first use, ms: ${JSON.stringify(fresh.stats())}`);
  t.diagnostic(`100 handles, a warm ring, ms: ${JSON.stringify(warm.stats())}`);
  assert.ok(fresh.stats().cpu.p50 < WARM_BOUND_MS, `100 handles, a ring's first use: CPU p50 ${fresh.stats().cpu.p50} ms`);
});

test("timing: the first push in a fresh process", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "blind-apns-relay-timing-"));
  t.after(() => rmSync(dir, { recursive: true }));
  const bodyFile = join(dir, "body.json");
  writeFileSync(bodyFile, await pushBody(100));
  const script = `
    const { makeHandler } = await import(${JSON.stringify(join(import.meta.dirname, "../src/index.ts"))});
    const { APPLE_ROOT } = await import(${JSON.stringify(join(import.meta.dirname, "../src/appattest.ts"))});
    const { ENV, NOW } = await import(${JSON.stringify(join(import.meta.dirname, "relay-env.ts"))});
    const { readFileSync } = await import("node:fs");
    const body = readFileSync(${JSON.stringify(bodyFile)}, "utf8");
    const handler = makeHandler({ anchor: APPLE_ROOT, now: () => NOW, fetch: () => Promise.resolve(new Response(null, { status: 200 })), sendDeadlineMs: 30000 });
    const times = [];
    for (let i = 0; i < 3; i++) {
      const request = new Request("https://relay.example.com/apns/v1/push", { method: "POST", headers: { "content-type": "application/json" }, body });
      const t0 = performance.now();
      const r = await handler.fetch(request, ENV);
      await r.text();
      times.push(performance.now() - t0);
      if (r.status !== 200) throw new Error("status " + r.status);
    }
    process.stdout.write(JSON.stringify(times.map((x) => +x.toFixed(3))));
  `;
  const runs = Array.from({ length: 3 }, () => inFreshProcess("the first push", script) as number[]);
  t.diagnostic(`fresh process, first three pushes of 100 pairs (the first checks the configuration, derives the handle key and signs the window's token), ms: ${JSON.stringify(runs)}`);
  // A report only. A fresh Node process also compiles the code on its first call, which a Worker's isolate
  // shares with its start, and its wall time swings with the runner: a laptop's first push takes about 14 ms,
  // a CI runner's about 30 to 80. The ratio to the same process's warm pushes swung too (3.3 to 11), so it can't be a
  // check either. The next test checks what it guarded.
  const ratios = runs.map((r) => +(r[0] / Math.min(r[1], r[2])).toFixed(1));
  t.diagnostic(`fresh process, each run's first push over its faster warm push: ${JSON.stringify(ratios)}`);
});

test("P-256's tables are built when src/apns.ts loads, so the first signature costs what every later one does", (t) => {
  // Left lazy, noble builds P-256's base-point tables at the first signature, about 20 ms of CPU inside the
  // first push an isolate serves (src/apns.ts). This checks the precompute without a clock: it counts the
  // curve's point operations (the calls to noble's `Point.add` and `Point.double`) during the module's load and
  // during each of three signatures, in a fresh process.
  //
  // Why count calls: noble 2.4.0 keeps the tables in a private WeakMap and freezes `Point.prototype`, so a test
  // can neither look at the table nor wrap the methods. V8's precise coverage counts every call without touching
  // the code. A signature's count is exact: noble's constant-time multiply does one addition per window,
  // whatever the scalar or the blinding. So the check gives the same answer on any machine, under any load.
  //
  // With the precompute: the load does the table's operations, and every signature does the same 97 additions.
  // Without it: the load does none, the first signature builds the table (2,145 additions and 65 doublings), and
  // later ones do 65 additions each.
  const script = `
    const { Session } = await import("node:inspector/promises");
    const session = new Session();
    session.connect();
    await session.post("Profiler.enable");
    await session.post("Profiler.startPreciseCoverage", { callCount: true, detailed: false });
    // The point operations since the last call: taking the coverage resets its counts.
    const take = async () => {
      const { result } = await session.post("Profiler.takePreciseCoverage");
      let ops = 0;
      for (const script of result)
        if (script.url.endsWith("/@noble/curves/abstract/weierstrass.js"))
          for (const f of script.functions) if (f.functionName === "add" || f.functionName === "double") ops += f.ranges[0].count;
      return ops;
    };
    await take();
    const { signEs256 } = await import(${JSON.stringify(join(import.meta.dirname, "../src/apns.ts"))});
    const load = await take();
    const scalar = new Uint8Array(32).fill(7);
    const signatures = [];
    for (let i = 0; i < 3; i++) {
      signEs256(scalar, new TextEncoder().encode("a provider token " + i));
      signatures.push(await take());
    }
    process.stdout.write(JSON.stringify({ load, signatures }));
  `;
  const { load, signatures } = inFreshProcess("the curve's point operations", script) as { load: number; signatures: number[] };
  t.diagnostic(`P-256 point operations: loading src/apns.ts ${load}; each of three signatures ${JSON.stringify(signatures)}`);
  // Each signature must do some: otherwise noble no longer calls these methods, and the counts prove nothing.
  for (const n of signatures) assert.ok(n > 0, "a signature did no point operation that this test can see");
  assert.deepEqual(signatures, [signatures[1], signatures[1], signatures[1]], "the first signature did more curve work than later ones: it built P-256's tables");
  assert.ok(load > 0, "loading src/apns.ts built no P-256 table");
});
