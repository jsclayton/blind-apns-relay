// An instance type-checks the library's source with a `tsconfig.json` of its own, which loads the Workers types alone
// (README, "Import the relay at a pinned version"). Here `npm run lint` has Node's types too, and they take code that
// an instance's lint refuses. So this checks the source as an instance does, with the README's own files.

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

const ROOT = join(import.meta.dirname, "..");

test("the README's instance passes its own lint", (t) => {
  const blocks = [...readFileSync(join(ROOT, "README.md"), "utf8").matchAll(/^```(\w+)\n([^]*?)^```$/gm)];
  const tsconfig = blocks.find(([, , text]) => text.includes('"compilerOptions"'))![2];
  const worker = blocks.find(([, language]) => language === "ts")![2];
  assert.match(worker, /from "blind-apns-relay"/);
  // Inside the repository, so that the types and the library's own dependency are found.
  mkdirSync(join(ROOT, ".scratch"), { recursive: true });
  const dir = mkdtempSync(join(ROOT, ".scratch", "instance-"));
  t.after(() => rmSync(dir, { recursive: true }));
  mkdirSync(join(dir, "src"));
  writeFileSync(join(dir, "tsconfig.json"), tsconfig);
  writeFileSync(join(dir, "src", "index.ts"), worker.replace("blind-apns-relay", "../../../src/index.ts"));
  // SIGKILL, because a `tsc` that is stuck outlives the default SIGTERM, and the wait for it would have no end.
  const r = spawnSync(join(ROOT, "node_modules", ".bin", "tsc"), ["--noEmit", "-p", dir], { encoding: "utf8", timeout: 60_000, killSignal: "SIGKILL" });
  assert.ifError(r.error);
  assert.equal(r.status, 0, r.stdout + r.stderr);
});
