import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "../src/index.ts";
import { ENV } from "./relay-env.ts";

test("the Worker with no settings answers every request 503 unavailable", async () => {
  for (const [method, path] of [["GET", "/"], ["POST", "/v1/push"], ["POST", "/apns/v1/challenge"]]) {
    const response = await worker.fetch(new Request(`https://relay.example.com${path}`, { method }), {});
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: "unavailable" });
  }
});

test("the Worker serves a challenge at its mount, with its own clock", async () => {
  const before = Math.floor(Date.now() / 1000);
  const response = await worker.fetch(new Request("https://relay.example.com/apns/v1/challenge", { method: "POST", headers: { "content-type": "application/json" } }), ENV);
  assert.equal(response.status, 200);
  const body = (await response.json()) as { challenge: string; expiresAt: number };
  assert.ok(body.expiresAt >= before + 120 && body.expiresAt <= Math.floor(Date.now() / 1000) + 120);
});
