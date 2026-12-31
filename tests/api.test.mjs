import test from "node:test";
import assert from "node:assert/strict";
import { createAppServer } from "../server.mjs";

let server;
let baseUrl;

test.before(async () => {
  server = createAppServer();
  await new Promise(resolve => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

test.after(async () => {
  await new Promise(resolve => server.close(resolve));
});

test("GET /api/health returns ok with strict security headers", async () => {
  const res = await fetch(`${baseUrl}/api/health`);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("x-frame-options"), "DENY");
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
  const data = await res.json();
  assert.equal(data.status, "ok");
  assert.equal(data.service, "flex-appsec-guard");
});

test("POST /api/authz/probe blocks cross-tenant IDOR on Flex Rent split", async () => {
  await fetch(`${baseUrl}/api/reset`, { method: "POST" });
  const res = await fetch(`${baseUrl}/api/authz/probe`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ caller: "usr_maya_01", target: "rent_devon_9821" })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.authorized, false);
  assert.equal(data.http_status, 403);
  assert.equal(data.rule, "BOLA_OWNER_MATCH");
});

test("POST /api/webhook/verify rejects tampered HMAC with 401", async () => {
  const res = await fetch(`${baseUrl}/api/webhook/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idempotencyKey: "settle_rent_4410_2026_12", tamper: true })
  });
  assert.equal(res.status, 401);
  const data = await res.json();
  assert.equal(data.hmac_sha256, "SIGNATURE_MISMATCH");
});

test("POST /api/webhook/verify blocks duplicate settlement replay", async () => {
  const res = await fetch(`${baseUrl}/api/webhook/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ idempotencyKey: "settle_rent_4410_2026_12", tamper: false })
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.duplicate_detected, true);
  assert.equal(data.payout_executed, false);
});

test("POST /api/ci/fix patches PR #1842 and rejects prototype pollution", async () => {
  const bad = await fetch(`${baseUrl}/api/authz/probe`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: '{"caller":"usr_maya_01","__proto__":{"polluted":true}}'
  });
  assert.equal(bad.status, 400);

  const fix = await fetch(`${baseUrl}/api/ci/fix`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ prId: "pr_1842" })
  });
  assert.equal(fix.status, 200);
  const data = await fix.json();
  assert.equal(data.fixed, true);
  assert.equal(data.pr.status, "pass");
});
