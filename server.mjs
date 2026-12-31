import http from "node:http";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const PUBLIC_DIR = path.join(__dirname, "public");

const SECURITY_HEADERS = {
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'"
};

const BANNED_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const VALID_USERS = new Set(["usr_maya_01", "usr_devon_02"]);
const WEBHOOK_SECRET = "flex_column_demo_signing_key_v1";

const BILL_RESOURCES = {
  rent_devon_9821: { owner: "usr_devon_02", scope: "member", pms: "Yardi Voyager" },
  rent_maya_4410: { owner: "usr_maya_01", scope: "member", pms: "AppFolio" },
  pms_yardi_880: { owner: "svc_treasury_admin", scope: "admin", pms: "Yardi Voyager" }
};

function hasBannedKeys(obj) {
  if (!obj || typeof obj !== "object") return false;
  for (const key of Object.keys(obj)) {
    if (BANNED_KEYS.has(key)) return true;
    if (typeof obj[key] === "object" && hasBannedKeys(obj[key])) return true;
  }
  return false;
}

function createInitialState() {
  return {
    idorBlocked: 28,
    doublePayouts: 0,
    seenSettlementKeys: new Set(["settle_rent_4410_2026_12"]),
    prChecks: [
      { id: "pr_1842", title: "PR #1842: Add Flex Everyday partial bill-split reschedule route", status: "fail", detail: "Missing server-side owner_user_id check on PATCH /v1/bills/:billId/schedule." },
      { id: "pr_1841", title: "PR #1841: Yardi Breeze webhook HMAC-SHA256 signature verification", status: "pass", detail: "Uses crypto.timingSafeEqual with 300s timestamp replay window." },
      { id: "pr_1839", title: "PR #1839: Column N.A. rent payout idempotency key constraint", status: "pass", detail: "Enforces UNIQUE(idempotency_key) in Postgres settlement_events table." }
    ]
  };
}

let state = createInitialState();
const rateBuckets = new Map();

function checkRateLimit(ip) {
  const now = Date.now();
  const entry = rateBuckets.get(ip) || { count: 0, resetAt: now + 60_000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 60_000;
  }
  entry.count += 1;
  rateBuckets.set(ip, entry);
  return entry.count <= 120;
}

function sendJson(res, statusCode, payload) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...SECURITY_HEADERS
  });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", chunk => {
      raw += chunk;
      if (raw.length > 64 * 1024) reject(new Error("BODY_TOO_LARGE"));
    });
    req.on("end", () => {
      if (!raw) return resolve({});
      try {
        const parsed = JSON.parse(raw);
        if (hasBannedKeys(parsed)) return reject(new Error("INVALID_KEYS"));
        resolve(parsed);
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function serializeState() {
  return {
    idorBlocked: state.idorBlocked,
    doublePayouts: state.doublePayouts,
    prChecks: state.prChecks
  };
}

export function signWebhookPayload(payloadStr) {
  return crypto.createHmac("sha256", WEBHOOK_SECRET).update(payloadStr).digest("hex");
}

export function createAppServer() {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = url.pathname;
    const ip = String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "local").split(",")[0].trim();

    if (pathname.startsWith("/api/") && !checkRateLimit(ip)) {
      return sendJson(res, 429, { error: "Rate limit exceeded" });
    }

    if (req.method === "GET" && pathname === "/api/health") {
      return sendJson(res, 200, {
        status: "ok",
        service: "flex-appsec-guard",
        timestamp: new Date().toISOString()
      });
    }

    if (req.method === "GET" && pathname === "/api/state") {
      return sendJson(res, 200, serializeState());
    }

    if (req.method === "POST" && pathname === "/api/authz/probe") {
      try {
        const body = await readJsonBody(req);
        const caller = String(body.caller || "");
        const target = String(body.target || "");
        if (!VALID_USERS.has(caller) || !BILL_RESOURCES[target]) {
          return sendJson(res, 400, { error: "Invalid caller or target resource" });
        }

        const spec = BILL_RESOURCES[target];
        const authorized = spec.scope === "member" && spec.owner === caller;
        if (authorized) {
          return sendJson(res, 200, {
            http_status: 200,
            authorized: true,
            rule: "BOLA_OWNER_MATCH",
            session_sub: caller,
            resource_owner: spec.owner,
            pms_partner: spec.pms,
            action: "COMMITTED",
            reason: `Session ${caller} matches resource owner ${spec.owner}. Split-bill reschedule allowed cleanly.`,
            state: serializeState()
          });
        }

        state.idorBlocked += 1;
        return sendJson(res, 200, {
          http_status: 403,
          authorized: false,
          rule: spec.scope === "admin" ? "RBAC_ADMIN_REQUIRED" : "BOLA_OWNER_MATCH",
          session_sub: caller,
          resource_owner: spec.owner,
          pms_partner: spec.pms,
          action: "DENIED_AND_LOGGED",
          reason: spec.scope === "admin"
            ? `Member session ${caller} cannot invoke treasury PMS payout route. Blocked by server-side RBAC check.`
            : `Cross-tenant IDOR blocked: ${caller} tried to access ${target} owned by ${spec.owner}.`,
          state: serializeState()
        });
      } catch (err) {
        const status = err.message === "BODY_TOO_LARGE" ? 413 : 400;
        return sendJson(res, status, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/webhook/verify") {
      try {
        const body = await readJsonBody(req);
        const idempotencyKey = String(body.idempotencyKey || "settle_rent_4410_2026_12").slice(0, 80);
        const tamper = body.tamper === true;
        const canonical = JSON.stringify({ idempotencyKey, amountCents: 140000, pms: "AppFolio" });
        const expectedSig = signWebhookPayload(canonical);
        const providedSig = tamper ? "0".repeat(expectedSig.length) : expectedSig;

        const expectedBuf = Buffer.from(expectedSig, "hex");
        const providedBuf = Buffer.from(providedSig, "hex");
        const sigValid = expectedBuf.length === providedBuf.length && crypto.timingSafeEqual(expectedBuf, providedBuf);

        if (!sigValid) {
          return sendJson(res, 401, {
            http_status: 401,
            hmac_sha256: "SIGNATURE_MISMATCH",
            timing_safe_compare: false,
            action: "REJECTED_BEFORE_LEDGER"
          });
        }

        if (state.seenSettlementKeys.has(idempotencyKey)) {
          return sendJson(res, 200, {
            http_status: 200,
            idempotency_key: idempotencyKey,
            hmac_sha256: "VERIFIED (timingSafeEqual)",
            duplicate_detected: true,
            payout_executed: false,
            note: "Duplicate settlement webhook safely ignored; $0 double payout."
          });
        }

        state.seenSettlementKeys.add(idempotencyKey);
        return sendJson(res, 200, {
          http_status: 200,
          idempotency_key: idempotencyKey,
          hmac_sha256: "VERIFIED (timingSafeEqual)",
          duplicate_detected: false,
          payout_executed: true,
          note: "Settlement committed once ($1,400.00 to AppFolio PMC)."
        });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/ci/fix") {
      try {
        const body = await readJsonBody(req);
        const prId = String(body.prId || "pr_1842");
        const pr = state.prChecks.find(p => p.id === prId);
        if (!pr) return sendJson(res, 404, { error: "PR not found" });
        pr.status = "pass";
        pr.detail = "Added requireOwner(req.session.sub, bill.owner_user_id) + regression test; CI gate green.";
        return sendJson(res, 200, { fixed: true, pr, state: serializeState() });
      } catch (err) {
        return sendJson(res, 400, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/reset") {
      state = createInitialState();
      return sendJson(res, 200, { reset: true, state: serializeState() });
    }

    if (req.method === "GET") {
      const filePath = pathname === "/" ? path.join(PUBLIC_DIR, "index.html") : path.join(PUBLIC_DIR, path.basename(pathname));
      if (fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        const ext = path.extname(filePath);
        const contentType = ext === ".html" ? "text/html; charset=utf-8" : "text/plain; charset=utf-8";
        res.writeHead(200, { "Content-Type": contentType, ...SECURITY_HEADERS });
        return fs.createReadStream(filePath).pipe(res);
      }
    }

    return sendJson(res, 404, { error: "Not found" });
  });
}

const server = createAppServer();

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const port = Number(process.env.PORT || 3042);
  server.listen(port, () => {
    console.log(`flex-appsec-guard listening on http://localhost:${port}`);
  });
}

export default server;
