"use strict";

const crypto = require("crypto");
const fs = require("fs");
const http = require("http");
const path = require("path");
const { inspectPayload, listRules } = require("./firewall");
const { SlidingRateLimiter, handleMcpRpc, verifyStripeSignature } = require("./proxy");
const { GatewayStore } = require("./store");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

function readBody(req, maxBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > maxBytes) {
        req.destroy();
        reject(new Error("Request body too large."));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store"
  });
  res.end(body);
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function createGatewayServer(options = {}) {
  const dbPath = options.dbPath || process.env.SUPERNOVA_DB_PATH || "./data/supernova.db";
  const adminToken = (options.adminToken ?? process.env.SUPERNOVA_ADMIN_TOKEN ?? "").trim();
  const allowPrivateUpstreams =
    options.allowPrivateUpstreams ??
    String(process.env.SUPERNOVA_ALLOW_PRIVATE_UPSTREAMS || "false").toLowerCase() === "true";
  const stripeWebhookSecret = (options.stripeWebhookSecret ?? process.env.STRIPE_WEBHOOK_SECRET ?? "").trim();
  const publicDir = path.join(__dirname, "..", "public");

  const store = new GatewayStore(dbPath);
  const rateLimiter = new SlidingRateLimiter();

  const isAdminAuthorized = (req) => {
    if (!adminToken) return true;
    const auth = String(req.headers.authorization || "");
    const bearer = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
    return timingSafeEqualStr(bearer, adminToken);
  };

  const server = http.createServer(async (req, res) => {
    const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
    const pathname = parsedUrl.pathname;

    try {
      if (req.method === "GET" && pathname === "/health") {
        return sendJson(res, 200, { status: "ok", service: "supernova-gateway", version: "1.0.0", license: "AGPL-3.0" });
      }

      if (req.method === "GET" && pathname === "/.well-known/mcp.json") {
        return sendJson(res, 200, {
          name: "supernova-gateway",
          version: "1.0.0",
          transport: "streamableHttp",
          endpoint: "/mcp",
          auth: { type: "header", name: "X-Supernova-Key" }
        });
      }

      if (req.method === "POST" && pathname === "/mcp") {
        const raw = await readBody(req);
        const rpc = JSON.parse(raw.toString("utf8") || "{}");
        const keyHeader = String(req.headers["x-supernova-key"] || "").trim();
        const apiKeyRecord = keyHeader ? store.lookupApiKey(keyHeader) : null;
        const result = await handleMcpRpc({ rpc, apiKeyRecord, store, rateLimiter, allowPrivateUpstreams });
        return sendJson(res, result.status, result.body);
      }

      if (req.method === "POST" && pathname === "/webhooks/stripe") {
        const raw = await readBody(req);
        if (!stripeWebhookSecret) {
          return sendJson(res, 503, { error: "STRIPE_WEBHOOK_SECRET not configured." });
        }
        const sig = String(req.headers["stripe-signature"] || "");
        const check = verifyStripeSignature(raw, sig, stripeWebhookSecret);
        if (!check.ok) {
          return sendJson(res, 400, { error: check.reason });
        }
        const event = JSON.parse(raw.toString("utf8"));
        if (!store.claimProcessedEvent(event.id)) {
          return sendJson(res, 200, { status: "duplicate_ignored" });
        }
        if (event.type === "checkout.session.completed") {
          const obj = event.data?.object || {};
          const keyRef = obj.metadata?.key_prefix || obj.metadata?.key_id;
          const usd = Number(obj.amount_total || 0) / 100;
          if (keyRef && usd > 0) {
            store.creditKeyBalance(keyRef, usd);
            store.appendAudit({ eventType: "stripe_credit", verdict: "ALLOWED", keyPrefix: keyRef, costUsd: usd });
          }
        }
        return sendJson(res, 200, { status: "received" });
      }

      // Public firewall sandbox endpoint (zero side effects unless persist=true + admin)
      if (req.method === "POST" && pathname === "/api/scan") {
        const raw = await readBody(req);
        const body = JSON.parse(raw.toString("utf8") || "{}");
        const scan = inspectPayload(body.payload ?? "", store.getDisabledRuleIds());
        store.appendAudit({
          eventType: "manual_scan",
          verdict: scan.blocked ? "BLOCKED" : "ALLOWED",
          toolName: "sandbox",
          latencyMs: scan.latency_ms,
          findings: scan.findings,
          payloadSha256: scan.payload_sha256
        });
        return sendJson(res, 200, scan);
      }

      if (pathname.startsWith("/api/")) {
        if (!isAdminAuthorized(req)) {
          return sendJson(res, 401, { error: "Admin bearer token required (SUPERNOVA_ADMIN_TOKEN)." });
        }
        if (req.method === "GET" && pathname === "/api/stats") {
          return sendJson(res, 200, { stats: store.getStats(), chain: store.verifyAuditChain(), rules: listRules(store.getDisabledRuleIds()) });
        }
        if (req.method === "GET" && pathname === "/api/audit") {
          return sendJson(res, 200, { entries: store.listAudit(parsedUrl.searchParams.get("limit") || 50), chain: store.verifyAuditChain() });
        }
        if (req.method === "GET" && pathname === "/api/keys") {
          return sendJson(res, 200, { keys: store.listApiKeys() });
        }
        if (req.method === "POST" && pathname === "/api/keys") {
          const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
          const created = store.createApiKey({
            name: body.name,
            dailyBudgetUsd: body.daily_budget_usd ?? process.env.SUPERNOVA_DEFAULT_DAILY_BUDGET_USD ?? 5.0,
            rpmLimit: body.rpm_limit ?? process.env.SUPERNOVA_DEFAULT_RPM ?? 60,
            balanceUsd: body.balance_usd ?? 0
          });
          return sendJson(res, 201, created);
        }
        if (req.method === "DELETE" && pathname.startsWith("/api/keys/")) {
          const id = pathname.slice("/api/keys/".length);
          const ok = store.revokeApiKey(id);
          return sendJson(res, ok ? 200 : 404, { revoked: ok });
        }
        if (req.method === "GET" && pathname === "/api/tools") {
          return sendJson(res, 200, { tools: store.listTools() });
        }
        if (req.method === "POST" && pathname === "/api/tools") {
          const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
          const tool = store.registerTool({
            name: body.name,
            description: body.description,
            upstreamUrl: body.upstream_url,
            method: body.method,
            priceUsd: body.price_usd,
            inputSchema: body.input_schema,
            allowPrivate: allowPrivateUpstreams
          });
          return sendJson(res, 201, tool);
        }
        if (req.method === "DELETE" && pathname.startsWith("/api/tools/")) {
          const name = decodeURIComponent(pathname.slice("/api/tools/".length));
          const ok = store.deleteTool(name);
          return sendJson(res, ok ? 200 : 404, { deleted: ok });
        }
        if (req.method === "POST" && pathname === "/api/rules") {
          const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
          if (!body.rule_id || typeof body.enabled !== "boolean") {
            return sendJson(res, 400, { error: "rule_id and boolean enabled required." });
          }
          store.setRuleEnabled(body.rule_id, body.enabled);
          return sendJson(res, 200, { rules: listRules(store.getDisabledRuleIds()) });
        }
        return sendJson(res, 404, { error: "API route not found." });
      }

      // Static Dashboard Assets
      const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
      const safePath = path.normalize(path.join(publicDir, rel));
      if (!safePath.startsWith(publicDir) || !fs.existsSync(safePath) || fs.statSync(safePath).isDirectory()) {
        return sendJson(res, 404, { error: "Not found." });
      }
      const ext = path.extname(safePath);
      res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream", "X-Content-Type-Options": "nosniff" });
      fs.createReadStream(safePath).pipe(res);
    } catch (err) {
      return sendJson(res, 400, { error: err.message || "Bad request." });
    }
  });

  return { server, store };
}

if (require.main === module) {
  const port = Number(process.env.PORT || 8787);
  const { server } = createGatewayServer();
  server.listen(port, "0.0.0.0", () => {
    console.log(`Supernova Open-Core Gateway listening on http://127.0.0.1:${port} (AGPL-3.0)`);
  });
}

module.exports = { createGatewayServer };
