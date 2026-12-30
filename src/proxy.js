"use strict";

const crypto = require("crypto");
const { assertSafeUpstreamUrl, inspectPayload } = require("./firewall");

class SlidingRateLimiter {
  constructor() {
    this.windows = new Map();
  }

  allow(keyId, rpmLimit) {
    const now = Date.now();
    const windowMs = 60_000;
    const prev = (this.windows.get(keyId) || []).filter((ts) => now - ts < windowMs);
    if (prev.length >= rpmLimit) {
      this.windows.set(keyId, prev);
      return false;
    }
    prev.push(now);
    if (this.windows.size >= 2000) {
      for (const [k, hits] of this.windows) {
        if (!hits.some((ts) => now - ts < windowMs)) this.windows.delete(k);
      }
    }
    this.windows.set(keyId, prev);
    return true;
  }
}

function verifyStripeSignature(rawBody, sigHeader, secret, toleranceSec = 300) {
  if (!sigHeader || !secret) return { ok: false, reason: "missing_signature_or_secret" };
  const parts = Object.fromEntries(
    String(sigHeader)
      .split(",")
      .map((kv) => kv.trim().split("="))
      .filter((pair) => pair.length === 2)
  );
  const ts = Number(parts.t);
  const sig = parts.v1;
  if (!Number.isFinite(ts) || !sig) return { ok: false, reason: "malformed_signature_header" };
  if (Math.abs(Math.floor(Date.now() / 1000) - ts) > toleranceSec) {
    return { ok: false, reason: "signature_timestamp_expired" };
  }
  const expected = crypto
    .createHmac("sha256", secret)
    .update(`${ts}.`)
    .update(rawBody)
    .digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(sig, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { ok: false, reason: "signature_mismatch" };
  }
  return { ok: true };
}

async function handleMcpRpc({ rpc, apiKeyRecord, store, rateLimiter, allowPrivateUpstreams = false }) {
  const id = rpc?.id ?? null;
  const method = rpc?.method;
  const params = rpc?.params || {};

  if (!rpc || rpc.jsonrpc !== "2.0" || !method) {
    return { status: 400, body: { jsonrpc: "2.0", id, error: { code: -32600, message: "Invalid JSON-RPC 2.0 request." } } };
  }

  if (method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "supernova-gateway", version: "1.0.0" }
        }
      }
    };
  }

  if (method === "tools/list") {
    const tools = store
      .listTools()
      .filter((t) => t.enabled)
      .map((t) => ({
        name: t.name,
        description: `${t.description} ($${t.price_usd.toFixed(4)}/call)`,
        inputSchema: t.inputSchema
      }));
    return { status: 200, body: { jsonrpc: "2.0", id, result: { tools } } };
  }

  if (method !== "tools/call") {
    return { status: 404, body: { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } } };
  }

  const toolName = String(params.name || "");
  const args = params.arguments ?? {};

  if (!apiKeyRecord) {
    return { status: 401, body: { jsonrpc: "2.0", id, error: { code: -32001, message: "Valid X-Supernova-Key header required." } } };
  }

  if (!rateLimiter.allow(apiKeyRecord.id, apiKeyRecord.rpm_limit)) {
    store.appendAudit({ eventType: "rate_limit", verdict: "BLOCKED", toolName, keyPrefix: apiKeyRecord.key_prefix });
    return { status: 429, body: { jsonrpc: "2.0", id, error: { code: -32002, message: "RPM rate limit exceeded." } } };
  }

  const disabled = store.getDisabledRuleIds();
  const scan = inspectPayload(args, disabled);
  if (scan.blocked) {
    const entry = store.appendAudit({
      eventType: "firewall_scan",
      verdict: "BLOCKED",
      toolName,
      keyPrefix: apiKeyRecord.key_prefix,
      latencyMs: scan.latency_ms,
      findings: scan.findings,
      payloadSha256: scan.payload_sha256
    });
    return {
      status: 403,
      body: {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32003,
          message: "Blocked by Supernova Shield firewall.",
          data: { findings: scan.findings, latency_ms: scan.latency_ms, audit_seq: entry.seq, entry_hash: entry.entry_hash }
        }
      }
    };
  }

  const tool = store.getTool(toolName);
  if (!tool || !tool.enabled) {
    return { status: 404, body: { jsonrpc: "2.0", id, error: { code: -32602, message: `Unknown or disabled tool: ${toolName}` } } };
  }

  const projectedSpend = apiKeyRecord.spent_today_usd + tool.price_usd;
  if (projectedSpend > apiKeyRecord.daily_budget_usd + 1e-9) {
    store.appendAudit({
      eventType: "spend_cap",
      verdict: "BLOCKED",
      toolName,
      keyPrefix: apiKeyRecord.key_prefix,
      latencyMs: scan.latency_ms,
      costUsd: 0,
      findings: [{ rule_id: "DAILY_SPEND_CAP", severity: "HIGH", detail: `Exceeded daily budget ($${apiKeyRecord.daily_budget_usd.toFixed(2)}).` }],
      payloadSha256: scan.payload_sha256
    });
    return {
      status: 402,
      body: {
        jsonrpc: "2.0",
        id,
        error: {
          code: -32004,
          message: `Daily spend cap ($${apiKeyRecord.daily_budget_usd.toFixed(2)}) reached.`,
          data: { spent_today_usd: apiKeyRecord.spent_today_usd, daily_budget_usd: apiKeyRecord.daily_budget_usd }
        }
      }
    };
  }

  let safeUrl;
  try {
    safeUrl = assertSafeUpstreamUrl(tool.upstream_url, allowPrivateUpstreams);
  } catch (err) {
    return { status: 403, body: { jsonrpc: "2.0", id, error: { code: -32005, message: err.message } } };
  }

  const started = process.hrtime.bigint();
  try {
    const fetchUrl =
      tool.method === "GET"
        ? `${safeUrl}${safeUrl.includes("?") ? "&" : "?"}${new URLSearchParams(
            Object.entries(args || {}).map(([k, v]) => [k, String(v)])
          ).toString()}`
        : safeUrl;

    const resp = await fetch(fetchUrl, {
      method: tool.method,
      headers: { "Content-Type": "application/json", "User-Agent": "Supernova-Gateway/1.0" },
      ...(tool.method === "POST" ? { body: JSON.stringify(args) } : {}),
      signal: AbortSignal.timeout(15_000)
    });
    const text = await resp.text();
    const totalMs = Math.round((Number(process.hrtime.bigint() - started) / 1e6) * 1000) / 1000;

    if (!resp.ok) {
      store.appendAudit({
        eventType: "upstream_error",
        verdict: "REFUNDED",
        toolName,
        keyPrefix: apiKeyRecord.key_prefix,
        latencyMs: totalMs,
        costUsd: 0,
        payloadSha256: scan.payload_sha256
      });
      return {
        status: 502,
        body: {
          jsonrpc: "2.0",
          id,
          error: { code: -32006, message: `Upstream HTTP ${resp.status}; caller not charged.` }
        }
      };
    }

    store.recordSpend(apiKeyRecord.id, tool.price_usd);
    const entry = store.appendAudit({
      eventType: "mcp_call",
      verdict: "ALLOWED",
      toolName,
      keyPrefix: apiKeyRecord.key_prefix,
      latencyMs: totalMs,
      costUsd: tool.price_usd,
      payloadSha256: scan.payload_sha256
    });

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text }],
          _supernova: { charged_usd: tool.price_usd, latency_ms: totalMs, audit_seq: entry.seq, entry_hash: entry.entry_hash }
        }
      }
    };
  } catch (err) {
    return {
      status: 502,
      body: { jsonrpc: "2.0", id, error: { code: -32007, message: `Upstream request failed: ${err.message}` } }
    };
  }
}

module.exports = { SlidingRateLimiter, handleMcpRpc, verifyStripeSignature };
