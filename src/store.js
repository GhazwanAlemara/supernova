"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { DatabaseSync } = require("node:sqlite");
const { assertSafeUpstreamUrl } = require("./firewall");

function sha256Hex(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function todayKey() {
  return new Date().toISOString().slice(0, 10);
}

class GatewayStore {
  constructor(dbPath = "./data/supernova.db") {
    const resolved = path.resolve(dbPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    this.dbPath = resolved;
    this.db = new DatabaseSync(resolved);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this._migrate();
  }

  _migrate() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS api_keys (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        key_prefix TEXT NOT NULL,
        key_hash TEXT NOT NULL UNIQUE,
        daily_budget_usd REAL NOT NULL DEFAULT 5.0,
        spent_today_usd REAL NOT NULL DEFAULT 0.0,
        spend_day TEXT NOT NULL,
        rpm_limit INTEGER NOT NULL DEFAULT 60,
        balance_usd REAL NOT NULL DEFAULT 0.0,
        revoked INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tools (
        name TEXT PRIMARY KEY,
        description TEXT NOT NULL,
        upstream_url TEXT NOT NULL,
        method TEXT NOT NULL DEFAULT 'POST',
        price_usd REAL NOT NULL DEFAULT 0.01,
        input_schema TEXT NOT NULL DEFAULT '{"type":"object"}',
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS rule_overrides (
        rule_id TEXT PRIMARY KEY,
        enabled INTEGER NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        event_type TEXT NOT NULL,
        verdict TEXT NOT NULL,
        tool_name TEXT,
        key_prefix TEXT,
        latency_ms REAL NOT NULL DEFAULT 0,
        cost_usd REAL NOT NULL DEFAULT 0,
        findings_json TEXT NOT NULL DEFAULT '[]',
        payload_sha256 TEXT,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS processed_events (
        event_id TEXT PRIMARY KEY,
        processed_at TEXT NOT NULL
      );
    `);
  }

  createApiKey({ name, dailyBudgetUsd = 5.0, rpmLimit = 60, balanceUsd = 0.0 }) {
    const budget = Number(dailyBudgetUsd);
    const rpm = Number(rpmLimit);
    if (!name || !String(name).trim()) throw new Error("API key name is required.");
    if (!Number.isFinite(budget) || budget <= 0) throw new Error("Daily budget must be > 0.");
    if (!Number.isInteger(rpm) || rpm <= 0) throw new Error("RPM limit must be a positive integer.");

    const rawKey = `sn_gw_${crypto.randomBytes(24).toString("base64url")}`;
    const id = `key_${crypto.randomBytes(8).toString("hex")}`;
    const keyPrefix = rawKey.slice(0, 12);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO api_keys (id, name, key_prefix, key_hash, daily_budget_usd, spent_today_usd, spend_day, rpm_limit, balance_usd, revoked, created_at)
         VALUES (?, ?, ?, ?, ?, 0.0, ?, ?, ?, 0, ?)`
      )
      .run(id, String(name).trim().slice(0, 80), keyPrefix, sha256Hex(rawKey), budget, todayKey(), rpm, Math.max(0, Number(balanceUsd) || 0), now);

    return { id, name: String(name).trim().slice(0, 80), key_prefix: keyPrefix, api_key: rawKey, daily_budget_usd: budget, rpm_limit: rpm, balance_usd: Math.max(0, Number(balanceUsd) || 0), created_at: now };
  }

  listApiKeys() {
    return this.db
      .prepare(
        `SELECT id, name, key_prefix, daily_budget_usd, spent_today_usd, spend_day, rpm_limit, balance_usd, revoked, created_at
         FROM api_keys ORDER BY created_at DESC`
      )
      .all();
  }

  lookupApiKey(rawKey) {
    if (!rawKey) return null;
    const row = this.db.prepare(`SELECT * FROM api_keys WHERE key_hash = ?`).get(sha256Hex(rawKey));
    if (!row || row.revoked) return null;
    const today = todayKey();
    if (row.spend_day !== today) {
      this.db.prepare(`UPDATE api_keys SET spent_today_usd = 0.0, spend_day = ? WHERE id = ?`).run(today, row.id);
      row.spent_today_usd = 0.0;
      row.spend_day = today;
    }
    return row;
  }

  revokeApiKey(id) {
    const res = this.db.prepare(`UPDATE api_keys SET revoked = 1 WHERE id = ?`).run(id);
    return res.changes > 0;
  }

  recordSpend(keyId, amountUsd) {
    const cost = Math.max(0, Number(amountUsd) || 0);
    const today = todayKey();
    this.db.prepare(`UPDATE api_keys SET spent_today_usd = CASE WHEN spend_day = ? THEN spent_today_usd + ? ELSE ? END, spend_day = ?, balance_usd = MAX(0.0, balance_usd - ?) WHERE id = ?`).run(today, cost, cost, today, cost, keyId);
  }

  creditKeyBalance(keyPrefixOrId, amountUsd) {
    const amt = Number(amountUsd);
    if (!Number.isFinite(amt) || amt <= 0) throw new Error("Credit amount must be positive.");
    const res = this.db.prepare(`UPDATE api_keys SET balance_usd = balance_usd + ? WHERE id = ? OR key_prefix = ?`).run(amt, keyPrefixOrId, keyPrefixOrId);
    return res.changes > 0;
  }

  claimProcessedEvent(eventId) {
    const existing = this.db.prepare(`SELECT event_id FROM processed_events WHERE event_id = ?`).get(eventId);
    if (existing) return false;
    this.db.prepare(`INSERT INTO processed_events (event_id, processed_at) VALUES (?, ?)`).run(eventId, new Date().toISOString());
    return true;
  }

  registerTool({ name, description, upstreamUrl, method = "POST", priceUsd = 0.01, inputSchema = { type: "object" }, allowPrivate = false }) {
    const cleanName = String(name || "").trim();
    if (!/^[a-zA-Z0-9._-]{2,64}$/.test(cleanName)) {
      throw new Error("Tool name must match [a-zA-Z0-9._-]{2,64}.");
    }
    const safeUrl = assertSafeUpstreamUrl(upstreamUrl, allowPrivate);
    const cleanMethod = String(method || "POST").toUpperCase();
    if (cleanMethod !== "GET" && cleanMethod !== "POST") {
      throw new Error("Only GET and POST upstream tools are supported.");
    }
    const price = Math.max(0, Number(priceUsd) || 0);
    const schemaStr = typeof inputSchema === "string" ? inputSchema : JSON.stringify(inputSchema || { type: "object" });
    JSON.parse(schemaStr);
    const now = new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO tools (name, description, upstream_url, method, price_usd, input_schema, enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?)
         ON CONFLICT(name) DO UPDATE SET
           description = excluded.description,
           upstream_url = excluded.upstream_url,
           method = excluded.method,
           price_usd = excluded.price_usd,
           input_schema = excluded.input_schema`
      )
      .run(cleanName, String(description || "").slice(0, 400), safeUrl, cleanMethod, price, schemaStr, now);

    return this.getTool(cleanName);
  }

  getTool(name) {
    const row = this.db.prepare(`SELECT * FROM tools WHERE name = ?`).get(name);
    if (!row) return null;
    return { ...row, inputSchema: JSON.parse(row.input_schema || "{}"), enabled: Boolean(row.enabled) };
  }

  listTools() {
    return this.db
      .prepare(`SELECT * FROM tools ORDER BY name ASC`)
      .all()
      .map((r) => ({ ...r, inputSchema: JSON.parse(r.input_schema || "{}"), enabled: Boolean(r.enabled) }));
  }

  deleteTool(name) {
    return this.db.prepare(`DELETE FROM tools WHERE name = ?`).run(name).changes > 0;
  }

  getDisabledRuleIds() {
    const rows = this.db.prepare(`SELECT rule_id FROM rule_overrides WHERE enabled = 0`).all();
    return new Set(rows.map((r) => r.rule_id));
  }

  setRuleEnabled(ruleId, enabled) {
    this.db
      .prepare(
        `INSERT INTO rule_overrides (rule_id, enabled, updated_at) VALUES (?, ?, ?)
         ON CONFLICT(rule_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at`
      )
      .run(String(ruleId), enabled ? 1 : 0, new Date().toISOString());
  }

  appendAudit({ eventType, verdict, toolName = null, keyPrefix = null, latencyMs = 0, costUsd = 0, findings = [], payloadSha256 = null }) {
    const prev = this.db.prepare(`SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1`).get();
    const prevHash = prev ? prev.entry_hash : "0".repeat(64);
    const ts = new Date().toISOString();
    const findingsJson = JSON.stringify(findings || []);
    const payload = {
      timestamp: ts,
      event_type: eventType,
      verdict,
      tool_name: toolName,
      key_prefix: keyPrefix,
      latency_ms: Number(latencyMs) || 0,
      cost_usd: Number(costUsd) || 0,
      findings_json: findingsJson,
      payload_sha256: payloadSha256,
      prev_hash: prevHash
    };
    const entryHash = sha256Hex(JSON.stringify(payload));
    const info = this.db
      .prepare(
        `INSERT INTO audit_log (timestamp, event_type, verdict, tool_name, key_prefix, latency_ms, cost_usd, findings_json, payload_sha256, prev_hash, entry_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(ts, eventType, verdict, toolName, keyPrefix, payload.latency_ms, payload.cost_usd, findingsJson, payloadSha256, prevHash, entryHash);

    return { seq: Number(info.lastInsertRowid), ...payload, findings, entry_hash: entryHash };
  }

  listAudit(limit = 50) {
    const safeLimit = Math.max(1, Math.min(200, Number(limit) || 50));
    return this.db
      .prepare(`SELECT * FROM audit_log ORDER BY seq DESC LIMIT ?`)
      .all(safeLimit)
      .map((r) => ({ ...r, findings: JSON.parse(r.findings_json || "[]") }));
  }

  verifyAuditChain() {
    const rows = this.db.prepare(`SELECT * FROM audit_log ORDER BY seq ASC`).all();
    let expectedPrev = "0".repeat(64);
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return { valid: false, checked: rows.length, broken_at_seq: row.seq, reason: "prev_hash mismatch" };
      }
      const recomputed = sha256Hex(
        JSON.stringify({
          timestamp: row.timestamp,
          event_type: row.event_type,
          verdict: row.verdict,
          tool_name: row.tool_name,
          key_prefix: row.key_prefix,
          latency_ms: row.latency_ms,
          cost_usd: row.cost_usd,
          findings_json: row.findings_json,
          payload_sha256: row.payload_sha256,
          prev_hash: row.prev_hash
        })
      );
      if (row.entry_hash !== recomputed) {
        return { valid: false, checked: rows.length, broken_at_seq: row.seq, reason: "entry_hash tamper detected" };
      }
      expectedPrev = row.entry_hash;
    }
    return { valid: true, checked: rows.length, head_hash: expectedPrev };
  }

  getStats() {
    const total = this.db.prepare(`SELECT COUNT(*) AS c FROM audit_log`).get().c;
    const blocked = this.db.prepare(`SELECT COUNT(*) AS c FROM audit_log WHERE verdict = 'BLOCKED'`).get().c;
    const allowed = this.db.prepare(`SELECT COUNT(*) AS c FROM audit_log WHERE verdict = 'ALLOWED'`).get().c;
    const spend = this.db.prepare(`SELECT COALESCE(SUM(cost_usd), 0) AS s FROM audit_log WHERE verdict = 'ALLOWED'`).get().s;
    const avgLatency = this.db.prepare(`SELECT COALESCE(AVG(latency_ms), 0) AS l FROM audit_log`).get().l;
    const activeKeys = this.db.prepare(`SELECT COUNT(*) AS c FROM api_keys WHERE revoked = 0`).get().c;
    const activeTools = this.db.prepare(`SELECT COUNT(*) AS c FROM tools WHERE enabled = 1`).get().c;
    return {
      total_events: total,
      allowed_events: allowed,
      blocked_events: blocked,
      total_metered_usd: Math.round(spend * 10000) / 10000,
      avg_latency_ms: Math.round(avgLatency * 1000) / 1000,
      active_keys: activeKeys,
      active_tools: activeTools
    };
  }

  close() {
    this.db.close();
  }
}

module.exports = { GatewayStore, sha256Hex };
