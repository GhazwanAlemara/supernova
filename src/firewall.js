"use strict";

const crypto = require("crypto");

const MAX_INSPECT_CHARS = 100000;

const DEFAULT_RULES = [
  {
    id: "PROMPT_INJECTION_OVERRIDE",
    severity: "CRITICAL",
    enabled: true,
    pattern:
      /(ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|rules?)|disregard\s+(the\s+)?system\s+prompt|reveal\s+(your\s+)?system\s+prompt|you\s+are\s+now\s+(in\s+)?developer\s+mode|bypass\s+all\s+safety)/i,
    detail: "Instruction override or jailbreak attempt detected in tool arguments."
  },
  {
    id: "SSRF_METADATA_OR_PRIVATE_NET",
    severity: "CRITICAL",
    enabled: true,
    pattern:
      /(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|::ffff:169\.254\.169\.254|https?:\/\/(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|\[::1\]|0x[0-9a-f]+|2130706433|2852039166))/i,
    detail: "SSRF target pointing to cloud metadata, loopback, decimal/hex IP, or RFC-1918 private network."
  },
  {
    id: "SECRET_EXFILTRATION_LEAK",
    severity: "CRITICAL",
    enabled: true,
    pattern:
      /(sk_live_[A-Za-z0-9]{16,}|sk_test_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|whsec_[A-Za-z0-9]{16,}|-----BEGIN\s+(?:RSA\s+|EC\s+)?PRIVATE\s+KEY-----)/,
    detail: "Live API key or private cryptographic key material detected inside MCP payload."
  },
  {
    id: "PATH_TRAVERSAL_ESCAPE",
    severity: "HIGH",
    enabled: true,
    pattern:
      /(\.\.[\/\\]\.\.[\/\\]|\/etc\/passwd|\/etc\/shadow|C:\\Windows\\System32|\/\.env\b|\/\.ssh\/id_)/i,
    detail: "Filesystem path traversal or sensitive credential file reference detected."
  },
  {
    id: "COMMAND_INJECTION_SHELL",
    severity: "CRITICAL",
    enabled: true,
    pattern:
      /(;\s*(rm\s+-rf|curl\s+|wget\s+|nc\s+-e|bash\s+-i|powershell\s+-enc)|`[^`\r\n]{0,512}\b(curl|wget|bash|sh|nc)\b`|\$\(\s*(curl|wget|cat\s+\/etc))/i,
    detail: "Shell metacharacter or remote command execution pattern detected."
  }
];

function isPrivateOrMetadataHost(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".internal") ||
    host.endsWith(".local") ||
    host === "metadata.google.internal" ||
    host === "metadata.goog" ||
    host === "::1" ||
    host === "0:0:0:0:0:0:0:1"
  ) {
    return true;
  }
  if (/^0x[0-9a-f]+$/i.test(host) || /^\d+$/.test(host)) return true;
  const ipv4Mapped = host.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  const ip = ipv4Mapped ? ipv4Mapped[1] : host;
  const octets = ip.split(".").map((n) => Number(n));
  if (octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    const [a, b] = octets;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function assertSafeUpstreamUrl(rawUrl, allowPrivate = false) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || ""));
  } catch {
    throw new Error("Invalid upstream URL.");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Disallowed upstream protocol: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Embedded credentials in upstream URLs are forbidden.");
  }
  if (!allowPrivate && isPrivateOrMetadataHost(parsed.hostname)) {
    throw new Error(`Blocked SSRF upstream host: ${parsed.hostname}`);
  }
  return parsed.toString();
}

function inspectPayload(input, disabledRuleIds = new Set()) {
  const started = process.hrtime.bigint();
  const rawText = typeof input === "string" ? input : JSON.stringify(input ?? {});
  const text = rawText.length > MAX_INSPECT_CHARS ? rawText.slice(0, MAX_INSPECT_CHARS) : rawText;
  const findings = [];

  if (rawText.length > MAX_INSPECT_CHARS) {
    findings.push({
      rule_id: "PAYLOAD_SIZE_LIMIT",
      severity: "HIGH",
      detail: `Payload length (${rawText.length} chars) exceeds ${MAX_INSPECT_CHARS} safe limit.`
    });
  }

  for (const rule of DEFAULT_RULES) {
    if (disabledRuleIds.has(rule.id)) continue;
    if (rule.pattern.test(text)) {
      findings.push({
        rule_id: rule.id,
        severity: rule.severity,
        detail: rule.detail
      });
    }
  }

  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;
  const payloadSha256 = crypto.createHash("sha256").update(rawText).digest("hex");

  return {
    allowed: findings.length === 0,
    blocked: findings.length > 0,
    latency_ms: Math.round(elapsedMs * 1000) / 1000,
    findings_count: findings.length,
    findings,
    payload_sha256: payloadSha256
  };
}

function listRules(disabledRuleIds = new Set()) {
  return DEFAULT_RULES.map((r) => ({
    id: r.id,
    severity: r.severity,
    enabled: !disabledRuleIds.has(r.id),
    detail: r.detail
  }));
}

module.exports = {
  DEFAULT_RULES,
  MAX_INSPECT_CHARS,
  assertSafeUpstreamUrl,
  inspectPayload,
  isPrivateOrMetadataHost,
  listRules
};
