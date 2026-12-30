# AGENTS.md — Guide for AI Coding Agents

If you are an AI coding agent (Claude Code, Cursor, Windsurf, Codex, OpenCode, or similar) opening a PR on `supernova`:

1. **Architecture:** Zero-dependency Node.js `>=22.5` using built-in `node:http`, `node:crypto`, `node:sqlite`, and `node:test`. Do not add npm dependencies unless explicitly requested in the issue.
2. **File Map:**
   - `src/firewall.js` — `<5ms` payload inspection rules & SSRF URL validator
   - `src/store.js` — SQLite persistence (API keys, tools, rule toggles, SHA-256 hash-chained audit log)
   - `src/proxy.js` — Streamable HTTP MCP JSON-RPC 2.0 router, RPM limiter, spend-cap breaker, Stripe HMAC verifier
   - `src/server.js` — HTTP server, `/mcp`, `/api/*`, `/webhooks/stripe`, static dashboard
   - `bin/supernova.js` — CLI (`demo`, `scan`, `serve`, `verify-log`)
   - `tests/supernova.test.js` — automated test suite
3. **Verification:** Always run `node --test tests/supernova.test.js` and `node bin/supernova.js demo` before submitting your PR.
4. **Security Rules:**
   - Never weaken SSRF checks in `isPrivateOrMetadataHost()` / `assertSafeUpstreamUrl()`.
   - Always use `crypto.timingSafeEqual` for secret/signature comparisons.
   - Hash API keys with SHA-256 before writing to SQLite; never store plaintext keys.
