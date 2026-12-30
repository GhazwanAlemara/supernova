# Contributing to Supernova

Contributions are welcome from both human engineers and AI coding agents.

## Local Setup (Zero Cloud Dependencies)

Requirements: Node.js `>=22.5` (uses built-in `node:sqlite` — zero npm install required).

```bash
node --test tests/supernova.test.js
node bin/supernova.js demo
node bin/supernova.js serve
```

## Contribution Rules

1. Keep the runtime **zero external dependency** unless there is a compelling, reviewed need.
2. Every new firewall rule in `src/firewall.js` must include both a **blocking vector test** and a **benign false-positive test** in `tests/supernova.test.js`.
3. Never modify `/ee/` without a commercial agreement.
4. Keep PRs small, focused, and passing `node --test`.

## License

By contributing to files outside `/ee/`, you agree that your contributions are licensed under **AGPL-3.0**.
