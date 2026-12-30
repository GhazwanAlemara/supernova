# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Email **support@supernova.cool** with:
- A concise description of the vulnerability and affected file/endpoint
- Steps to reproduce or a minimal proof-of-concept
- Potential impact (firewall bypass, SSRF, spend-cap evasion, auth bypass)

We acknowledge valid reports within 48 hours and coordinate a fix before public disclosure.

## Hardening Defaults

- Always set `SUPERNOVA_ADMIN_TOKEN` when binding outside `127.0.0.1`.
- Leave `SUPERNOVA_ALLOW_PRIVATE_UPSTREAMS=false` unless explicitly proxying internal VPC services.
- Never commit `.env` files, SQLite databases (`data/`), or live API keys.
