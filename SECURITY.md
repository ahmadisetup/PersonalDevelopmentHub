# Security policy

## Project status

Personal Development Hub is **Alpha** and has not had an independent security review. Do not deploy it on the public internet or use it with high-value credentials.

## Reporting a vulnerability

Please report suspected vulnerabilities privately to the repository maintainer. If GitHub private vulnerability reporting is enabled for this repository, use that feature. Do not publish tokens, personal data, exploit details, database files, or Data Protection keys in a public issue.

## Security controls in this Alpha

- Admin passwords are PBKDF2-SHA256 hashes; admin session identifiers and AI bearer tokens are stored as hashes.
- Login requests have a persistent per-remote-address lockout after five failures for 15 minutes.
- Admin and login forms use antiforgery tokens.
- Production admin cookies are `Secure`, `HttpOnly`, and `SameSite=Strict`.
- GitHub PATs are encrypted using ASP.NET Core Data Protection and are checked against configured repositories before storage.
- MCP tools are read-only and validate the bearer token on every request.
- Host headers use an exact allow-list, and MCP Origin checks require the same host and scheme.

## Known gaps

- No OAuth 2.1 Authorization Code + PKCE or ChatGPT end-to-end validation.
- No MFA, admin IP allow-list, production migration strategy, independent security review, or operational monitoring.
- The persistent lockout is per observed IP address; distributed attempts or address rotation can bypass its threshold.
- Data Protection key-ring files rely on filesystem permissions; no platform-specific key encryption at rest is configured.
- The app does not verify that a GitHub PAT lacks write permission.
- The MCP handler advertises `2025-03-26`, not the latest Streamable HTTP protocol revision.
- Forwarded headers are ignored by default. If `PDH_TRUSTED_PROXIES` is set incorrectly or the proxy forwards untrusted client values, lockout keys can be spoofed or shared.
