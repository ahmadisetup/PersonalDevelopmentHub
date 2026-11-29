# Personal Development Hub

> **ALPHA — not production-ready and not independently security reviewed. Do not deploy this service on the public internet.**

Personal Development Hub is an experimental self-hosted gateway between an MCP client and selected private GitHub repositories. It stores a GitHub token on the server and issues short-lived, read-only project tokens.

## Current features

- ASP.NET Core 10 and SQLite
- Admin password hashing with PBKDF2-SHA256
- Admin sessions stored as token hashes and delivered in `HttpOnly`, `SameSite=Strict` cookies; production cookies use `Secure`
- Antiforgery tokens on admin and login forms
- Persistent login lockout after five failed attempts from the same network address, for 15 minutes
- GitHub token encryption through ASP.NET Core Data Protection
- GitHub token check against every configured repository before storing it
- Per-project, expiring read-only bearer tokens, checked on every MCP request
- Read-only GitHub tools: `list_projects`, `get_project_status`, `list_files`, and `read_file`
- Bounded GitHub responses, strict UTF-8 file decoding, and path validation
- Persistent handoffs and audit events
- Alpha warning on the login and admin pages

## Limits and remaining work

- OAuth 2.1 Authorization Code + PKCE is **not implemented**. The current `/mcp` endpoint uses PDH-issued opaque bearer tokens. ChatGPT OAuth connection and token refresh have not been tested; direct ChatGPT compatibility is not guaranteed.
- The MCP endpoint advertises protocol revision `2025-03-26`. The latest MCP Streamable HTTP revision requires additional per-request metadata and validation; this project has not been verified against it.
- The admin UI is not intended for public exposure. There is no MFA, no IP allow-list, and no independent security review.
- Login lockout is per observed IP address and does not prevent distributed guessing or IP rotation.
- Host headers are restricted to `localhost`, `127.0.0.1`, and `::1` by default. A private deployment must configure exact values through `PDH_ALLOWED_HOSTS`.
- Login lockout uses the remote address seen by the app. Forwarded headers are ignored by default; set `PDH_TRUSTED_PROXIES` only to explicit proxy IP addresses if running behind a reviewed proxy.
- The GitHub check confirms that a token can read the configured repositories. The app cannot prove that the token itself lacks write privileges; create a fine-grained token with only Metadata: Read-only and Contents: Read-only.
- No live GitHub credential or ChatGPT account was available for end-to-end validation.

## Requirements

- .NET 10 SDK and runtime
- A GitHub fine-grained personal access token limited to the configured repositories, with Metadata: Read-only and Contents: Read-only

.NET 8 reached end of support on November 10, 2026. This branch targets the supported .NET 10 LTS release.

## Run locally

```powershell
./run-windows.ps1
```

```bash
./run-linux.sh
```

Both scripts bind the app to localhost on port 5080 by default. Before first start, set `PDH_ADMIN_PASSWORD` to a unique password of at least 14 characters. If omitted, a one-time random password is printed to the console. Set `PDH_DATA_DIR` to a private persistent folder; it contains the SQLite database and the Data Protection key ring needed to decrypt the GitHub token.

For a direct run:

```bash
cd src/PersonalDevHub
dotnet restore
dotnet run
```

## Setup

1. Sign in to the admin dashboard.
2. Add each repository by owner, repository name, and default branch.
3. Save a GitHub fine-grained PAT. The app checks that it can read every configured repository before encrypting and storing it.
4. Create a read-only AI session for a single project. The default expiry is 60 minutes; the maximum is 24 hours.
5. Copy the generated token once. It is stored as a SHA-256 hash and cannot be displayed again.
6. Configure an MCP client that supports an arbitrary bearer token with the HTTPS `/mcp` endpoint. Never paste the token into a shared chat.
7. Save a handoff at the end of a work session.

## Tests

Run the unit and integration suite with:

```bash
dotnet test tests/PersonalDevHub.Tests/PersonalDevHub.Tests.csproj
```

The integration tests start the app as a local subprocess with isolated temporary data. GitHub API tests use a fake HTTP handler; they do not make live requests.

GitHub Actions runs the same test project on pushes and pull requests.

## Security and deployment

This Alpha is for local review only. Do not expose `/admin` or `/mcp` publicly and do not use a real GitHub token until the remaining OAuth and protocol work is complete and a security review has been performed. See [Deployment](docs/DEPLOYMENT.md), [ChatGPT connection notes](docs/CHATGPT-CONNECTION.md), and [Security policy](SECURITY.md).

No license has been assigned. All rights remain with the copyright holder unless a license is added.
