# Personal Development Hub — MVP

> **Status: Experimental / Alpha. Not production-ready.**

ASP.NET Core 8 starter for a self-hosted, time-limited AI-to-GitHub gateway.

## What is included
- Admin login with PBKDF2 password hashing
- SQLite persistence
- Encrypted GitHub credential at rest using ASP.NET Core Data Protection
- Per-project AI bearer tokens, stored as SHA-256 hashes
- Expiry and immediate revocation checked on every MCP request
- MCP Streamable HTTP JSON-RPC endpoint (`/mcp`)
- Read-only GitHub tools: `list_projects`, `get_project_status`, `list_files`, `read_file`
- Persistent development handoffs
- Basic admin dashboard and audit events

## Safety limits
This MVP is **read-only**. It does not create branches, edit files, commit, push, or open PRs.

This version uses opaque bearer tokens, not OAuth. Some ChatGPT custom MCP connection flows require OAuth. Direct ChatGPT connectivity is therefore not guaranteed. Never paste the bearer token into a shared chat.

The gateway cannot identify which human is using a shared ChatGPT account. A bearer token proves possession only. Use private connector settings and revoke tokens when switching accounts.

## Requirements
- .NET 8 SDK or newer
- GitHub fine-grained PAT restricted to only selected repositories, with Contents: Read-only and Metadata: Read-only

## Run locally
```bash
cd src/PersonalDevHub
dotnet restore
dotnet run
```

Set `PDH_ADMIN_PASSWORD` before first start to choose the admin password. If omitted, a one-time random password is printed to the console. The app creates `data/pdh.db` and `data/keys`.

Alternatively, use `./run-linux.sh` or `./run-windows.ps1`.

## Setup
1. Sign in to the admin dashboard.
2. Add a project using the exact GitHub owner and repository.
3. Save a GitHub fine-grained PAT in the dashboard.
4. Create an AI session for one project; default lifetime is 60 minutes.
5. Copy the generated PDH token once. It is not shown again.
6. Configure an MCP client with the HTTPS `/mcp` endpoint and `Authorization: Bearer <PDH token>` if the client supports bearer-token authentication.
7. Save a handoff at the end of each work session.

## Production precautions
- Do **not** expose the admin UI publicly as-is.
- Put the MCP endpoint behind public HTTPS.
- Keep admin routes behind VPN/IP allow-list or a separate private hostname.
- Set `PDH_DATA_DIR` to persistent storage and back up the entire directory, including Data Protection keys.
- Set `PDH_ADMIN_PASSWORD` to a long unique password.
- Use a GitHub token with least privilege.
- Never commit secrets, databases, or Data Protection keys.

## Known work before production
1. Add OAuth 2.1 Authorization Code + PKCE if required by the ChatGPT connector flow.
2. Add rate limiting, CSRF protection, lockout, stronger admin MFA, and structured audit retention.
3. Add write operations only through a review/approval workflow.
4. Add database migrations and automated integration/security tests.
5. Verify the MCP protocol/auth handshake against the exact ChatGPT account and workspace.

## Repository layout
- `src/PersonalDevHub` — ASP.NET Core application
- `docs` — deployment and ChatGPT connection notes
- `run-linux.sh`, `run-windows.ps1` — local launch helpers

See [Deployment](docs/DEPLOYMENT.md) and [ChatGPT connection notes](docs/CHATGPT-CONNECTION.md).

## License
No license has been assigned yet. All rights remain with the copyright holder unless a license is added.
