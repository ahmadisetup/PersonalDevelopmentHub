# Deployment

## GitHub token
Create a GitHub fine-grained personal access token:
- Select only the required repository/repositories.
- Contents: Read-only.
- Metadata: Read-only.
- No write, admin, Actions, or unrelated permissions.

## Environment
Set:
- `PDH_ADMIN_PASSWORD` — long unique password, before first run
- `PDH_DATA_DIR` — persistent private folder for SQLite and Data Protection keys
- `ASPNETCORE_URLS` — bind to localhost behind an HTTPS proxy, e.g. `http://127.0.0.1:5080`

## Public MCP endpoint
The MCP endpoint must be reachable over public HTTPS for cloud-hosted clients. Use a properly secured reverse proxy or outbound tunnel. Keep admin routes behind a VPN/IP allow-list or private hostname. Do not expose the admin UI to the public internet as-is.

## Backups
Back up the complete `PDH_DATA_DIR`, especially `pdh.db` and `keys/`. Losing the key ring means the encrypted GitHub credential cannot be decrypted.

## Authentication compatibility
This MVP issues manually-created opaque bearer tokens. If the ChatGPT MCP connection flow available in your account requires OAuth, this version will not connect until OAuth 2.1 Authorization Code + PKCE is implemented. Do not send the bearer token in a shared chat. A shared ChatGPT account does not identify which human is using it; anyone who obtains the token can use it until it expires or is revoked.

## Alpha warning
The current code is an experimental starting point. Before internet-facing use, conduct a security review and add rate limiting, CSRF defenses, admin lockout/MFA, secure cookie settings, database migrations, automated tests, and an OAuth implementation if required. Restrict network access to the admin interface.
