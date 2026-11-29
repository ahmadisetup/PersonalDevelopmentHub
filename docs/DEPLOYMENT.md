# Local run and deployment status

> **Do not deploy publicly.** This Alpha has not had an independent security review, has no OAuth implementation, and has not been tested against a live ChatGPT account.

## Supported local runtime

Use the .NET 10 SDK and runtime. Set `PDH_ADMIN_PASSWORD` to a unique value of at least 14 characters before first run. If the variable is absent, the app generates a random first-run password and prints it once to the console.

Set `PDH_DATA_DIR` to a private, persistent directory. It contains `pdh.db` and `keys/`; the Data Protection key ring is required to decrypt the encrypted GitHub credential. Back up both together. On Linux, ensure only the service account can read or write this directory. On Windows, use a directory with restrictive ACLs.

The launch scripts bind to localhost on port 5080 by default. Override `ASPNETCORE_URLS` only for a deliberate local or private-network setup.
The app accepts only `localhost`, `127.0.0.1`, and `::1` by default. If a reviewed private setup needs another host, set `PDH_ALLOWED_HOSTS` to a comma-separated list of exact DNS names or IP addresses; wildcard entries are rejected. This host allow-list also helps prevent Host-header and DNS-rebinding attacks against `/mcp`.

## GitHub credential

Use a fine-grained PAT restricted to the exact configured repositories, with Metadata: Read-only and Contents: Read-only. The dashboard makes a repository API request for each configured repository before accepting the PAT. This confirms access, but the app cannot determine whether the token also has write privileges. The app itself only sends read-only GitHub API requests.

Never put the PAT, admin password, database, or Data Protection keys in the repository, build artifacts, logs, or an MCP prompt.

## Reverse proxies and remote access

Remote hosting is outside this Alpha's supported use. A future deployment needs:

- Public HTTPS or a supported secure MCP tunnel.
- A private admin route behind VPN or network access controls.
- A trusted proxy configuration that accepts forwarded headers only from explicitly trusted proxy addresses, plus a reviewed policy for remote IP lockout keys. `PDH_TRUSTED_PROXIES` accepts comma-separated proxy IP addresses; leave it unset when no proxy is used. The proxy must set `X-Forwarded-Proto` and `X-Forwarded-For` correctly.
- Durable, access-restricted storage for SQLite and Data Protection keys.
- An explicit `PDH_ALLOWED_HOSTS` allow-list containing only the intended public service host names.
- OAuth 2.1 Authorization Code + PKCE and MCP resource metadata, implemented and verified before claiming ChatGPT compatibility.
- Operational monitoring, backup/restore testing, key rotation, security review, and incident response procedures.

This application ignores `X-Forwarded-*` headers unless `PDH_TRUSTED_PROXIES` lists the exact proxy IP addresses. Its login lockout uses the address after that trusted-forwarding step; if the proxy is misconfigured, clients may share an address or spoofed values may affect the lockout key.

## Database notes

The app creates its SQLite database on first run and ensures the lockout table exists. Schema migrations for future model changes and production upgrade paths have not yet been established. Back up the data directory before any version change.
