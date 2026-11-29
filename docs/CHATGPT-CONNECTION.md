# ChatGPT connection and OAuth status

> **This Alpha is not ready for a public ChatGPT connection.** The current app uses manually issued PDH bearer tokens and does not implement OAuth.

## Current compatibility

`/mcp` requires `Authorization: Bearer <PDH token>`. This works only with MCP clients that allow a custom bearer header. ChatGPT's current custom MCP setup lets an administrator select an authentication mechanism, but a live connection has not been tested with this server, account, or workspace. ChatGPT plan, workspace controls, and the product UI determine which MCP connections are available. The current ChatGPT custom MCP documentation describes OAuth setup and recommends configuring refresh-token support such as `offline_access` where available.

The app advertises MCP protocol revision `2025-03-26`. It is stateless and accepts POST requests, but it has not been validated against the latest Streamable HTTP revision. For a revision-compliant connection, implement and test the required current `MCP-Protocol-Version`, `Mcp-Method`, and where applicable `Mcp-Name` headers and their correspondence with the JSON-RPC body.

## OAuth 2.1 Authorization Code + PKCE: remaining implementation

Do not label OAuth as implemented until all of these parts exist and have integration tests:

1. **Choose an authorization server.** Prefer a supported identity provider or authorization-server implementation over hand-rolling OAuth. It must provide OAuth 2.1 authorization code flow for public clients, PKCE `S256`, exact redirect-URI validation, secure consent, short-lived access tokens, and rotated refresh tokens.
2. **Client registration and discovery.** Implement MCP Protected Resource Metadata for the canonical `/mcp` resource URL and point it at the issuer. Publish valid Authorization Server Metadata or OpenID Connect discovery. Select a compatible client ID mechanism (current MCP favors Client ID Metadata Documents; Dynamic Client Registration or an administratively pre-registered client may be needed for older clients).
3. **Resource-bound authorization.** Require clients to request the canonical MCP resource in the `resource` parameter for both authorization and token requests. Issue tokens scoped to the approved project and expiry, then enforce issuer, signature, expiry, audience/resource, and scope on every `/mcp` request. Return a `401` bearer challenge that points at Protected Resource Metadata.
4. **Owner consent and lifecycle.** Show the owner the project and requested access before approval. Store authorization codes hashed, single-use, short-lived, and bound to the client, redirect URI, PKCE challenge, user, resource, and approved project. Rotate refresh tokens, revoke them on logout/revocation, and make revocation take effect on the next tool call.
5. **ChatGPT validation.** Test the actual ChatGPT connector flow, metadata discovery, authorization prompt, tool scan, token renewal, and revoke behavior using a non-production endpoint and an account/workspace that supports custom MCP connections. Confirm refresh-token or `offline_access` behavior with that provider.

The current `pdh_...` token flow is a separate legacy MVP mechanism. Do not accept tokens issued for other resources or pass client access tokens through to GitHub. GitHub must continue to use its separate, server-side encrypted credential.

## Safe testing guidance

- Do not place bearer tokens, GitHub PATs, or OAuth codes in prompts, source files, screenshots, or public issues.
- Do not expose the admin UI publicly. The current app has no MFA or network allow-list.
- A public HTTPS endpoint or a supported secure MCP tunnel is required for a cloud-hosted ChatGPT client. A local address by itself cannot be reached from ChatGPT.
- The ChatGPT custom MCP connection documentation currently limits full MCP to supported workspace plans and the web app; confirm the active account's controls before testing.

## References

- [MCP Authorization specification](https://modelcontextprotocol.io/specification/latest/basic/authorization)
- [MCP Streamable HTTP transport](https://modelcontextprotocol.io/specification/latest/basic/transports/streamable-http)
- [Connecting custom MCP servers in ChatGPT](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
