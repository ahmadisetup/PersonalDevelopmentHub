# Connecting from ChatGPT

This document describes the current MVP limitations. Check the current ChatGPT product UI and workspace permissions before planning an integration.

The server must be reachable through a public HTTPS URL or a supported secure MCP tunnel. A localhost or private LAN address is not reachable by a cloud-hosted ChatGPT service.

## Authentication compatibility

The current PDH package issues its own opaque bearer token. ChatGPT custom MCP connection flows may require OAuth and may not offer a generic arbitrary bearer-token field. Therefore, this package's bearer-token MCP endpoint is suitable for MCP clients that let you configure an Authorization header, but **it is not yet a guaranteed direct ChatGPT connection**.

For direct ChatGPT integration, implement and validate an OAuth 2.1 Authorization Code + PKCE authorization server conforming to MCP authorization requirements, including:
- Protected-resource metadata at `/.well-known/oauth-protected-resource`
- OAuth authorization-server metadata
- Authorization code + PKCE S256
- Token and refresh-token endpoints
- Resource/audience binding and scope enforcement
- Consent page allowing the owner to approve a project and expiry
- Short-lived access tokens and revocation checked on every tool call

Do not put the bearer token in a chat prompt. Do not share it between users of a shared account. Anyone who obtains a bearer token can use it until it expires or is revoked.
