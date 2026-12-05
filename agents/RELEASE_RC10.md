# INNERNET Agentic RC10 — cumulative MCP and onboarding release

Deploy this overlay on the existing innernet-protocol repository running RC7.1 or later. It includes RC8 Control Room and RC9 onboarding fixes; no separate RC8/RC9 deploy is required. Keep the existing Coolify Registry resource, persistent storage and environment. No website delta, new wallet, credential rotation, or live payment is needed. The update does not change saved public/pilot mode, treasury addresses, service prices, top-up or registration choices.

## Included
- Live activity distinguishes normal stateless MCP GET/HEAD/DELETE transport probes from genuine rejected execution calls. OAuth discovery 404 remains visible but means no issuer is configured.
- Supports the existing initialize/notifications handshake (2025-03-26, 2025-06-18 and 2025-11-25) and modern 2026-07-28 server/discover with per-request metadata and validated MCP headers. Registry ingress forwards the required headers. No server-initiated SSE stream.
- Free onboarding tool and public onboarding guide expose actual configured status, available services and funding guidance. Paid service discovery excludes unavailable dependencies. Existing authorized paid results are preserved.
- Credit top-ups start at 0.10 USDC; local Python funding command verifies the quote and requires explicit authorization. Managed keys retain their scopes and budgets. Direct public wallet x402 REST payments do not require account registration.
- External OAuth authentication remains optional; protected-resource discovery and authentication challenges are available when configured. Tokens must have the correct issuer, audience, expiry and read/write scopes. Existing managed keys and external OAuth subjects remain separate.
- RC10 Python wheel and npm tarball can be installed locally; registry manifest is prepared, not published. No new email address or external account has been assumed.

## Free post-deploy verification
```sh
BASE=https://innernetcorp.com/registry/agent-api
curl -fsS "$BASE/healthz"
curl -fsS "$BASE/v1/status"
curl -fsS "$BASE/v1/onboarding-guide"
curl -sS -i "$BASE/mcp"
curl -fsS "$BASE/mcp" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' --data '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```
Health should show version 1.0.0-rc.10, GET MCP should return 405 with Allow: POST, and discovery should return supportedVersions with 2026-07-28 and resultType complete. Where external OAuth is configured, POST without authorization may correctly return 401; use a valid credential kept outside logs to verify. Do not send a payment to test connectivity.

## OAuth-only clients — remaining external setup
Choose an authorization server that supports the MCP authorization flow: HTTPS authorization server metadata discovery, authorization code + PKCE, appropriate client registration, resource indicators/audience, and signed RS256 JWT access tokens with a kid, sub, iss, aud, iat, exp and scope claim. Configure its exact issuer and JWKS URL, then set Registry runtime variables:
- AGENT_OAUTH_ISSUER (chosen issuer)
- AGENT_OAUTH_JWKS_URL (chosen issuer's HTTPS JWKS endpoint)
- AGENT_OAUTH_AUDIENCE=https://innernetcorp.com/registry/agent-api/mcp

The provider must issue agents:read and, for write/funding, agents:write as well. The app validates tokens; it does not issue OAuth authorization codes, enroll clients at the provider, or link OAuth identities to managed accounts. An OAuth-authenticated principal may fund its own credits via /mcp/funding (write scope required, explicitly authorized x402 payment), then spend those credits through MCP. Verify the issuer and the target client end to end before announcing automatic onboarding. Do not add placeholder environment values. For manual clients, managed credentials already work without an issuer.

## Verification and remaining work
Offline tests cover modern/legacy ingress, discovery, malformed headers, read-only and write scopes, OAuth invalid audience/expiry, budgeted credit replay, and no settlement during discovery. Build smoke uses temporary data and disabled payments. No mainnet settlement, live public deployment, OAuth provider, external-client certification or package-directory publication is claimed. Seller delivery and webhook creation still need operator-approved configurations. Existing active treasury networks are not modified or automatically certified.
