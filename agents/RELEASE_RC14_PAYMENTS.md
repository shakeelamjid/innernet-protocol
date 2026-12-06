# INNERNET RC14 — buyer compatibility

This complete RC14 delta replaces the earlier RC14 payment delta and build hotfix. Apply all files to the root of shakeelamjid/innernet-protocol after RC13 (or a partially uploaded RC14). Commit the
changed files and redeploy innernet-registry in Coolify. No website delta,
new environment variables, new wallet, database reset, or credential rotation.
The activity migration adds a nullable column; it retains existing records.
Existing launch policy, currencies, wallets, private owner credentials and
credit ledger remain unchanged.

## What changes
- Three digest proof services (timestamp, integrity, signed receipt) can be
  purchased with a wallet alone in public mode. Keep the returned signed proof
  and receipt. Anonymous proof purchase does not create a retrievable private
  account. A party that knows the exact payment authorization and body may
  replay it to recover that same public proof.
- Private services still need a random 32-byte base64url bearer (generated
  locally, no registration necessary). Retain the bearer for later access.
- Direct x402 can derive the request replay key from the authorization when
  no explicit idempotency key is supplied. Credit calls still require a key.
  Never sign a second payment for an uncertain outcome. Reuse the same body
  and payment; for private authenticated requests retain an explicit key for
  status lookup. An anonymous proof cannot be looked up by bearer.
- MCP returns the x402 challenge as JSON in structuredContent and text, accepts
  payment in params._meta["x402/payment"], and returns settlement metadata as
  _meta["x402/payment-response"]. Existing explicit REST header and credit
  flows remain supported. Public wallet-only MCP requires OAuth not to be
  enforced on that endpoint; no existing OAuth security is bypassed.
- PaymentPayload resource is optional per x402 v2. A supplied URL must match.
  Full payment requirements and facilitator verification remain mandatory.
- Dashboard counts observed signatures, verified service payment calls, signed
  4xx and signed 5xx outcomes, and applied settlements separately. Signed
  requests are not unique buyers; pre-RC14 MCP metadata/verification may not
  have been recorded. No payloads or bearer tokens recorded.

## No-payment deployment check
    curl -fsS https://innernetcorp.com/registry/agent-api/healthz
    curl -fsS https://innernetcorp.com/registry/agent-api/v1/payment-readiness
    curl -sS -w '\nHTTP %{http_code}\n' -H 'Content-Type: application/json' \
      -d '{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}' \
      https://innernetcorp.com/registry/agent-api/v1/create_timestamp_proof
    curl -sS -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
      -H 'MCP-Protocol-Version: 2025-06-18' \
      -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"innernet_create_timestamp_proof","arguments":{"sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}' \
      https://innernetcorp.com/registry/agent-api/mcp

Expect RC14 health, configured payment networks, HTTP 402 REST and an MCP
isError:true tool result containing an x402Version:2 quote with accepts.
No signing, settlement or data creation is attempted by these commands.
A real end-to-end paid purchase is a separate operator-authorized test.

## Local validation
15 unit tests passed using an isolated simulated facilitator; cover public
proofs, replay, private owner isolation, payment mismatch, pilot restrictions,
legacy and modern MCP, dashboard and onboarding. pytest-only tests could
not run in the current workspace (pytest unavailable). No real funds moved.

## Deployment build correction
The registry Dockerfile image label now matches RC14. The build health smoke reads the expected release from agents/catalog.json, so later version changes no longer require editing hard-coded smoke assertions. It retains the health, discovery, MCP and no-payment checks. The patched agent build smoke and 11 unittest cases passed again locally. Registry smoke could not execute locally because the registry webauthn dependency is absent; the complete Docker build must be confirmed in Coolify.
