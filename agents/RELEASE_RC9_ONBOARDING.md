# INNERNET Agentic RC9 — onboarding and MCP diagnostics

Apply this overlay to the existing **innernet-protocol** repository, after RC8 Control Room. Do not create a new repository, replace the persistent data volume, rotate the pilot credential, change treasuries or redeploy the Human website. Redeploy the existing Registry Coolify resource; no new environment variables are needed for the included changes. Existing payment policy, data, credits, receipts and signing keys remain unchanged. No live payment is needed for verification.

## What changed
- GET and HEAD on the stateless MCP endpoint correctly return 405 with Allow: POST. Routine probes (including historical rows) stay in the activity feed and export but are no longer reported as rejected service calls. Real JSON-RPC errors are tracked as application errors. OAuth discovery 404 is labeled separately.
- A free onboarding guide at /v1/onboarding-guide and the innernet_onboarding MCP tool describe the active configuration, credential choices and funding limits. No payment, signature or service record is generated. The console displays actual funding and OAuth status.
- MCP discovery excludes paused services and operator-dependent seller delivery/webhook creation; read-only managed/OAuth credentials are not offered creation tools. Known existing paid results and follow-up routes remain accessible to authorized callers.
- Minimum credit top-up is 0.10 USDC (100,000 micro-USDC); maximum remains 100 USDC. Python and TypeScript SDK source versions updated. Old RC2 SDKs still require 1 USDC; upgrade to RC9 to use the new minimum.
- A local interactive Python funding command prompts for a separate funding key and an independently verified receiving address, an exact amount, a stable request ID, and explicit PAY authorization. The signer is invoked only for a verified, allowlisted quote. No private keys are sent to the API.
- Public authorization and treasury confirmation remain intentionally one-time UI confirmations, not persistent switches. The saved mode, registration and funding settings are the source of truth.

## Verification after redeploy (free)
Run on the VPS or any terminal with curl. The status and guide should remain public and show version RC9, registration and funding enabled if the saved configuration was enabled before deploy.
```sh
BASE=https://innernetcorp.com/registry/agent-api
curl -fsS "$BASE/healthz"
curl -fsS "$BASE/v1/status"
curl -fsS "$BASE/v1/onboarding-guide"
curl -fsS "$BASE/v1/credits/funding-options"
curl -sS -i "$BASE/mcp"
curl -fsS "$BASE/mcp" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"rc9-smoke","version":"1"}}}'
curl -fsS "$BASE/mcp" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"innernet_onboarding","arguments":{}}}'
```
Expected: GET MCP 405, POST initialize 200, free tool result 200 if OAuth is not configured. If OAuth is enabled, configure a valid authenticated client before POST tests. Root paid OpenAPI should identify 1.0.0-rc.9 and advertise the same public paid services as before (28 when all 28 general services are available). No signed payment is sent by these commands.

## Agent onboarding
For wallet-capable REST agents: generate a random 32-byte base64url bearer locally, store it securely, use a stable idempotency key, and follow the x402 quote using an authorized local wallet. No account required for direct public payments.

For credit-based MCP agents: open https://innernetcorp.com/registry/agent-api/console, register, save the one-time recovery credential, create an agent, issue a fund key and separately a budgeted write key. Install the RC9 Python SDK with wallet extras (from the local repository):
```sh
python -m pip install './agents/sdk/python[wallet]'
python -m innernet_agents.fund_local
```
The fund utility also supports checking an existing funding request without signing. Fund only when the receiving address and amount are independently verified and explicitly authorized. Retain the original request ID; do not pay again if settlement is uncertain. Then configure the local MCP adapter using the console's configuration or remote MCP with a custom Authorization: Bearer <write-key> header, when the client supports it. Never expose credentials to model prompts or telemetry. No dedicated treasury wallet is required.

## Remaining external work
Automatic OAuth-only hosted MCP connection is not configured. Requires the operator's chosen external HTTPS issuer with JWKS, correct audience (the exact MCP resource URL), appropriate read/write scopes and a compatible OAuth client/funding workflow. Do not advertise OAuth readiness until verified. This release continues the existing 2025 MCP handshake subset; newest 2026-07-28 modern MCP discovery is not implemented. GET/HEAD 405 is normal for the stateless transport and is not a live paid rejection. Live credit top-up at the new minimum, all-chain finalized settlement, third-party client interoperability and package-directory publication are not certified. The RC9 SDK is available as a local build, not an npm/PyPI publication. No contact email is invented.

## Offline validation
New onboarding/managed funding integration tests use a fake facilitator and prove exactly one simulated settlement, same-key replay, credit usage, spending cap and key scope restrictions. Existing control-room regressions and TypeScript quote-guard tests pass. Build smoke verifies paid discovery and new free onboarding through the embedded ingress with payments disabled. No live funds moved.
