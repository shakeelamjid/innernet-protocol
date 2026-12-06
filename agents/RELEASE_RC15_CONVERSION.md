# INNERNET RC15 — buyer conversion and diagnostics

Overlay this cumulative delta on the **innernet-protocol** repository (RC14 baseline).
Commit the files at repository root, push, and redeploy the existing **innernet-registry**
Coolify resource. No environment-variable, wallet, pricing, pilot, credit, or Human
service changes are required. Keep the persistent volume. The deployment label and
version-independent build smoke are included.

## Buyer path
- Free MCP and REST price discovery now expose a quote for public private-service offers.
  The quote and tool descriptions explicitly tell buyers to configure a retained local
  bearer **before** authorizing private-service payments. A signed private request without
  that credential is rejected before payment verification/settlement. An x402-auto-pay
  client that cannot set authorization headers should use wallet-only proof tools first.
- Three digest proof tools remain wallet-only, with no registration or bearer required.
  A signed proof is INNERNET's attestation, not independent notarization.
- GET /v1/preview?operation=create_timestamp_proof returns a free illustrative input,
  price and access requirements; no signing, storage or payment occurs. Every catalog
  entry includes example input, access requirements and preview URL.
- Bazaar and public OpenAPI include documented actual input schemas and sample inputs.
  Synthetic examples are explicitly not real private data or credentials. Replace keys,
  capabilities, digests and deadlines; identity, temporary grant, seller and webhook
  examples require caller-specific prerequisites.

## Dashboard
Activity now includes a buyer journey panel and CSV. Known monitor, crawler and browser
quotes are separated from possible buyer quotes. The stages are event counts, not a
matched funnel; anonymous calls cannot be identified. Payer wallet counts depend on
reported journal payer addresses, include tests, and report missing payer information.
Existing activity, payment journal, policies and receipt signing key remain unchanged.
No retrospective claim of actual customer conversions is made.

## Verification after deploy
- /registry/agent-api/healthz reports 1.0.0-rc.15
- /registry/agent-api/v1/preview?operation=create_timestamp_proof returns free:true,
  charged:false, access.wallet_only:true.
- /openapi.json and /registry/agent-api/discovery/openapi.json report the release.
- /registry/admin-agents Activity displays Buyer journey (hard refresh if needed).
- No payment is needed for these checks.

Local validation: MCP protocol regression, mocked payment/replay/private boundary,
synthetic examples, telemetry and agent health smoke. Real facilitator settlement
and Docker build require the deployment environment.
