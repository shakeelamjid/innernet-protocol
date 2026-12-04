# INNERNET Agent Services 1.0.0-rc.1 — combined launch candidate

Apply over v0.7.0. The Human/Agentic split homepage, Human Send application, legacy registry, provider terms and existing payouts are unchanged. All agent services run on INNERNET-operated storage. No compute rental. This is a release candidate, not a verified live production release.

## Deployment order
1. Snapshot the existing agent DB and receipt signing key, using `backup.py` and encrypted external storage. Never delete the original Coolify data volume. Retain previous images and a tested database backup. Do not restore a stale payment ledger over newer confirmed transactions.
2. Deploy the agent compose service using the same `/data` volume, one worker, HTTPS at `https://api.innernetcorp.com`. Add optional settings below. Deploy the website delta after health checks.
3. Run `python launch_check.py --online`, `python ops_report.py`, `python payment_report.py`, `python reconcile.py`. Review pending settlements without re-paying them. Use `python public_smoke.py https://api.innernetcorp.com` from outside the deployment (read-only).
4. Configure explicit native USDC treasury addresses, facilitator and RPC endpoints per PAYMENTS.md / PRODUCTION.md. Enable payments only for controlled testing after verifying wallet ownership and fee payer configuration; separately enable top-ups. Execute one authorized funded-wallet transaction per launch chain (Base and Solana first), verify actual receipt and independent finalized transaction evidence, repeat same idempotency key and confirm no extra charge. Test an interrupted confirmed payment and recovery, then check ledger consistency.
5. Enable self-service registration only after the reverse proxy has per-client abuse limits, TLS, no authorization/body logging, backup monitoring and a security review. New accounts have zero credits. Enable hosted MCP only with an actual external OAuth issuer and funded principal; managed API keys are a separate access route, not OAuth accounts.
6. Run CI including the skipped local threshold reconstruction test, actual wallet dependency tests, security review and load/restore drills. Exercise every service against real deployment; separately configure approved sellers and webhook destinations. Test actual hosted clients. Publish only validated features.

## New variables (defaults safe/off)
`AGENT_SELF_SERVICE_ENABLED=false`, `AGENT_MAX_ACCOUNTS=1000`, `AGENT_SIGNUPS_PER_HOUR=20`. Existing `AGENT_PAYMENTS_ENABLED` and `AGENT_TOPUPS_ENABLED` still default to false. Registration limits are global and do not substitute for edge abuse protection. `AGENT_OPS_TOKEN` protects aggregate metrics. No change to legacy provider variables.

## Developer console
Visit `/console` on the API host, linked from `/agents/` on the website. The account recovery credential (`ina_...`) is displayed once; store it offline. No email verification or account reset. Do not share it with an agent. Create up to 20 independent agent namespaces per account. Each has its own balance, objects and usage. Issue a key (`ink_...`) with one of:
- `read`: retrieve authorized objects, workflow state and history; no writes.
- `write`: credit-billed creation with a lifetime budget in integer micro-USDC, plus authorized non-billed workflow actions. No new on-chain payments or seller purchases with this key. Use explicit participant capabilities for recipient/approval actions. Rotate by issuing another key and revoking the old one; agent data stays available to its new keys. No automatic replenishment of the key budget.
- `fund`: top up the agent's credits using a separate locally authorized wallet. Cannot access encrypted objects or execute service operations. The funding SDK must pin allowed chains, native USDC and treasury addresses and a maximum payment amount. This key alone cannot sign a wallet transaction.

The account credential manages keys and shows balances; it is not a service credential. Credentials are hashed server-side, displayed once, and never stored in browser local storage. Loss of the account recovery credential has no self-service reset. No automatic wallet connection or browser signing; wallet funding occurs in the SDK/CLI. Operators may use `credit_admin.py --owner-hash <agent-id>` with audited reference to allocate test credits. Legacy raw bearer and existing OAuth principals remain independent. Payment-gated seller purchases use the existing separately authorized raw bearer workflow; managed keys cannot buy seller assets. Seller and webhook allowlists still require operator configuration.

## Local SDK
Use the downloadable packages. For a funded write key:
```python
from innernet_agents import Innernet
c = Innernet(token=AGENT_WRITE_KEY, billing='credit')
result = c.create_timestamp_proof({'sha256': DOCUMENT_SHA256}, idempotency_key='proof-001')
```
For explicit funding, use `Innernet(token=FUND_KEY, signer=authorized_signer, max_microusdc=1_000_000, networks=[CHAIN_ID], treasuries={CHAIN_ID: VERIFIED_TREASURY})` and `fund_credits(1_000_000, idempotency_key='fund-001')`. Optional wallet dependencies must be installed and verified. Never pass wallet private keys to a model or browser console. `innernet-agents fund --amount-microusdc 1000000 --idempotency-key fund-001` uses configured local signer and allowlist. See PAYMENTS.md.

## A2A and publication
Legacy `/.well-known/agent-card.json` and `/a2a` remain v0.3 by default. The additive 1.0 synchronous structured-data binding is `/a2a/v1` and `/a2a/v1/agent-card.json` (also `/.well-known/agent-card.json?version=1.0`). No streaming, push or persistent A2A task protocol. See distribution/INTEGRATIONS.md. Do not claim full A2A certification. Registry submission and package publication must be performed by authorized account owners after external testing. See distribution/LAUNCH_DIRECTORY.md.

## Release gate
Before public production: live Base/Solana receipts and reconciliation; tested wallet dependencies; full custody reconstruction; deployed OAuth and hosted MCP; seller and webhook checks; abuse/load testing, restore drill, independent security review; public package ownership and directory approvals. The existing reconciliation tool is read-only; uncertain transactions need operator review. No proof of those external activities is bundled.
