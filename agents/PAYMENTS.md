# Agent Services v0.4.0 — commercial activation candidate

This additive update targets v0.3.0. Existing Send, accounts, providers, split contracts, homepage and menu are unchanged. The agent service continues to use its own volume and company-operated storage. No CPU/GPU or AI inference services. All 30 entries remain staging implementations.

## Coolify setup
Back up `/data/agents.db` (SQLite consistent backup, not a raw copy while writing) and `/data/receipt.key` before redeploying. Apply this delta to the protocol repository, then redeploy the existing agent service using `compose.agents.coolify.yaml`. Keep a single worker and replica. This release explicitly defaults `AGENT_PAYMENTS_ENABLED=false`; an existing configured paid deployment must consciously re-enable after preflight. Never set the local test bypass on a public deployment. The application rejects a combination of actual payment enablement and test bypass.

Environment variables (server-side secrets in Coolify, never committed):

| Variable | Value |
|---|---|
| `AGENT_PUBLIC_URL` | `https://innernetcorp.com/registry/agent-api` (or exact deployed HTTPS origin) |
| `AGENT_PAYMENTS_ENABLED` | `false` until approved staging smoke testing; `true` only for controlled paid testing |
| `AGENT_FACILITATOR` | `https://api.cdp.coinbase.com/platform/v2/x402` or your explicitly trusted HTTPS facilitator |
| `AGENT_CDP_KEY_ID` | CDP API key ID for the official facilitator |
| `AGENT_CDP_KEY_SECRET` | matching Ed25519 base64 credential, not a wallet key |
| `AGENT_TREASURIES_JSON` | JSON map of supported CAIP-2 network identifiers to company-controlled public receiving addresses |

Example shape (replace placeholders; these are not valid addresses):
```json
{"eip155:8453":"<company Base address>","solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp":"<company Solana address>"}
```
Configured network allowlist: Base (`eip155:8453`), Solana (above), Polygon (`eip155:137`), Arbitrum (`eip155:42161`), Optimism (`eip155:10`), Avalanche (`eip155:43114`), Ethereum (`eip155:1`). Native USDC only. Availability depends on facilitator `/supported`, network-specific token authorization domain and correct treasury configuration. Check Circle's token addresses and domain settings independently before every chain launch. There is one configured facilitator, not automatic failover. No bridging, automatic treasury swaps, custom token or provider revenue changes. No facilitator credentials have been supplied or live calls validated in this release.

`GET /healthz` confirms process health. `GET /v1/payment-readiness` reports `disabled`, `configured`, `unavailable`, or `facilitator_unavailable`. `configured` only means that at least one compatible quote can be issued; it does NOT prove settlement. `GET /v1/networks` returns usable quote options. Validate public HTTPS and header forwarding; ensure no caching or logging of Authorization, payment headers or encrypted request bodies. Rate-limit unauthenticated discovery and write requests. Restrict access until independent security, privacy, and financial review. Test small amounts in a controlled environment before enabling general traffic; the supplied allowlist is mainnet only and does not configure a testnet sandbox.

## Payment recovery
Every new paid request and purchase records requirements, a payment payload digest and reservation state before invoking the facilitator. The confirmation is committed before activating the object or delivering the result. A retry of the original request can recover a durable confirmed result without sending another transaction. If the facilitator call times out or returns unconfirmed, the state stays uncertain and no automatic repeat is attempted. A reported transaction reference is kept for review, not treated as proof.

- `GET /v1/requests/{idempotency_key}` using the original owner bearer.
- `GET /v1/delivery/{id}/purchase-status` using the designated buyer bearer.
- Status: `reserved`, `uncertain`, `confirmed`, `applied` (or legacy/test). `retry_same_request=true` means a recorded confirmation or completed request can be recovered with the same encrypted body and idempotency key. It does not authorize a new payment. A 404 can occur before reservation; inspect your client logs and payment evidence before retrying. Never re-encrypt or create a new key to resolve an uncertain charge.
- Operator read-only report inside the agent container: `python payment_report.py --db /data/agents.db`. It lists unresolved reservations and transaction references when available, and counts legacy pending requests. Protect report output. It does not alter balances or submit payments.

A crash between actual blockchain settlement and persistence of the facilitator result still requires manual reconciliation. Unknown/legacy pending rows are intentionally not auto-resolved. Before manual intervention, obtain definitive network, native asset, amount, destination, payer and unique transaction evidence from your trusted facilitator and chain; check duplicate usage and preserve the original records. No automatic RPC reconciliation, refund or operator write endpoint is provided. Recorded confirmations that are retried after the resource expires may return a receipt for an expired resource; arrange remediation with the operator. Production launch still requires a documented refund/reconciliation procedure and tests.

## Wallet SDKs
Python: `pip install './agents/sdk/python[wallet,custody]'` from repository root (optional official x402 2.30.0 and threshold dependencies). TypeScript: `npm install ./agents/sdk/typescript`, then install `@x402/core @x402/evm @x402/svm viem @solana/kit @scure/base` as needed, pin and audit the resolved versions before deployment. These adapters use official x402 mechanisms rather than hand-written blockchain signatures. They were syntax/policy tested with mocked signing only; the optional external wallet packages were not installed or exercised here. The legacy callback signer remains supported.

Python example (persist token, AES key, exact encrypted body and idempotency key securely before submission):
```python
import os, json, uuid
from innernet_agents import Innernet, local_wallet_signer, new_key, encrypt
signer = local_wallet_signer(evm_private_key=os.getenv('INNERNET_EVM_PRIVATE_KEY'), solana_private_key=os.getenv('INNERNET_SOLANA_PRIVATE_KEY'))
addresses = json.loads(os.environ['INNERNET_TREASURIES'])
client = Innernet(os.environ['INNERNET_TOKEN'], signer=signer,
                  networks=list(addresses), treasuries=addresses, max_microusdc=3000)
key = new_key()
body = {'namespace':'agent','key':'session','envelope':encrypt(b'context',key)}
idem = uuid.uuid4().hex
# Persist body, idem and key locally before calling.
result = client.call('store_agent_memory',body,idempotency_key=idem)
```
JS: `const signer = await localWalletSigner({evmPrivateKey: process.env.INNERNET_EVM_PRIVATE_KEY, solanaPrivateKey: process.env.INNERNET_SOLANA_PRIVATE_KEY});` or `cdpSigner(account, 'eip155:8453')` for an explicitly authorized CDP-managed account. Use `x402Signer(client)` / Python `x402_signer(client)` for preconfigured official clients. Private keys stay local; use a dedicated limited-funds wallet and secure secret injection, never expose keys to MCP tools. Both SDKs validate resource origin, native USDC, chain, destination, positive integer amount and per-operation cap before signing. The cap is per payment, not a daily/cumulative budget. Local MCP can use the same environment-injected private keys or an explicit callback module. Do not put wallet keys in shared configuration files or chats.

## References and validation
- https://github.com/x402-foundation/x402/blob/main/docs/schemes/exact.mdx
- https://github.com/x402-foundation/x402/blob/main/python/x402/README.md
- https://github.com/coinbase/cdp-sdk/blob/main/typescript/packages/cdp-sdk/README.md
- https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md

`python -m pytest -q agents/tests --disable-warnings` and `node --test agents/sdk/typescript/payment.test.js` from root. Local results: 31 Python pass, one optional Shamir test skipped; two Node pass. Test facilitators are simulated. No live blockchain transactions, Docker deployment, package publication, Bazaar indexing, OAuth, A2A or directory submission was performed. Next release should focus on these distribution/authentication integrations after controlled payment smoke tests.
