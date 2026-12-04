# Agent Services v0.7.0 — production operations

Apply to v0.6.0. The Human/Agentic split homepage, Human UI, legacy registry, providers and payout contracts are unchanged. Keep one Uvicorn worker and one replica with the persistent `/data` volume. Back up the database and receipt key before deploying. No live payment, registration or external platform acceptance is implied.

## Coolify configuration

- `AGENT_OPS_TOKEN`: optional independent random secret (generate with `python -c "import secrets;print(secrets.token_urlsafe(48))"`). Do not reuse user or treasury credentials. Keep `/ops/` behind an operator-only network/proxy allowlist where feasible. Without this token the endpoints return 404.
- `AGENT_RPC_URLS_JSON`: JSON mapping existing CAIP-2 network identifiers to trusted HTTPS read-only RPC URLs. Example structure: `{"eip155:8453":"https://YOUR_BASE_RPC","solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp":"https://YOUR_SOLANA_RPC"}`. Replace placeholders. RPC credentials stay server-side. Never use a URL supplied by a buyer.
- `AGENT_MAX_INFLIGHT` (default 32) and `AGENT_REQUESTS_PER_MINUTE` (default 600): process-wide guard, not per-account or distributed throttling. Set reverse-proxy request and connection limits, timeouts and per-IP abuse protection as well. Overload returns 429/503. Actual buffered request size is limited to 1,410,000 bytes and the body deadline is 15 seconds.

## Operator commands (inside agent container)

```
python launch_check.py
python launch_check.py --online
python ops_report.py
python payment_report.py
python reconcile.py --limit 100
```

Preflight is non-mutating; online mode reads facilitator capabilities only. The report distinguishes direct service settlement, seller proceeds, credit funding, grants, usage, and remaining allowances. Do not add funding and usage together as revenue. Figures are gross ledger amounts, not audited accounting, and exclude transactions not recorded as applied. Configure a private scrape of `/ops/metrics` with `Authorization: Bearer <AGENT_OPS_TOKEN>` or retrieve `/ops/summary`. Public `/healthz` remains a liveness endpoint. Monitoring is not installed automatically.

Reconciliation checks finalized EVM USDC transfer logs and finalized Solana native USDC recipient balance deltas, using the configured RPC endpoints. It reports missing references, wrong amounts, failed transactions, missing configuration and unavailable evidence. It **does not** prove the transaction was authorized for the reserved request; a matching amount can belong to another payment. It does not allocate credits, modify the journal or submit a transaction. Uncertain transactions with no transaction ID must be investigated using facilitator records. Do not resubmit them or grant access solely on a matching transfer. Confirmed locally journaled payments continue to recover using the existing recovery path.

## Production acceptance gates

1. Deploy with payments/topups disabled. Check `/healthz`, `/v1/services`, `/openapi.json`, `/mcp`, A2A card and website Human/Agentic routes. Check backup restore on an isolated volume; retain receipt key.
2. Configure approved treasury, OAuth issuer, webhook and seller destinations as needed. Inspect `launch_check.py --online` and private metrics. Verify real provider identity and OAuth registration with each hosted environment.
3. Run a deliberate small live payment on Base and Solana using your own authorized wallets. Independently verify native USDC receipt, amount, treasury, request identity, returned receipt and duplicate request handling. Test credit topup separately and record transaction references. Never enable payment merely because the configuration is accepted.
4. Publish SDKs using authorized npm/PyPI accounts only after dependency, license, namespace and signing reviews. Verify downloaded SHA-256 checksums. Submit the current manifest to the official MCP registry and eligible x402/agent directories; review and acceptance are external actions.
5. Test production concurrency, abuse protection, quota/retention policies, restore and incident handling. Obtain independent security review before broad availability. Single-worker SQLite is not a horizontally scalable service.

The new `/v1/credits/history` endpoint is paginated and owner-scoped. `/mcp/credits/history` supports the existing OAuth resource audience and read scope. SDKs provide `credit_history()` and `creditHistory()`. No content or wallet keys appear in aggregate metrics.
