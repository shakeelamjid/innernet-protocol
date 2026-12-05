# Agent services v0.6.0 — commercial readiness

Apply over v0.5.0. Existing registry and provider contracts are untouched. The independent agent database receives an additive credit_topups table.

## Funded service allowances

`AGENT_TOPUPS_ENABLED=false` by default. Set it to true only after `AGENT_PAYMENTS_ENABLED=true`, treasury configuration and funded wallet tests. `GET /v1/credits/funding-options` describes limits. `POST /v1/credits/topups` takes `{"amount_microusdc":1000000}` (0.10–100 USDC) plus a persistent `Idempotency-Key`, authorization and standard x402 v2 payment negotiation. `GET /v1/credits/topups/{idem}` checks status. OAuth users can use `/mcp/funding` and `/mcp/funding/{idem}` with their scoped access token from an authorized payment client. These are nontransferable prepaid usage allowances; not a deposit or withdrawable wallet. No automatic top-ups or charges. Verify local rules and terms before enabling public funding. Existing operator-funded grants still work.

SDKs expose `fund_credits` / `fundCredits` and status methods. Set a spending cap explicitly large enough for the requested top-up. Keep the same idempotency key after any interruption. Never pay again using a new key while the old transaction is uncertain. The top-up credits and settlement journal application are atomic. Only recorded confirmed settlements are recovered; no uncertain payment is automatically rebroadcast or reconciled on-chain.

## Operations

`python ops_report.py` includes credit funding, grants, consumption and outstanding credits separately. These are operational counters, not an audited revenue statement. `python payment_report.py` lists unresolved settlements for operator review. `python backup.py /secure-backup/unique-name` creates a consistent SQLite snapshot and copies the receipt-signing key. Mount a private writable backup volume first (container root filesystem is read-only). Protect the output, encrypt at rest and move it off-host. To restore, stop the agent container, restore both files into an empty private data directory with correct ownership, and start a single worker. Never restore over a running SQLite database or keep stale WAL files. Test restore before launch.

## Launch gates

- Back up data and verify both homepage destinations and legacy links.
- Confirm public API HTTPS, test mode disabled, correct receipt public key and configured payment readiness.
- Verify real Base and Solana transactions from funded wallets (not performed here). Check treasury receipts and ledger totals independently; only then enable controlled public traffic.
- Validate the real OAuth authorization server and consent/payment authorization with hosted clients.
- Publish SDK packages and submit directories using authorized accounts; verify external acceptance. No submissions or live payments performed by this patch.
- Independently review security, load limits, retention, reconciliation and custody dependency before full production use.
