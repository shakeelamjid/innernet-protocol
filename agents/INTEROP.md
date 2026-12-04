# 0.5.0 major interoperability update

Apply after 0.4.0. Back up `/data` (SQLite database and receipt key) before redeploy. Only additive tables; same single-worker deployment. Existing provider and Send DBs are not touched.

## OAuth for hosted MCP
Set `AGENT_OAUTH_ISSUER` and `AGENT_OAUTH_JWKS_URL` to your trusted external authorization server and its HTTPS JWKS endpoint. Set `AGENT_OAUTH_AUDIENCE` to the exact public MCP URL (default https://innernetcorp.com/registry/agent-api/mcp). External provider must issue RS256 access JWTs with issuer, audience, subject, exp, iat and space-delimited scope. Require `agents:read` for access and `agents:write` to create/modify. Configure client registration/consent and resource indicators on the issuer; this release is a resource server, not an OAuth authorization server. MCP OAuth is separate from raw bearer identities and never forwards tokens. If OAuth configured, raw bearer remote MCP calls must switch to local SDK/stdio or use issuer tokens. Other REST/capability paths remain unchanged. OAuth tokens are only accepted at `/mcp`. No credentials are bundled. Test clients against the real issuer; dynamic registration and hosted review are external dependencies.

## Operator-funded credit allowance
This is an internal nontransferable service allowance, not an on-chain balance, self-serve deposit or seller payout. Unit: micro-USDC list-price equivalent. Grant only after operator authorization/verified funding; no automatic funding, refund or conversion. Inside running agents container:

```
python credit_admin.py --subject 'EXACT_ISSUER_SUBJECT' --amount 1000000 --reference 'unique-approved-reference'
python credit_admin.py --owner-hash '64_HEX_OWNER_HASH' --amount 1000000 --reference 'another-unique-reference'
python ops_report.py
```

One million units = $1 equivalent of service allowance. `GET /v1/credits` with raw bearer gives owner hash and balance. OAuth MCP uses `innernet_credit_balance`. Raw SDK users choose `billing='credit'`; direct x402 default unchanged. Debit and object reservation commit atomically; same idempotency key recovers interrupted activation without a second debit. Seller purchase is still separate direct payment. Do not grant credits merely because a client claims to have paid. Credit funding is local operator-only. Keep payment and allowance records distinct.

## Readiness
Before public rollout, configure real USDC treasury/facilitator, external issuer, approved seller and webhook destinations; perform funded Base/Solana test transactions, end-to-end OAuth with intended clients, security review, backup/restore and external directory verification. No automatic settlement of ambiguous transactions; use existing payment_report.py. Credits are not a replacement for on-chain reconciliation. Keep rate limits at ingress. All 30 operations remain staging; no new compute/provider rental or homepage changes. A2A implements v0.3 synchronous subset only. External SDK/framework package installation remains unverified.
