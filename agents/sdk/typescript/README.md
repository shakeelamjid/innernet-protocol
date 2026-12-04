# INNERNET Agent SDK (preview)
Install locally with `npm install ./agents/sdk/typescript`. Node 20+. See agents/README.md for payment signer, encryption, retry and deployment requirements. Package is not published. Never send plaintext secrets or wallet private keys to a tool host.

### Workflows (0.2.0)
Use `client.workflow(id)`, `client.workflowAction(id, action, body, idempotencyKey)`, and `client.resolveIdentity(id)`. Use a dedicated participant token in a separate client. See `agents/WORKFLOWS.md` for the complete operation contract and security limits.

See `agents/EXTRAS.md` for v0.3 custody share access, direct seller purchase with explicit seller address allowlist, and webhook event publishing/status. Threshold splitting is a local Python optional helper or externally supplied interoperable shares; no JS threshold primitive bundled.

## v0.4 wallet adapters
Use `localWalletSigner({evmPrivateKey,solanaPrivateKey})`, `x402Signer(client)`, or `cdpSigner(account,network)` with explicitly authorized wallets. Optional packages are listed in package.json. See agents/PAYMENTS.md for installation, treasury policies and recovery. Native signing dependencies and live payments have not been verified locally. `requestStatus`, `purchaseStatus` and `readiness` support settlement inspection.

0.5.0: All 30 named creation methods, `billing: "credit"`, `creditBalance()`, `agentCard()` and `a2aCall()` are included. Credits require operator allocation. A2A supports synchronous v0.3 messages only.

## Credit history (v0.7.0)
`await client.creditHistory(50, 0)` returns newest-first owner-scoped ledger entries and a `next_cursor`; pass that cursor as the second argument to continue. Do not count top-ups and usage twice as revenue.

## 1.0 release candidate
Account management: `accountProfile`, `createAgent`, `issueAgentKey`, `revokeAgentKey` with a separate account recovery credential. Write keys use credit billing and an enforced lifetime creation budget. Funding keys are separate; `fundCredits` requires a local wallet signer and explicit treasury allowlist. See `agents/RELEASE_1_0.md`. `a2aV1Call` and `a2aV1Card` add the synchronous 1.0 binding without replacing legacy v0.3. No live settlement or full external conformance certification.
