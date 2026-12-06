# INNERNET RC17 — compatibility and buyer diagnostics

Apply this repository-root overlay to shakeelamjid/innernet-protocol (on existing RC16). Commit all included files and redeploy **innernet-registry** in Coolify. Keep persistent volumes. No website delta, new environment variables, payment mode, treasury, prices or registration changes. Activity database adds one nullable telemetry column automatically; old rows remain unchanged.

- MCP: older 2024-11-05 clients can negotiate their revision. Unversioned free server/discover probes can obtain capabilities. Explicit modern requests still require matching MCP-Protocol-Version and Mcp-Method headers and valid metadata; contradictory/missing required headers cannot safely be treated as valid paid calls. Response includes expected routing headers when relevant. No special monitor allowlist.
- Investigation: validated-input quote count and historical unknown-input count are distinct from GET price inquiries and broad candidate counts. Transport breakdown separates REST, MCP, A2A and discovery; error counts are not necessarily buyer failures.
- Marketplace: fetch up to 1,000 public CDP catalog resources over at most ten pages (time bounded). Deduplicated metadata, partial results labelled, no payment. Competitor offer prices are not actual purchase amounts; comparable scope must be reviewed.
- Base transfer inspection: if Blockscout fails, attempt two fixed public Base RPCs. The fallback examines the latest 2,000 finalized blocks only, filters native USDC outgoing transfer logs, and identifies transfers by transaction/log. It cannot prove a particular purchased endpoint or lost sale. If providers fail, use the explorer links or manual evidence.
- No prices changed; no new integration credentials. Existing activity, settings and settlements remain accessible.

After deployment, hard-refresh /registry/admin-agents; verify /registry/agent-api/v1/status returns the current public mode and /registry/agent-api/healthz identifies 1.0.0-rc.17. Open Investigate and fetch public catalog; check transport breakdown and input coverage. Verify fresh MCP discovery calls rather than expecting historical errors to disappear.

Offline tests use simulated payment/provider results. Live production verification remains pending redeployment.
