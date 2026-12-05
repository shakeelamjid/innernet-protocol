# RC11 — MCP readiness and monitor diagnostics

Overlay this delta on the already deployed RC10 **innernet-protocol** repository root (not the website repository). Commit and redeploy the Coolify innernet-registry application. Keep all existing volumes, environment variables, payment policy, treasury addresses, prices, credentials, and service data. RC10 SDK clients remain usable; no package reinstall.

## Live audit baseline
Glimind checked https://innernetcorp.com/registry/agent-api/mcp on 2026-12-05 at 12:09 UTC: 65/100 (D), 0 errors, 2 warnings, 37 tools. Protocol, reliability, stability and schema scores were all 100. It recommended descriptions, safety annotations, output schemas and differentiation of duplicate tool descriptions; browser-origin compatibility was 70. This delta addresses the four metadata recommendations. Foreign-origin requests continue to be denied deliberately: arbitrary browser CORS is not needed for remote MCP clients and is not enabled for a score.

## Changes
- All advertised MCP tools have documented input parameters, explicit read/write safety annotations, and success output schemas. Successful tool results now include structuredContent alongside the existing text payload. All service execution, authentication, price and settlement logic is unchanged.
- The three proof tools retain their shared underlying signed-record semantics and disclaimers, but their descriptions specify their intended use.
- The private activity database adds a nullable JSON-RPC error-code column through an additive migration; recent MCP errors show a specific diagnostic in the dashboard and CSV. Old rows remain intact; no raw request bodies, credentials, IP addresses or client-provided error text are recorded.
- Legacy initialize handshake and modern server/discover remain supported. Correctly reject malformed requests, wrong protocol headers, foreign browser origins and unsupported modern initialize. No user-agent bypass for SentinelOracle. These intentional errors cannot be eliminated honestly from arbitrary crawler probes.

## After deployment
- Verify health: https://innernetcorp.com/registry/agent-api/healthz must report 1.0.0-rc.11.
- Re-run the free external checker at https://glimind.com/check with the MCP endpoint above. Target an improved grade, but the external site's scoring and historical uptime are not under INNERNET control. No real payment required.
- Review new live calls; if a valid probe fails, inspect its new error code. Historical errors will not be backfilled.
- Offline checks passed: RC11 metadata/structured-output and protocol test, RC10 wire/authorization (4), RC9 onboarding/funding (2), control room (2). No mainnet transactions or live deployment were performed. The wider pytest suite was unavailable in the validation environment.

Run the new local test from the repository root with the agent dependencies and jsonschema installed:
    PYTHONPATH="$PWD:$PWD/agents:$PWD/agents/tests" python -c 'from test_rc11_readiness import test_readiness; test_readiness()'
