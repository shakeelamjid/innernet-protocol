# RC13 — Legacy version routing and optional collection discovery

Overlay on RC12 **innernet-protocol** repository root. Commit and redeploy the existing Coolify innernet-registry. No website update, new environment variable, wallet, payment, pilot, service activation or database reset is needed.

## Production finding
The post-RC12 CSV records SentinelOracle calls with requested revision 2025-06-18 rejected with -32022, while 2026-07-28 discovery/list succeed. 2025-06-18 is already supported by the legacy handler. The code incorrectly classified legacy revisions accompanied by modern-style metadata as modern. The CSV does not contain raw headers and bodies, so the exact original wire payload could not be replayed. Tests reproduce the identified routing bug with matching legacy version metadata and optional routing headers.

## Changes
- Known explicit legacy version selects the legacy dialect even when optional forward-compatible metadata or routing headers are included. Consistent headers are required if present. Conflicting explicit header and metadata versions, wrong method/name headers, malformed modern metadata and genuinely unknown revisions are still rejected.
- Legacy initialize, notifications/initialized and tools/list work with matching legacy metadata. Modern initialize and obsolete notifications still reject as specified for 2026-07-28. No special-case monitor handling.
- Advertise prompts/resources capabilities and return actual empty collections for prompts/list, resources/list and resources/templates/list. No private object, file, URI fetch, prompt implementation or subscription is exposed. Invalid cursor and absent prompt/resource requests return proper errors. Resource not found uses -32002 in legacy and -32602 in modern.
- Modern discovery/list responses carry immediate-expiry private cache hints to prevent cross-credential caching; existing payment and authorization policies unchanged.
- Local stdio adapter supports the same optional collections and version routing as the HTTP server (with separate legacy stdio 2024-11-05 support). Optional Python wheel for operators of that adapter, not needed for redeploy.
- Existing activity history remains intact and new successful collection probes are categorized as discovery. Historical calls are not rewritten.

## Verification
Health: https://innernetcorp.com/registry/agent-api/healthz must report 1.0.0-rc.13.
Watch new SentinelOracle calls. A consistent 2025-06-18 initialize, initialized notification and tools/list should yield HTTP 200, 202, 200. The modern server/discover and tools/list should still succeed; retired modern lifecycle probes should remain rejected. If requests have conflicting metadata and header versions, they should be rejected, not silently downgraded.

Offline checks: 12 unittest cases passed, RC11 tool readiness passed, RC13 paid discovery and MCP ingress smoke passed; no real payment or production deployment attempted. The full pytest suite was unavailable in this environment.
