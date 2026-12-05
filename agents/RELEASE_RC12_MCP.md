# RC12 — MCP compatibility and SentinelOracle diagnostics

Overlay on the RC11 **innernet-protocol** repository root. Commit and redeploy the existing Coolify `innernet-registry`. No website update, new environment variable, wallet, payment, pilot, service activation or database reset is needed. Keep persistent storage and all existing settings. The additive activity schema upgrade preserves old calls.

## Compatibility
- Remote stateless Streamable HTTP: 2025-03-26, 2025-06-18 and 2025-11-25 (legacy initialize and ping, notifications, tools/list, tools/call), plus 2026-07-28 (modern server/discover and per-request version, capabilities and routing validation).
- A legacy initialize offering an unknown revision negotiates the latest supported legacy revision. An explicit unsupported HTTP protocol version now receives the structured unsupported-version error (-32022) and supported revisions, rather than a misleading metadata error.
- Legacy clients requesting only event-stream receive a finite, request-scoped SSE response; JSON remains the default when both media types are accepted. GET stream and session deletion remain optional and are correctly rejected with 405 by this stateless server.
- Invalid JSON and non-object requests return JSON-RPC -32700/-32600 instead of generic FastAPI schema errors. Modern initialize/ping and retired lifecycle notifications have standards-compliant rejection responses. The local Python SDK stdio adapter additionally negotiates 2024-11-05.
- HTTP+SSE 2024-11-05 separate long-lived transport, custom/unknown drafts, and arbitrary hosted-OAuth providers are not implemented by this delta. No assertion that all third-party clients will work. Existing paid tools, keys, authentication, origin restrictions, credit budgets, x402 settlement and replay safety remain unchanged.

## Control panel
MCP negotiation and Access denied filters separate protocol compatibility probes and auth denials from other problems. Calls remain visible, including SentinelOracle. The requested revision (date-shaped or “unrecognized” only), fixed lifecycle diagnostic, JSON-RPC error, HTTP/app status are available in call details and CSV. No raw request, credential, IP, unknown method name or arbitrary client text is logged. Historical rows remain; previously recorded unsupported-version codes can be classified but missing metadata is not invented. Genuine invalid calls and payment failures remain observable. No special handling by monitor name.

## Verification
Health must report `1.0.0-rc.12`: https://innernetcorp.com/registry/agent-api/healthz
Check new (not historical) SentinelOracle calls under Live activity. Valid supported discovery/initialize/list should succeed; unsupported revisions, intentionally malformed/retired calls, and unauthorized execution should still be rejected. No live SentinelOracle replay was performed, and no mainnet payments were made.

Offline: 10 unittest cases (RC12 matrix, RC10 wire/authorization, RC9 funding, control room) and RC11 tool metadata/structured-output test passed. Run:
    PYTHONPATH=agents:agents/tests:. python -m unittest test_rc12_mcp test_rc10_mcp test_control_room test_rc9_onboarding
    PYTHONPATH=agents:agents/tests:. python -c 'from test_rc11_readiness import test_readiness;test_readiness()'
Broader pytest suite was not available in the validation environment.

The optional RC12 Python wheel is for clients using the local stdio adapter; the registry redeploy does not require installing it on the operator's laptop.
