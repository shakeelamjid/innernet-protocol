# Distribution readiness checklist

Use `GET /v1/services` as canonical service manifest. Publish only implemented, externally tested endpoints. x402 discovery at `/.well-known/x402` is a project manifest, not automatic Bazaar indexing. Add the official Bazaar extension and validate against the facilitator's indexing rules before submission. Do not publish static service availability or unsupported A2A capabilities.

- x402 Bazaar, x402scan and other payment directories: validate quotes, actual settlement, metadata and discovery extension. Submit only after live payment and reconciliation tests.
- Official MCP Registry, GitHub MCP Registry, Glama, PulseMCP, MCP.so, MCP Market, LobeHub: validate remote MCP protocol/auth, namespace ownership, public HTTPS URL, security and tool schemas. Publish registry metadata only after passing the registry's current requirements.
- OpenAI/ChatGPT, Claude, Codex, Cursor, Windsurf, Gemini/ADK, Copilot: test remote/local MCP and platform-specific policies. Hosted clients may require OAuth and may not permit automated crypto payment. Use supported auth or authorized local wallet adapters only.
- LangChain/LangGraph, CrewAI, AutoGen, Coinbase AgentKit, n8n, Make, Zapier, Dify, Flowise, ElizaOS: integrate REST/SDK or local MCP; native wrappers/community nodes are future work.
- npm/PyPI: verify package name ownership, audit, publish signed release, pin versions. SDK packages currently install from source.
- A2A: task delegation is implemented for staging; wait for A2A protocol implementation and conformance testing. No agent card is advertised yet.

Example local MCP config (replace paths, use secret injection instead of inline values):
```json
{"mcpServers":{"innernet":{"command":"python","args":["-m","innernet_agents.mcp"],"env":{"INNERNET_API":"https://innernetcorp.com/registry/agent-api","INNERNET_TOKEN":"<local secret>","INNERNET_SIGNER":"your_wallet_module:sign_quote","INNERNET_MAX_MICROUSDC":"10000","INNERNET_NETWORKS":"[\"eip155:8453\"]","INNERNET_TREASURIES":"{}"}}}}
```
The empty treasury map intentionally rejects all payments until a verified destination is configured. No real submissions have been made.

Version 0.4 adds wallet adapters and payment status; see ../PAYMENTS.md. No external package or directory publication has been performed.

## 0.5.0 update
Supersedes the earlier planned-interface statements above: remote OAuth resource-server validation, explicit operator-funded credits, A2A v0.3 synchronous subset, Bazaar quote metadata, draft registry manifest, explicit SDK methods, CLI and opt-in framework adapters are now included. See INTEGRATIONS.md and ../INTEROP.md. Publication and live conformance remain pending.
