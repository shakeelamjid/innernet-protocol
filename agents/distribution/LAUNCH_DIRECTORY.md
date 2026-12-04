# Directory and package publication — operator checklist

No listings or package names have been claimed. Test the deployed service first. Use the exact remote URL `https://innernetcorp.com/registry/agent-api/mcp`, versioned server.json, and public catalog, not the retired compute gateway. Check current publisher instructions before using them.

| Target | Submission asset / action |
| --- | --- |
| Official MCP Registry | server.json; prove control of innernetcorp.com using the official mcp-publisher DNS or HTTP login, then publish the manifest |
| GitHub MCP Registry, Glama, PulseMCP, MCP.so, Smithery | remote MCP URL and documentation; hosted OAuth test; submit individually when eligible |
| ChatGPT, Claude | tested external OAuth resource server and platform-specific review; no arbitrary wallet signing |
| Codex, Cursor, Claude Code, Windsurf | local stdio MCP config; inject scoped write/read key securely |
| Google / A2A registries | v1 agent-card URL; synchronous structured-data binding only; conformance tests required |
| x402 Bazaar, x402scan | actual paid requests and facilitator discovery metadata; verify indexing |
| npm and PyPI | verify namespace ownership; build and publish from tested source using operator credentials; release candidate version, not final |
| Postman | import live `/openapi.json`; configure local bearer and stable idempotency key |
| LangChain, OpenAI Agents SDK, CrewAI, AutoGen | SDK adapters or function schema wrapper; verify optional framework dependencies |
| n8n, Make, Zapier, Flowise, Dify | REST/OpenAPI or supported MCP; no native marketplace node claimed |

Official docs: https://modelcontextprotocol.io/registry/quickstart ; https://a2a-protocol.org/latest/whats-new-v1/ ; https://docs.cdp.coinbase.com/x402/ ; https://docs.npmjs.com/ ; https://packaging.python.org/ .
