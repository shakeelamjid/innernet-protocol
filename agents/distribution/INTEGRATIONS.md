# Integration kit (0.5.0, staging)

Install the Python SDK from `agents/sdk/python`, or the TypeScript SDK from `agents/sdk/typescript`. The Python CLI and local MCP executable install with the SDK. Package names are not claimed on npm or PyPI; validate ownership before publication.

All 30 creation operations have explicit methods in Python and TypeScript, plus generic `call`. Pass encrypted envelopes and a stable idempotency key. Never provide a wallet key or plaintext secret to a hosted model, remote MCP tool or A2A message. Use local encryption or pre-encrypted references. An approved agent spending policy should limit allowed tools, price per payment and total wallet/credit budget. The `Tools` adapter requires an explicit allowlist; it does not automatically authorize all 30.

```python
from innernet_agents import Innernet
from innernet_agents.tools import Tools
client = Innernet(token=YOUR_LOCAL_TOKEN, billing='credit')
kit = Tools(client, allowed=['create_timestamp_proof'])
responses_tools = kit.definitions()  # OpenAI Responses function schemas, strict=False
# call after application validates user intent and arguments:
# kit.invoke(tool_name, arguments_dict)
# Optional dependencies, not bundled or externally tested:
# openai_agents_tools = kit.openai_agents()  # install openai-agents
# langchain_tools = kit.langchain()        # install langchain-core
```

Use the same definitions/dispatcher for custom agents and adapt schemas to Gemini or other providers. LangGraph can use LangChain tools. CrewAI and AutoGen can use a custom wrapper around the SDK, not a native certified integration. n8n, Make, Zapier, Dify and Flowise can use HTTP/OpenAPI or their supported MCP client; no community node published. AgentKit can use the x402 signer callback. Codex, Claude Code, Cursor and other local MCP hosts can run `innernet-mcp` with injected configuration. Hosted ChatGPT/Claude-style connectors require OAuth issuer/client registration and platform review; don't paste a bearer in a prompt.

## A2A v0.3 synchronous subset

Agent card at `/.well-known/agent-card.json`. POST `/a2a`, `message/send` JSON-RPC, one `DataPart`, `data={operation,arguments,idempotency_key}`. Raw bearer with preallocated credits, no OAuth token accepted at this endpoint. Returns immediate message/data result. No streaming, long-lived A2A tasks, push notifications or v1.0 compatibility. The separate INNERNET workflow APIs remain available.

## Directory launch checklist

`server.json` is a draft for the official MCP Registry reverse-DNS namespace. Prove DNS ownership, deploy public TLS, configure OAuth, test actual host authentication, then run the official registry publisher using operator credentials. Submit remote URL to GitHub MCP Registry, Glama, PulseMCP, MCP.so and other eligible catalogs; separately request review from hosted agent platforms. Check each directory's current requirements and avoid listing test-only tools as production ready. `/.well-known/x402` is project discovery; 402 quotes now include Bazaar extension and are passed to the facilitator; indexing still depends on real payments and facilitator support. Synthetic request examples are descriptive, not executable cryptographic payloads. No directory registration is included or claimed.

## 1.0 release candidate additions
Self-service keys and budgets: `/console`, see ../RELEASE_1_0.md. For A2A 1.0 synchronous structured calls use `/a2a/v1/agent-card.json` and POST `/a2a/v1` with `A2A-Version: 1.0`, method `SendMessage`, `ROLE_USER` and one `{"data":{"operation":...,"arguments":...,"idempotency_key":...}}` part. Result wraps a `ROLE_AGENT` message. Legacy v0.3 still works. This is not full protocol conformance. See LAUNCH_DIRECTORY.md for publication steps.
