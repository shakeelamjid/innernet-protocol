# RC2 — redeploy-only embedded Agent Services

Supersedes RC1's additional port/domain and separate-container instructions. Apply the protocol delta to `innernet-protocol` and the website delta to `innernet-website`, commit and push. Redeploy the existing registry first and the existing website second. Keep existing registry domain/path, port 8080, Dockerfile `deploy/Dockerfile.registry`, health check `/registry/healthz`, and volume `/var/lib/innernet-registry`. The existing Coolify route must forward `/registry/*` to the registry, as required for Human Send. No new DNS, container, environment variables or host port is needed for this staged deployment. If the resource uses a custom Dockerfile/entrypoint or proxy does not forward nested paths, that external configuration must be corrected; source files cannot modify Coolify settings.

Agent API is now `https://innernetcorp.com/registry/agent-api`; agent process listens on loopback 8081 only. Old `api.innernetcorp.com` links are replaced in the website, SDKs and registry templates. Old SDKs must be updated or configured to use RC2-compatible client code. Preserve existing database and key. Agent database and receipt key are under `/var/lib/innernet-registry/agents`. Back up before redeploy. If an independent agent instance was deployed, migrate its data and keys before routing; never run two writers against the same data. No Human, Send, provider payout or core protocol changes. Both applications share one container and OS user; separate process, database and venv are not security isolation. Agent routes share the Human web origin, so browser security review remains important; the bridge strips all cookies and rejects other hosts. API reference uses a local schema link rather than executing third-party Swagger CDN scripts on that shared origin.

## Automatic configuration

Existing `CDP_API_KEY_ID` and `CDP_API_KEY_SECRET` are reused for the official CDP facilitator if neither agent-specific credential is set. Existing `INNERNET_FEE_PAYTO_BASE` is used as a candidate Base receiving address only if syntactically valid and no explicit agent treasury JSON exists. Confirm ownership and suitability before live use. Existing Base RPC override is reused, otherwise the public Base RPC is used. Defaults: registration off, payments off, top-ups off, 1000 accounts, 20 signups/hour, 32 inflight, 600 requests/minute. Operator token is generated in private persistent `ops.token` and reused. No test bypass permitted in embedded deployment. Explicit agent-specific payment settings are honored. No Solana destination, OAuth provider, seller addresses, webhook destinations, or private credentials are invented. Never commit the persistent token or database.

## Verify after deployment

```
curl -fsS https://innernetcorp.com/registry/healthz
curl -fsS https://innernetcorp.com/registry/agent-api/healthz
curl -fsS https://innernetcorp.com/registry/agent-api/v1/payment-readiness
```

Optional inside existing registry terminal:
```
cd /app/agents
/opt/innernet-agents/bin/python public_smoke.py
/opt/innernet-agents/bin/python launch_check.py --online
/opt/innernet-agents/bin/python ops_report.py
```

Payment readiness is intentionally disabled until live activation is explicitly authorized and configured. Once ownership, supported asset, facilitator and controlled settlement checks are complete, operator can enable `AGENT_PAYMENTS_ENABLED`, `AGENT_TOPUPS_ENABLED` and `AGENT_SELF_SERVICE_ENABLED` as appropriate. This release does not perform live transactions or directory submissions. Additional networks require their verified receiving addresses in `AGENT_TREASURIES_JSON` and compatible facilitator; external OAuth requires its own real issuer/JWKS. If configured before RC2, review the OAuth audience for the new endpoint. Optional standalone deployment remains separate and is not needed here.

Rollback: revert RC2 source changes (both repos); retain volumes. `AGENT_EMBEDDED_ENABLED=false` disables the agent service without affecting the legacy registry. No new infrastructure created.
