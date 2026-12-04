# RC1 — Consolidate Agent Services into the existing registry container

Apply this small delta over RC1 to the protocol repository only. No website change. This supersedes the separate deployment instructions in agents/README.md and agents/RELEASE_1_0.md for installations using deploy/Dockerfile.registry.

1. Confirm the existing registry Coolify application builds `deploy/Dockerfile.registry` from repository root (not the optional research node Dockerfile). Retain its existing domain, health check `/registry/healthz`, exposed port 8080, persistent storage `/var/lib/innernet-registry`, and all registry configuration. Back up that volume first. If the live build uses a different Dockerfile or overrides the entrypoint, do not blindly replace it; adapt that configuration first.
2. Add 8081 to the registry application's **Ports Exposes** (retain 8080). Add another HTTPS domain to the same application, `api.innernetcorp.com`, internal port 8081, no path. Older Coolify versions express this as `https://api.innernetcorp.com:8081` in the domain configuration. Keep the existing registry domain unchanged. Do not map port 8081 directly to the VPS. Ensure DNS points at the VPS, and no other resource owns the API domain.
3. Set runtime environment: AGENT_EMBEDDED_ENABLED=true, AGENT_PUBLIC_URL=https://api.innernetcorp.com, AGENT_PAYMENTS_ENABLED=false, AGENT_TOPUPS_ENABLED=false, AGENT_SELF_SERVICE_ENABLED=false. Leave AGENT_TEST_TOKEN unset. Configure AGENT_OPS_TOKEN and other optional settings only as needed. Keep payments off until verified. The new database and receipt key live in `/var/lib/innernet-registry/agents`, a separate directory within the existing persistent volume. If you previously deployed a standalone agent container, stop it and securely migrate its agent data and signing key before routing traffic; do not create two active writers or overwrite existing data. No standalone agent deployment is required. The standalone files remain for optional use elsewhere, not used here.
4. Rebuild/redeploy only the existing registry application. Use a single registry replica, as before. Registry 8080 and agent API 8081 run as separate supervised processes with separate Python environments in one container. Agent startup/exit is logged and retried without killing the registry; the existing registry health check remains unchanged. A registry failure terminates the container. Both share the same OS user and trust boundary; this is not container-level security isolation. Do not add untrusted code. CPU/memory/disk are shared.
5. Check from the existing registry container:

```
cd /app/agents
/opt/innernet-agents/bin/python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8081/healthz',timeout=5).read().decode())"
/opt/innernet-agents/bin/python launch_check.py --online
/opt/innernet-agents/bin/python ops_report.py
/opt/innernet-agents/bin/python public_smoke.py https://api.innernetcorp.com
```

A disabled-payment preflight is expected to report incomplete payment readiness. Check public registry and agent health after deployment. Agent API should be available at `https://api.innernetcorp.com` (public HTTPS port 443), not public port 8081. Rollback: set `AGENT_EMBEDDED_ENABLED=false` and redeploy, or revert this Dockerfile and supervisor. Do not delete any persistent data. Do not remove existing Human/provider containers.

Validation: RC1 agent Python suite 49 passed, 1 skipped (optional threshold dependency); supervisor process failure and SIGTERM smoke tests passed. Docker image build and live Coolify routing were not executed in the local test environment. This is a packaging correction, not live commercial activation.
