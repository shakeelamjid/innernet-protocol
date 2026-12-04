# RC7.1 — cumulative discovery redeployment delta

Applies over RC5/RC6/RC6.1/RC7 repository installations with existing RC3+ base dependencies and Registry consolidation. This is not a clean-install repository. Contains the RC6 live call monitoring files plus RC7 paid-only discovery and RC6.1 telemetry deployment hotfix. The already-deployed RC7 website delta does not need replacement. Do not change persistent data, wallets or payment mode.

The earlier RC7 archive did include `/discovery/openapi.json`, but it did not change the catalog version; the previous deployed response did not prove that RC7 was running. RC7.1 changes the catalog/API version to `1.0.0-rc.7.1`, adds an OCI version label, and checks the actual discovery routes (including the embedded agent ingress) during Registry Docker build. The build check uses temporary storage with payments disabled and no signed payments. It rejects a missing route or stale version. No schema or payment rule changes beyond the included RC7 release.

## Apply
Extract all files at the root of the existing `innernet-protocol` repository (not a new nested folder). Commit the files and push to the branch deployed in Coolify. Ensure Coolify uses `deploy/Dockerfile.registry`, and redeploy the Registry application. Look for `RC7.1 paid discovery route + ingress smoke PASS` in the debug build logs. Keep health checks on. The previously deployed healthy image should remain in service if the new build fails. Do not delete volumes.

## Verify
From the VPS:
```
curl -fsS https://innernetcorp.com/registry/agent-api/healthz
curl -fsS https://innernetcorp.com/openapi.json | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["info"]["version"]); print("Paid endpoints:",len(d["paths"]))'
```
Expected version: `1.0.0-rc.7.1` at both endpoints. Expected paid endpoints: 28 if public mode is active, the facilitator supports the configured treasury and all generally available services are enabled. If the backend version is correct but root discovery fails, diagnose the existing website proxy separately; do not repeat paid tests. Run `python3 agents/check_public_discovery.py` from the protocol checkout for free GET/POST probe checks, then re-register the root domain with x402scan. External directory caching and acceptance are not guaranteed.

Validation: 67 regression tests passed, 1 skipped (obsolete RC5 live activity module excluded in favor of RC6 tests). Agent health and routed discovery build-smoke logic passed locally. Docker image build, Registry smoke in its production dependencies and production deployment have not been executed in this environment. This delta does not certify every service or network.
