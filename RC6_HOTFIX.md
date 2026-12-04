# RC6.1 — deployment telemetry hotfix

Apply on top of the RC6 commit (879dfae69423f99cdc82dc1194dbee2bae446b53), not the RC5 tree. Extract at repository root, commit the three deploy files and this note, push, and redeploy the existing Registry application. Keep the Docker health check enabled and retain the persistent volume.

The failed image's Registry returned HTTP 500 in FastAPI native OpenTelemetry logging before the actual health handler. The Dockerfile now applies a narrow, build-time constructor change to the Registry and Agent API copies before use. It disables native FastAPI telemetry (not INNERNET live_activity), including external auto-configuration. The patch validates the constructors and fails the build on unexpected source changes. No database or wallet configuration is changed.

The image now runs HTTP smoke checks in both actual Python environments before the build completes: Registry /registry/healthz; Agent /healthz and /v1/services. These use disposable temporary data, do not sign or submit payments, and leave the runtime health check untouched. Look for 'registry health smoke PASS' and 'agent health smoke PASS' in Coolify debug build logs. The new image must still pass the normal runtime health check. 

Local validation: both source patches compiled; agent smoke passed on locally available FastAPI 0.128.2; 64 current agent tests passed, one skipped. One superseded RC5 test module (test_live_activity.py, importing the removed pseudonym helper) was excluded. Local Registry smoke was blocked by unavailable webauthn dependency; the Docker image installs that dependency via .[registry]. No production Docker build was run here; actual deployment dependency versions are not confirmed. 

After successful deploy, open the existing Agentic Admin Live page, then generate one free GET request to https://innernetcorp.com/registry/agent-api/v1/services. Confirm it appears in the live stream. No new payments or credential rotations required.
