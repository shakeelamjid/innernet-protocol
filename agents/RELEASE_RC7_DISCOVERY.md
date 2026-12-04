# RC7 — live paid-service discovery

Apply on top of RC6/RC6.1. The RC6.1 deployment hotfix is included for safety. This is a delta, not a complete repository.

Deploy protocol first using the existing Registry Dockerfile, then deploy the companion website delta. No new container, domain, persistent database, payment credential or pilot is required. Do not overwrite persistent volumes. The full API reference remains `/registry/agent-api/openapi.json`; the paid-only domain-relative OpenAPI document is `/registry/agent-api/discovery/openapi.json`. The website proxies `/openapi.json` and `/.well-known/x402` to live data via the existing `/registry` ingress. If that ingress is unavailable, discovery fails closed rather than showing obsolete paid paths. Existing free and legacy APIs are not deleted; they are excluded from the paid directory schema.

Public discovery includes only unpaused services with supported payment offers. Operator-allowlisted paid delivery and webhook creation are excluded from general public listings, even when individually configured. Public unsigned anonymous GET/POST quotes do not create objects, authorize transactions or settle funds. Signed execution still requires a valid bearer credential and stable idempotency key plus service validation and the existing x402 checks. Pilot/off modes do not advertise offers. RC6 logs both discovery inquiries and quotes.

Optional: set `AGENT_CONTACT_EMAIL` to a real monitored business email in the existing Registry app environment and redeploy; the address becomes public OpenAPI metadata. No invented email or ownership proof is included. Registering in an external directory and removal of previously cached records remain controlled by that directory.

## Production check

1. Deploy protocol, verify `https://innernetcorp.com/registry/agent-api/discovery/openapi.json` returns JSON. Set public payment mode in admin with desired treasury wallets and facilitator availability.
2. Deploy website. Verify `https://innernetcorp.com/openapi.json` and `https://innernetcorp.com/.well-known/x402`.
3. From the repository root, run `python3 agents/check_public_discovery.py` (stdlib only, no payment). Expect 28 services if the 28 generally available entries are enabled; fewer if paused, none if public payments are off. This issues two free probes per advertised service, which appear in the call monitor. It checks the actual root docs and the atomic-unit price for both GET and POST challenges. No new paid pilots.
4. Submit `https://innernetcorp.com` to x402scan Add Server. Refresh/reindex existing listing as needed.

Local validation: 67 API tests passed, 1 skipped; obsolete RC5 activity test module excluded (superseded by RC6 call-monitor tests). No live settlement or Coolify deployment performed. External directory clients still need to supply a durable bearer credential and idempotency key for actual paid execution; this is not a claim of compatibility with every wallet/client. Root website TLS proxy syntax validated locally; production DNS/hairpin routing needs confirmation after deployment.
