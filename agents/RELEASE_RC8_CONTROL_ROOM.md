# INNERNET RC8 — Activity-first control room (dashboard delta)

Apply over the deployed protocol RC7.1. This is a narrow update, not a new repository. It changes the private Agentic activity dashboard and telemetry only. The public API/discovery stays at 1.0.0-rc.7.1; no website delta, pilot, new wallet, new environment variable, or new payment is required.

## What changes
- Activity is the default view. Revenue, live call summaries, a compact call-by-call feed, recent caller groups, quick filters, and a call inspector sit together.
- Feed refreshes every 3 seconds while visible; pause, manual refresh, CSV export, and existing payment/service controls remain available.
- The feed combines the latest 250 requests and the latest 250 non-routine requests, deduplicated. A flood of monitor requests therefore does not automatically crowd all other recent activity out of the feed.
- Here now groups the last 5 minutes by pseudonymous credential tag or anonymous client family. Anonymous families are not individuals, and credential tags are not verified people or agents.
- Monitor names are fixed, heuristic labels from the User-Agent. No raw User-Agent, IP, credentials, payloads, signature, or URL parameters are retained. A signature-bearing or journal-linked call is not classified as routine, even if the client calls itself a monitor. Problems are never hidden by Hide routine.
- Payment-signature presence is captured as a boolean for new calls, not as evidence that a payment succeeded. Older records have unknown signature presence. Price-inquiry counts use issued challenges, with a legacy HTTP-402 fallback for old records.
- Direct service settlement amounts/counts use INNERNET's applied settlement journal, not the shared wallet balance, and do not count retries again. The 24-hour applied/updated measure uses the journal's updated time. Historic pilot/test vs genuine customer revenue is not separated because historical records do not reliably encode that distinction.
- Applied is application-recorded, not independent blockchain finality; credit charges, credit funding and seller proceeds remain separate.

## Install

1. Open the existing **innernet-protocol** repository at its root. Extract the ZIP there, preserving the directory structure, and overwrite the included files only.
2. Commit and push to the branch Coolify deploys.
3. Redeploy **innernet-registry** using its existing Dockerfile and volume. Do not change environment settings, wallets, pricing, or payment mode.
4. Open https://innernetcorp.com/registry/admin-agents and hard-refresh (Command–Shift–R on Mac).

The nullable telemetry column is added automatically at Agentic startup. No existing entries are deleted by this migration. Keep the existing 30-day/50,000-event retention, and preserve the registry and Agentic data volume. Historical monitor names, payment-header presence, and activity rejected before ingress cannot be reconstructed.

## Verify without spending money

Open the public service catalog in another tab, or issue:
```sh
curl -fsS https://innernetcorp.com/registry/agent-api/v1/services >/dev/null
curl -sS -o /dev/null -w 'HTTP %{http_code}\n' -X POST \
  https://innernetcorp.com/registry/agent-api/v1/create_timestamp_proof \
  -H 'Content-Type: application/json' -d '{}'
```
The second call should return 402 when public payment is available. No payment is signed. The dashboard should show the catalog inquiry and quote, then the recent caller group. Open a call with its time link; check the outcome, price, signature presence, network (when available), and timestamp. Use Hide routine to exclude monitor/health noise. The existing public OpenAPI version and 28 discoverable paid services should remain as before, subject to settings.

Run the included offline integration tests from a complete protocol checkout with Agentic dependencies:
```sh
python agents/tests/test_control_room.py -v
```
Local validation: both integration tests passed against reconstructed RC7.1 application with a fake facilitator and temporary SQLite storage; JS syntax and HTML ID checks passed. Production Docker build and real-browser visual/interaction tests were not available here. No production change was made by these tests.
