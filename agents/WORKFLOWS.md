> v0.3.0 note: the three services previously described as planned now have staging entry points; see [EXTRAS.md](EXTRAS.md) for configuration and limitations.

# Agent workflows — 0.2.0

Incremental upgrade from the supplied 0.1.0 protocol and website deltas. 27 of 30 catalog services now have staging implementations. Existing REST operation names, agent database, receipt key, payment gateway, Send and provider economics are unchanged. The new `workflow_events` table is created automatically on startup. Back up `/data` (including `agents.db`, WAL-safe backup and `receipt.key`) before redeploying. Run a single worker as before. Do not enable live payments until reconciliation, security and facilitator validation are complete.

## Access model

Create a workflow with `POST /v1/<operation>` using the existing owner bearer, idempotency key and x402 flow. Generate a different high-entropy capability token for each participant and each workflow; supply only SHA-256 of each token in `participant_sha256s`. Share the raw participant token and workflow ID securely outside the hosted MCP conversation. Participant tokens are bearer credentials, not verified human identities. Do not reuse your owner token as a participant capability. Owners control revocation; recipients may already have downloaded copies. The API accepts client-encrypted A256GCM envelopes, not plaintext content. Approval `summary` is explicitly server-visible metadata: never include secrets in it. Object IDs, digests, public keys, participant hashes, status and timing are metadata. The signed service receipts are server attestations, not an independent notarization.

Follow-up actions are included in the initial service fee in this staging release. All creation prices are unchanged. Follow-ups have a 128-event limit, maximum 16 participants, 1 MiB plaintext per encrypted envelope, 8 MiB encoded event data per owner and 128 MiB globally (additional to original object quotas); retention is 60 seconds to 30 days. Set appropriate TTL at creation. Close prevents new submissions but does not delete data. Deletion or expiry makes workflow unavailable; expired data is cleaned up opportunistically, not securely erased. No outbound webhooks, background notifications or arbitrary compute.

## New service operations

| Create operation | Required fields besides optional `ttl_seconds` | Participant actions |
|---|---|---|
| `create_agent_workspace` | `participant_sha256s` | `append` encrypted envelope; owner may also append/close |
| `create_agent_mailbox` | `participant_sha256s` | `append` encrypted message; owner reads all, participant sees own; owner close |
| `delegate_agent_task` | one participant digest, `envelope` | `accept` then `complete` with encrypted result |
| `register_agent_identity` | `public_key`, `signature` | none; public resolution by ID |
| `request_human_approval` | one participant digest, `sha256`, `summary` | `approve` or `reject` |
| `request_multi_party_approval` | participant digests, `sha256`, `summary`, `threshold` | one vote per participant; threshold approvals or impossibility of threshold determines state |
| `create_data_collection` | participant digests | `append` encrypted responses; owner close |
| `request_document_upload` | participant digests | one `append` encrypted document per participant; owner close |
| `request_document_signature` | one participant digest, `public_key`, `sha256` | `sign` with verified signature |
| `create_conditional_escrow` | participant digests, `threshold`, `sha256`, `summary`, `envelope`, `capability_sha256` | approvals; separate recipient redeems after approval |
| `create_check_in_deadline` | `deadline`, `envelope`, `capability_sha256` | owner `check_in` extends deadline before release; separate recipient redeems after deadline |
| `create_sealed_bidding` | participant digests, `deadline` | one encrypted bid per participant; owner reads bids only after deadline |

`deadline` is Unix seconds strictly before expiry; check-in must extend the original deadline and cannot extend TTL. Sealed bidding is API-enforced, not cryptographic time-locking against the operator; encrypt bids using separate keys withheld until closing for stronger secrecy. Escrow is data only, not money, and the owner retains access to its original ciphertext. The release capability and decryption key must be delivered out of band. Approvals are capability-based and cannot prove a named person made the decision. Document signing is Ed25519 digest signing, not a qualified or regulated e-signature. Identity is self-asserted key possession only.

## REST / SDK

- GET `/v1/workflows/{id}` with the owner or participant bearer.
- POST `/v1/workflows/{id}/actions/{action}` with bearer, idempotency key and JSON body (`{}` for approve/reject/accept/close, `{"envelope": ...}` for append/complete, `{"deadline": ...}` for check_in, `{"signature": ...}` for sign). Every accepted action returns a server-signed receipt; reuse the same idempotency key and body for retries. A replay returns the original receipt and current workflow state.
- GET `/v1/identities/{id}` is public for an unexpired registered identity.
- GET `/approve/{id}` serves a minimal isolated human review page. Construct the link as `https://innernetcorp.com/registry/agent-api/approve/{id}#{participant_token}` using the configured API domain. The fragment is not sent to the server in the URL. The page strips it from browser history and requires an explicit click. Distribute via trusted private channel; do not log the link. The person must verify the summary and digest with the sender. No account login or independent identity verification.
- POST `/v1/redeem/{id}` with recipient capability as bearer retrieves escrow/check-in ciphertext when conditions are satisfied. No financial escrow or automatic push.
- Owner DELETE `/v1/objects/{id}` revokes and deletes workflow events. All workflow kinds are excluded from generic temporary access grants to avoid bypassing conditions.
- Identity registration signature message: UTF-8 `innernet-identity-v1:<sha256(owner bearer)>:<base64 Ed25519 public key>`. Document signature message: UTF-8 `innernet-document-v1:<workflow id>:<sha256 document>`. Public key and signatures use standard base64. Client generates and keeps private keys. Verify signatures with the exact message and independently trusted key.

Python SDK example (requires staging access or authorized wallet configuration):
```python
from innernet_agents import Innernet, new_token, new_key, sha256, encrypt, decrypt
import uuid
owner_token = new_token()  # use authorized owner token in staging
participant = new_token()
owner = Innernet(owner_token) # configure authorized signer, chain and treasury for paid calls
key = new_key()
req = {"participant_sha256s": [sha256(participant.encode())], "ttl_seconds": 3600}
# Persist req and idempotency key before calling; reuse both on retry.
r = owner.call("create_agent_mailbox", req, idempotency_key=uuid.uuid4().hex)
writer = Innernet(participant)
body = {"envelope": encrypt(b"Agent result", key)}
writer.workflow_action(r["id"], "append", body, idempotency_key=uuid.uuid4().hex)
print(decrypt(owner.workflow(r["id"])["events"][0]["data"]["envelope"], key))
```

Both SDKs expose workflow lookup, workflow action and identity resolution. Remote and local MCP expose the 27 creation operations plus workflow status, identity resolution and non-sensitive workflow transitions. Explicit approval/rejection and signing are not exposed as MCP action tools; use authorized REST or the human approval page. Hosted clients still require supported auth and payment integration. No A2A conformance claim.

## Remaining three services

- Multi-Party Key Custody: needs audited threshold key splitting, key distribution, recovery and independent custody tests; approval quorum is not equivalent to key custody.
- Payment-Gated Digital Delivery: requires buyer/seller authorization, seller settlement, payment-to-delivery reconciliation and refund rules; do not conflate x402 service fees with purchase funds.
- Persistent Webhooks & Event Notifications: needs durable jobs, destination authorization, outbound SSRF protection, signature/replay verification, retry/dead-letter policies and delivery tests.

## Validation

`cd agents && python -m pytest -q tests/test_agents.py` — 21 local tests passed, including original payment/replay tests, simulated Solana workflow settlement, database reopen, participant isolation, approval quorum/rejection, expiry and check-in, sealed bid visibility, signatures, idempotency, and MCP follow-ups. TypeScript SDK JavaScript syntax checked with Node; Python modules compiled. Not a production security audit; no live settlement, browser interaction, actual deployment, native wallet signing, published SDK, or directory registration verified.
