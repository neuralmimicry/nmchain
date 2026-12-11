# nmchain

## Sponsor NeuralMimicry

`nmchain` is an open-source private permissioned blockchain providing a tamper-evident, append-only audit ledger for identity, payment, and token events across the NeuralMimicry platform. NeuralMimicry is an independent open-source initiative and we rely on community support to sustain this work.

**[☕ Support us on Crowdfunder](https://www.crowdfunder.co.uk/p/qr/aWggxwPW?utm_campaign=sharemodal&utm_medium=referral&utm_source=shortlink)**

---

`nmchain` is a private, permissioned Rust blockchain service for NeuralMimicry account identity, payment settlement, token minting, reservation, debit, refund, and cash-out records.

## What it does

- Stores an append-only block log in `data/blocks.jsonl`.
- Seals every accepted business event into a signed block.
- Replays blocks on startup to rebuild account state.
- Exposes HTTP APIs for:
  - identity upsert
  - login observation
  - payment capture
  - token mutation (`topup`, `grant`, `refund`, `cashout`, `reserve`, `release`, `debit`, `sync`)
  - atomic transfers between two accounts (`POST /api/events/transfer`)
  - audited agent actions (`POST /api/events/agent_action`, off by default)
  - account snapshots and ledger history
  - a filtered event query (`GET /api/events?type&actor&since`)

## Environment

- `NMCHAIN_LISTEN` = bind address, default `127.0.0.1:9080`
- `NMCHAIN_DATA_DIR` = chain data directory, default `data`
- `NMCHAIN_CHAIN_ID` = logical chain id, default `neuralmimicry-private-chain`
- `NMCHAIN_VALIDATOR_ID` = local validator id, default `nm-validator-1`
- `NMCHAIN_VALIDATOR_KEY_PATH` = signing-key file path, default `${NMCHAIN_DATA_DIR}/validator.key.json`
- `NMCHAIN_APP_TOKENS` = comma-separated bearer tokens, e.g. `refiner=secret1,aarnn=secret2,website=secret3`
- `NMCHAIN_AUTH_SESSION_URL` (aliases `NMCHAIN_CENTRAL_AUTH_SESSION_URL`, `NM_CENTRAL_AUTH_SESSION_URL`) = Customers `/api/session` URL used to validate tokens that are not app tokens
- `NMCHAIN_AUTH_CACHE_TTL_MS` = how long a validated session is cached, default `15000` (1 s to 300 s); rejected tokens are cached for at most 2 s
- `NMCHAIN_AUTH_TIMEOUT_MS` = timeout for the Customers lookup, default `3000`

- `NMCHAIN_INSECURE_ALLOW_UNAUTHENTICATED` = `true` to run the API open when no credential source is set; **local development only**
- `NMCHAIN_AGENT_ACTION_WRITERS` = comma-separated actors allowed to append `agent_action` events (an app token's name, or `user:<service account>` for a Customers session); empty (the default) keeps the event type off

If neither `NMCHAIN_APP_TOKENS` nor `NMCHAIN_AUTH_SESSION_URL` is set, nmchain **fails closed**: every route except `/health` answers `503 {"error":"auth_not_configured"}`, `auth_mode` reports `unconfigured`, and startup logs an error. Only `NMCHAIN_INSECURE_ALLOW_UNAUTHENTICATED=true` restores the old open mode (actor `development`, `auth_mode: open`); never deploy it that way.

## Authorisation

Every endpoint except `/health` needs `Authorization: Bearer <token>`. The token is resolved in this order:

1. **App tokens** (`NMCHAIN_APP_TOKENS`). These are compared locally, in constant time, and are never forwarded to Customers. An app token may read and write, and its name (`billing`, `refiner`, ...) is recorded as `actor_app`.
2. **Customers sessions** (`NMCHAIN_AUTH_SESSION_URL`). Being signed in is not enough. The identity needs an explicit `nmchain` service-access claim:

| Caller | Read (`/api/chain`, `/api/blocks*`, `/api/accounts/*`) | Write (`/api/events/*`) |
|---|---|---|
| No `nmchain` claim, or `request`/`observe` | 403 `insufficient_scope` | 403 `insufficient_scope` |
| `nmchain:use` | allowed | 403 |
| `nmchain:control`, human account (including admins) | allowed | 403 |
| `nmchain:control`, service account with `internal_service: true` | allowed | allowed |
| `nmchain:control`, service account with `internal_service: false` | allowed | 403 |

Writes mint and move money, so only service accounts that an admin or the operator bootstrap marked internal may write. A Customers release that predates the `internal_service` field does not send it; until Customers is upgraded, a service account with `nmchain:control` keeps writing. Once Customers sends the field, `false` is enforced.

Session callers are recorded as `user:<name>`, the same as before, so their request-id namespace (and therefore idempotency) is unchanged.

## Idempotency

`request_id` is optional on most events and required on transfers. It is scoped to the caller (`actor_app`), and it is bound to the whole operation: the event kind, account, entry type, amount and the metadata that changes balances (`reserved`, `reservation_id`, `job_id`, `require_full_amount`, the `target_*` and paid/free split fields, and so on).

- **Same id, same operation:** returns `200` with `duplicate: true` and the original `entry`, so a retry learns the original outcome (including any shortfall).
- **Same id, different operation:** returns `409 {"error": "request_id_conflict"}` and writes nothing. Before this check, the second call returned `200` with the first call's entry, which let one operation pre-claim another's id.

The binding is rebuilt from the sealed blocks on start-up, so it also applies to ids used before the upgrade.

## Transfers

`POST /api/events/transfer` moves tokens between two accounts in one sealed transaction:

```json
{
  "request_id": "transfer:alice:5f1c...",
  "from_scope": "user",
  "from_account_id": "alice",
  "to_scope": "user",
  "to_account_id": "bob",
  "tokens": 25,
  "meta": {"note": "thanks"}
}
```

- The sender must have `tokens` available (balance minus reservations). Otherwise the call returns `409 {"error": "insufficient_tokens", "requested": ..., "available": ...}` and writes nothing.
- Free tokens are spent first, and the recipient receives the same paid and free split.
- The response carries the sender's `entry` and `snapshot`, and the recipient's `counterparty_entry` and `counterparty_snapshot`.

## Feature flags

`GET /health` lists `features`, so clients can detect behaviour before relying on it:

- `atomic_cashout_v1`, `idempotent_entry_v1`: card-refund cashouts with `require_full_amount`, and idempotent entries.
- `request_conflict_v1`: request-id reuse for a different operation returns 409.
- `atomic_transfer_v1`: `POST /api/events/transfer` exists.
- `scoped_session_auth_v1`: Customers sessions need the claims described above.
- `fail_closed_auth_v1`: an unconfigured nmchain answers 503 instead of running open.
- `events_query_v1`: `GET /api/events` exists.
- `agent_action_v1`: `POST /api/events/agent_action` is enabled on this instance (listed only when `NMCHAIN_AGENT_ACTION_WRITERS` is set).

## Event query

`GET /api/events` returns sealed transactions, **oldest first**, and needs read access (like `/api/blocks`). Filters, all optional:

- `type`: one of `genesis`, `identity_upsert`, `login_observed`, `payment_captured`, `token_mutation`, `token_transfer`, `agent_action`
- `actor`: exact `actor_app` (`billing`, `user:svc-gail-mcp-hub`, ...)
- `since`: RFC 3339; transactions at or after this time
- `after_block`, `limit` (default 100, at most 500): paging. When more blocks may match, the response has `next_after_block`; pass it back as `after_block`.

Each record is `{block_index, block_hash, tx_id, request_id, ts, actor_app, type, event}`. An unknown `type` or a malformed `since` is 400. The query scans the in-memory chain.

## Agent actions

`agent_action` records one audited step of an agent action through the estate MCP hub (ExecPlan `estate-mcp-agentic-interfaces`, decision D-008): an R1+ tool call, an approval request, decision or consumption. **Digests only**: the body may contain only these fields, and anything else (an `args`, `result` or `meta` field) is refused with 400:

| Field | Rule |
|---|---|
| `request_id` | required, 1-200 chars; the writer's idempotency key (retries return `duplicate: true`; the same id for a different fact is 409 `request_id_conflict`) |
| `principal` | required, 1-200 chars, e.g. `service_account:svc-conductor-agent` |
| `act_chain` | up to 8 actors, outermost first, e.g. `["gail-mcp-hub"]` |
| `server`, `tool` | ASCII letters, digits, `. _ - :` (`tool` also `/`); 64 and 128 chars |
| `args_digest` | required, `sha256:<64 lowercase hex>` |
| `result_digest` | optional, same format |
| `risk` | `R0`-`R5` or `RP` |
| `approval_id` | optional, 1-200 chars |
| `outcome` | `approval_requested`, `approval_granted`, `approval_denied`, `approval_expired`, `approval_consumed`, `dispatched`, `succeeded`, `failed`, `refused`, `reconciliation_required` |
| `ts` | optional RFC 3339 time the hub observed the step |

The event changes no account and no state hash. It is off unless `NMCHAIN_AGENT_ACTION_WRITERS` names the writer: otherwise the endpoint answers 404 `agent_actions_disabled`, and a writer not on the list gets 403 `agent_action_writer_not_allowed` even with full write access. The writer still needs write access (an app token, or an internal service account with `nmchain:control`).

## Upgrade notes

- **Deploy Customers first.** Then check that the internal service-account tokens report `internal_service: true` on `/api/session`, and only then deploy nmchain. The deployed services (Billing, Refiner, Customers, AARNN, website) authenticate with app tokens or bootstrap service accounts, so they keep working.
- **Signed-in users lose access.** Any other caller that used a plain user login token against nmchain now gets 403. That was the vulnerability.
- **Fail closed (`fail_closed_auth_v1`).** An nmchain with neither `NMCHAIN_APP_TOKENS` nor `NMCHAIN_AUTH_SESSION_URL` no longer runs open. Deployments that set either are unaffected. For local development set `NMCHAIN_INSECURE_ALLOW_UNAUTHENTICATED=true` or an app token.
- **No rolling back past an agent action.** The first `agent_action` event cannot be replayed by an older nmchain image, which would refuse to start. That is why the event type is off until `NMCHAIN_AGENT_ACTION_WRITERS` is set: enable it only once this release is the floor.
- **No rolling back past a transfer.** The first atomic transfer writes a `token_transfer` event. An older nmchain image cannot replay it and will refuse to start, so do not roll back below this release once transfers are in use.

## Run

```bash
NMCHAIN_APP_TOKENS=dev=change-me cargo run
# or, open and local only:
NMCHAIN_INSECURE_ALLOW_UNAUTHENTICATED=true cargo run
```

## Example

```bash
curl -s \
  -H 'Authorization: Bearer secret1' \
  -H 'Content-Type: application/json' \
  -d '{
    "request_id": "topup-1",
    "user_id": "alice",
    "tokens": 250,
    "amount_minor": 2500,
    "currency": "GBP",
    "provider": "cardstream",
    "payment_id": "pay_123",
    "checkout_flow": "hosted",
    "meta": {"source": "portal"}
  }' \
  http://127.0.0.1:9080/api/events/payment
```
