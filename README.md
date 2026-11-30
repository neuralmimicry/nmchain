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
  - account snapshots and ledger history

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

If neither `NMCHAIN_APP_TOKENS` nor `NMCHAIN_AUTH_SESSION_URL` is set, the API runs in open development mode. Never deploy it that way.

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

## Upgrade notes

- **Deploy Customers first.** Then check that the internal service-account tokens report `internal_service: true` on `/api/session`, and only then deploy nmchain. The deployed services (Billing, Refiner, Customers, AARNN, website) authenticate with app tokens or bootstrap service accounts, so they keep working.
- **Signed-in users lose access.** Any other caller that used a plain user login token against nmchain now gets 403. That was the vulnerability.
- **No rolling back past a transfer.** The first atomic transfer writes a `token_transfer` event. An older nmchain image cannot replay it and will refuse to start, so do not roll back below this release once transfers are in use.

## Run

```bash
cargo run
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
