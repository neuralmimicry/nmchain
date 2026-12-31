use crate::config::Settings;
use crate::model::{
    AGENT_ACTION_OUTCOMES, AGENT_ACTION_RISKS, AccountRef, AccountScope, AccountSnapshot,
    AccountState, AgentActionRequest, Block, ChainEvent, ChainStatus, EventPage, EventQuery,
    EventRecord, GenesisEvent, IdentityState, IdentityUpsertRequest, LedgerEntry,
    LoginObservedRequest, PaymentCaptureRequest, SubmitResult, TokenEntryType,
    TokenMutationRequest, TokenTransferRequest, TxEnvelope, now_rfc3339,
};
use anyhow::{Context, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ValidatorKeyFile {
    validator_id: String,
    secret_key_hex: String,
    public_key_hex: String,
    created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BlockHeaderToSign<'a> {
    index: u64,
    chain_id: &'a str,
    ts: &'a str,
    previous_hash: &'a str,
    transactions_hash: &'a str,
    state_hash: &'a str,
    validator_id: &'a str,
    validator_public_key: &'a str,
}

/// Business-rule refusals that callers must be able to tell apart from bad
/// input. The HTTP layer maps both to `409 Conflict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// The caller already used this request id for a *different* operation
    /// (another account, entry type, amount or event kind). The original
    /// entry is left untouched and nothing is written.
    RequestIdConflict { request_id: String },
    /// An atomic transfer asked for more than the sender has available.
    InsufficientTokens { requested: i64, available: i64 },
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RequestIdConflict { request_id } => write!(
                f,
                "request_id '{request_id}' was already used for a different operation"
            ),
            Self::InsufficientTokens {
                requested,
                available,
            } => write!(
                f,
                "insufficient tokens: requested {requested}, available {available}"
            ),
        }
    }
}

impl std::error::Error for LedgerError {}

impl LedgerError {
    /// Stable machine-readable code for API responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RequestIdConflict { .. } => "request_id_conflict",
            Self::InsufficientTokens { .. } => "insufficient_tokens",
        }
    }
}

/// SHA-256 over the canonical form of an operation; see [`request_fingerprint`].
type RequestFingerprint = [u8; 32];

#[derive(Clone, Debug, Default)]
struct Projection {
    accounts: BTreeMap<AccountRef, AccountState>,
    ledger: HashMap<String, Vec<LedgerEntry>>,
    /// `actor_app:request_id` -> fingerprint of the operation that consumed
    /// it. Rebuilt on replay from the sealed events, so it never needs to be
    /// persisted separately and old chains gain conflict detection for free.
    processed_requests: HashMap<String, RequestFingerprint>,
}

pub struct ChainRuntime {
    settings: Settings,
    blocks_path: PathBuf,
    validator: SigningKey,
    validator_public_key: VerifyingKey,
    projection: Projection,
    blocks: Vec<Block>,
}

impl ChainRuntime {
    pub fn load(settings: Settings) -> anyhow::Result<Self> {
        std::fs::create_dir_all(&settings.data_dir)
            .with_context(|| format!("failed to create '{}'", settings.data_dir.display()))?;
        let (validator, validator_public_key) =
            load_or_create_validator(&settings.validator_key_path, &settings.validator_id)?;
        let blocks_path = settings.data_dir.join("blocks.jsonl");
        let mut runtime = Self {
            settings,
            blocks_path,
            validator,
            validator_public_key,
            projection: Projection::default(),
            blocks: Vec::new(),
        };
        runtime.load_blocks()?;
        if runtime.blocks.is_empty() {
            runtime.write_genesis()?;
        }
        Ok(runtime)
    }

    pub fn status(&self) -> ChainStatus {
        let head_hash = self
            .blocks
            .last()
            .map(|block| block.hash.clone())
            .unwrap_or_else(|| "GENESIS".to_string());
        ChainStatus {
            chain_id: self.settings.chain_id.clone(),
            height: self.blocks.len().saturating_sub(1) as u64,
            head_hash,
            validator_id: self.settings.validator_id.clone(),
            validator_public_key: hex::encode(self.validator_public_key.to_bytes()),
            account_count: self.projection.accounts.len(),
            auth_mode: self.settings.auth_mode().to_string(),
        }
    }

    pub fn list_blocks(&self, limit: usize) -> Vec<Block> {
        self.blocks
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect::<Vec<_>>()
    }

    pub fn block(&self, index: u64) -> Option<Block> {
        self.blocks
            .iter()
            .find(|block| block.index == index)
            .cloned()
    }

    pub fn account_snapshot(&self, account: &AccountRef) -> AccountSnapshot {
        snapshot_from_state(self.projection.accounts.get(account), account)
    }

    pub fn account_ledger(&self, account: &AccountRef, limit: usize) -> Vec<LedgerEntry> {
        self.projection
            .ledger
            .get(&account.key())
            .map(|entries| entries.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    pub fn submit_identity(
        &mut self,
        actor_app: &str,
        request: IdentityUpsertRequest,
    ) -> anyhow::Result<SubmitResult> {
        let account = AccountRef::new(AccountScope::User, normalize_account_id(&request.user_id)?);
        let event = ChainEvent::IdentityUpsert(IdentityUpsertRequest {
            user_id: account.id.clone(),
            ..request
        });
        self.submit(actor_app, event, Some(account), None)
    }

    pub fn submit_login(
        &mut self,
        actor_app: &str,
        request: LoginObservedRequest,
    ) -> anyhow::Result<SubmitResult> {
        let account = AccountRef::new(AccountScope::User, normalize_account_id(&request.user_id)?);
        let event = ChainEvent::LoginObserved(LoginObservedRequest {
            user_id: account.id.clone(),
            system: request.system.trim().to_string(),
            ..request
        });
        self.submit(actor_app, event, Some(account), None)
    }

    pub fn submit_payment(
        &mut self,
        actor_app: &str,
        request: PaymentCaptureRequest,
    ) -> anyhow::Result<SubmitResult> {
        let account = AccountRef::new(AccountScope::User, normalize_account_id(&request.user_id)?);
        if request.tokens <= 0 {
            bail!("tokens must be positive")
        }
        let event = ChainEvent::PaymentCaptured(PaymentCaptureRequest {
            user_id: account.id.clone(),
            ..request
        });
        self.submit(actor_app, event, Some(account), None)
    }

    pub fn submit_token(
        &mut self,
        actor_app: &str,
        request: TokenMutationRequest,
    ) -> anyhow::Result<SubmitResult> {
        let account = AccountRef::new(
            request.account_scope,
            normalize_account_id(&request.account_id)?,
        );
        let event = ChainEvent::TokenMutation(TokenMutationRequest {
            account_id: account.id.clone(),
            ..request
        });
        self.submit(actor_app, event, Some(account), None)
    }

    /// Atomically moves tokens between two accounts in one sealed transaction.
    ///
    /// Unlike a `transfer_out` + `transfer_in` pair, there is no window in
    /// which the sender is debited but the recipient is not, and a shortfall
    /// writes nothing: the call fails with [`LedgerError::InsufficientTokens`].
    pub fn submit_transfer(
        &mut self,
        actor_app: &str,
        request: TokenTransferRequest,
    ) -> anyhow::Result<SubmitResult> {
        let request_id = request
            .request_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned);
        let Some(request_id) = request_id else {
            bail!("request_id is required for transfers")
        };
        let from = AccountRef::new(
            request.from_scope,
            normalize_account_id(&request.from_account_id)?,
        );
        let to = AccountRef::new(
            request.to_scope,
            normalize_account_id(&request.to_account_id)?,
        );
        if request.tokens <= 0 {
            bail!("tokens must be positive")
        }
        if from == to {
            bail!("transfer sender and recipient must differ")
        }
        let event = ChainEvent::TokenTransfer(TokenTransferRequest {
            request_id: Some(request_id),
            from_account_id: from.id.clone(),
            to_account_id: to.id.clone(),
            ..request
        });
        self.submit(actor_app, event, Some(from), Some(to))
    }

    /// Appends an audited agent action (digests only). The caller must
    /// already be an allowed writer; see `NMCHAIN_AGENT_ACTION_WRITERS`.
    pub fn submit_agent_action(
        &mut self,
        actor_app: &str,
        request: AgentActionRequest,
    ) -> anyhow::Result<SubmitResult> {
        let request = validate_agent_action(request)?;
        self.submit(actor_app, ChainEvent::AgentAction(request), None, None)
    }

    /// Transactions matching `query`, oldest first, at most `limit`
    /// (default 100, at most 500) and never splitting a block.
    pub fn query_events(&self, query: &EventQuery) -> anyhow::Result<EventPage> {
        let event_type = match query
            .event_type
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => {
                let value = value.to_ascii_lowercase();
                if !ChainEvent::TYPES.contains(&value.as_str()) {
                    bail!(
                        "unknown event type '{value}'; expected one of {}",
                        ChainEvent::TYPES.join(", ")
                    );
                }
                Some(value)
            }
            None => None,
        };
        let actor = query
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        let since = match query
            .since
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => Some(
                chrono::DateTime::parse_from_rfc3339(value)
                    .map_err(|_| anyhow::anyhow!("since must be an RFC 3339 timestamp"))?,
            ),
            None => None,
        };
        let limit = query.limit.unwrap_or(100).clamp(1, 500);

        let mut events = Vec::new();
        let mut next_after_block = None;
        for block in &self.blocks {
            if query.after_block.is_some_and(|after| block.index <= after) {
                continue;
            }
            if events.len() >= limit {
                next_after_block = events.last().map(|record: &EventRecord| record.block_index);
                break;
            }
            for tx in &block.transactions {
                if event_type
                    .as_deref()
                    .is_some_and(|wanted| tx.event.event_type() != wanted)
                {
                    continue;
                }
                if actor.is_some_and(|wanted| tx.actor_app != wanted) {
                    continue;
                }
                if let Some(since) = since {
                    // Stored timestamps are RFC 3339 (`now_rfc3339`); one that
                    // does not parse is never "since" anything.
                    match chrono::DateTime::parse_from_rfc3339(&tx.ts) {
                        Ok(ts) if ts >= since => {}
                        _ => continue,
                    }
                }
                events.push(EventRecord {
                    block_index: block.index,
                    block_hash: block.hash.clone(),
                    tx_id: tx.tx_id.clone(),
                    request_id: tx.request_id.clone(),
                    ts: tx.ts.clone(),
                    actor_app: tx.actor_app.clone(),
                    event_type: tx.event.event_type().to_string(),
                    event: tx.event.clone(),
                });
            }
        }
        Ok(EventPage {
            events,
            next_after_block,
        })
    }

    /// The ledger entry this caller recorded on `account` under `request_id`.
    fn recorded_entry(
        &self,
        account: &AccountRef,
        actor_app: &str,
        request_id: Option<&str>,
    ) -> Option<LedgerEntry> {
        self.projection
            .ledger
            .get(&account.key())
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| {
                        entry.actor_app == actor_app && entry.request_id.as_deref() == request_id
                    })
                    .cloned()
            })
    }

    /// Seals one event into a new block, or replays the original outcome.
    ///
    /// Idempotency is keyed on `actor_app:request_id` **and** bound to the
    /// whole operation: a repeat with the same fingerprint returns the
    /// original entry with `duplicate: true`, while a repeat that differs in
    /// account, kind, entry type, amount or ledger-affecting metadata fails
    /// with [`LedgerError::RequestIdConflict`] instead of silently returning
    /// someone else's entry.
    fn submit(
        &mut self,
        actor_app: &str,
        event: ChainEvent,
        primary_account: Option<AccountRef>,
        counterparty_account: Option<AccountRef>,
    ) -> anyhow::Result<SubmitResult> {
        let request_key = request_key_for(actor_app, event_request_id(&event));
        if let Some(request_key) = request_key {
            if let Some(recorded) = self.projection.processed_requests.get(&request_key) {
                if *recorded != request_fingerprint(&event)? {
                    return Err(LedgerError::RequestIdConflict {
                        request_id: event_request_id(&event).unwrap_or_default().to_string(),
                    }
                    .into());
                }
                // Retry callers need the original outcome, including shortfall,
                // before deciding whether an external settlement may proceed.
                let request_id = event_request_id(&event);
                let entry = primary_account
                    .as_ref()
                    .and_then(|account| self.recorded_entry(account, actor_app, request_id));
                let counterparty_entry = counterparty_account
                    .as_ref()
                    .and_then(|account| self.recorded_entry(account, actor_app, request_id));
                let snapshot = primary_account
                    .as_ref()
                    .map(|account| self.account_snapshot(account));
                let counterparty_snapshot = counterparty_account
                    .as_ref()
                    .map(|account| self.account_snapshot(account));
                return Ok(SubmitResult {
                    duplicate: true,
                    tx_id: None,
                    block_index: self.blocks.last().map(|block| block.index).unwrap_or(0),
                    chain_height: self.blocks.len().saturating_sub(1) as u64,
                    head_hash: self
                        .blocks
                        .last()
                        .map(|block| block.hash.clone())
                        .unwrap_or_else(|| "GENESIS".to_string()),
                    snapshot,
                    entry,
                    counterparty_snapshot,
                    counterparty_entry,
                });
            }
        }

        let tx = TxEnvelope {
            tx_id: random_hex(16),
            request_id: event_request_id(&event).map(ToOwned::to_owned),
            ts: now_rfc3339(),
            actor_app: actor_app.to_string(),
            event,
        };
        let mut preview_projection = self.projection.clone();
        let preview = apply_event(&mut preview_projection, &tx, 0, "")?;
        let state_hash = compute_state_hash(&preview.projected.accounts)?;
        let previous_hash = self
            .blocks
            .last()
            .map(|block| block.hash.clone())
            .unwrap_or_else(|| "GENESIS".to_string());
        let index = self.blocks.len() as u64;
        let block = self.seal_block(index, previous_hash, state_hash, vec![tx.clone()])?;
        let mut projected = self.projection.clone();
        let apply = apply_event(&mut projected, &tx, block.index, &block.hash)?;
        projected = apply.projected;
        append_block(&self.blocks_path, &block)?;
        self.projection = projected;
        self.blocks.push(block.clone());

        Ok(SubmitResult {
            duplicate: false,
            tx_id: Some(tx.tx_id),
            block_index: block.index,
            chain_height: self.blocks.len().saturating_sub(1) as u64,
            head_hash: block.hash,
            snapshot: apply.snapshot,
            entry: apply.entry,
            counterparty_snapshot: apply.counterparty_snapshot,
            counterparty_entry: apply.counterparty_entry,
        })
    }

    fn seal_block(
        &self,
        index: u64,
        previous_hash: String,
        state_hash: String,
        transactions: Vec<TxEnvelope>,
    ) -> anyhow::Result<Block> {
        let ts = now_rfc3339();
        let transactions_hash = sha256_json(&transactions)?;
        let header = BlockHeaderToSign {
            index,
            chain_id: &self.settings.chain_id,
            ts: &ts,
            previous_hash: &previous_hash,
            transactions_hash: &transactions_hash,
            state_hash: &state_hash,
            validator_id: &self.settings.validator_id,
            validator_public_key: &hex::encode(self.validator_public_key.to_bytes()),
        };
        let header_bytes =
            serde_json::to_vec(&header).context("failed to serialize block header")?;
        let signature_hex = hex::encode(self.validator.sign(&header_bytes).to_bytes());
        let hash = sha256_json(&json!({
            "header": header,
            "signature_hex": signature_hex,
        }))?;

        Ok(Block {
            index,
            chain_id: self.settings.chain_id.clone(),
            ts,
            previous_hash,
            transactions_hash,
            state_hash,
            validator_id: self.settings.validator_id.clone(),
            validator_public_key: hex::encode(self.validator_public_key.to_bytes()),
            signature_hex,
            hash,
            transactions,
        })
    }

    fn load_blocks(&mut self) -> anyhow::Result<()> {
        if !self.blocks_path.exists() {
            return Ok(());
        }
        let file = File::open(&self.blocks_path)
            .with_context(|| format!("failed to open '{}'", self.blocks_path.display()))?;
        let reader = BufReader::new(file);
        let mut projection = Projection::default();
        let mut blocks = Vec::new();
        for (idx, line) in reader.lines().enumerate() {
            let line = line.with_context(|| format!("failed reading block line {}", idx + 1))?;
            if line.trim().is_empty() {
                continue;
            }
            let block: Block = serde_json::from_str(&line)
                .with_context(|| format!("invalid block json at line {}", idx + 1))?;
            verify_block(
                &block,
                blocks.last().map(|item: &Block| item.hash.as_str()),
                &self.settings.chain_id,
                &self.validator_public_key,
            )?;
            for tx in &block.transactions {
                let applied = apply_event(&mut projection, tx, block.index, &block.hash)?;
                projection = applied.projected;
            }
            let expected_state_hash = compute_state_hash(&projection.accounts)?;
            if expected_state_hash != block.state_hash {
                let legacy_state_hash = compute_legacy_state_hash(&projection.accounts)?;
                if legacy_state_hash != block.state_hash {
                    bail!(
                        "state hash mismatch at block {}: expected {} (current) or {} (legacy), found {}",
                        block.index,
                        expected_state_hash,
                        legacy_state_hash,
                        block.state_hash
                    );
                }
            }
            blocks.push(block);
        }
        self.projection = projection;
        self.blocks = blocks;
        Ok(())
    }

    fn write_genesis(&mut self) -> anyhow::Result<()> {
        let tx = TxEnvelope {
            tx_id: random_hex(16),
            request_id: Some("genesis".to_string()),
            ts: now_rfc3339(),
            actor_app: "system".to_string(),
            event: ChainEvent::Genesis(GenesisEvent {
                chain_id: self.settings.chain_id.clone(),
                validator_id: self.settings.validator_id.clone(),
                validator_public_key: hex::encode(self.validator_public_key.to_bytes()),
            }),
        };
        let state_hash = compute_state_hash(&self.projection.accounts)?;
        let block = self.seal_block(0, "GENESIS".to_string(), state_hash, vec![tx.clone()])?;
        let applied = apply_event(&mut self.projection, &tx, block.index, &block.hash)?;
        self.projection = applied.projected;
        append_block(&self.blocks_path, &block)?;
        self.blocks.push(block);
        Ok(())
    }
}

struct AppliedEvent {
    projected: Projection,
    snapshot: Option<AccountSnapshot>,
    entry: Option<LedgerEntry>,
    counterparty_snapshot: Option<AccountSnapshot>,
    counterparty_entry: Option<LedgerEntry>,
}

fn apply_event(
    projection: &mut Projection,
    tx: &TxEnvelope,
    block_index: u64,
    block_hash: &str,
) -> anyhow::Result<AppliedEvent> {
    let mut next = projection.clone();
    let request_key = request_key_for(&tx.actor_app, tx.request_id.as_deref());
    if let Some(request_key) = request_key.as_ref() {
        if next.processed_requests.contains_key(request_key) {
            bail!("request_id '{}' already processed", request_key);
        }
    }

    let mut snapshot = None;
    let mut entry = None;
    let mut counterparty_snapshot = None;
    let mut counterparty_entry = None;
    match &tx.event {
        // Audit records only: no account changes.
        ChainEvent::Genesis(_) | ChainEvent::AgentAction(_) => {}
        ChainEvent::IdentityUpsert(event) => {
            let account =
                AccountRef::new(AccountScope::User, normalize_account_id(&event.user_id)?);
            let state = next
                .accounts
                .entry(account.clone())
                .or_insert_with(|| AccountState::new(&account));
            let now = tx.ts.clone();
            update_identity(
                &mut state.identity,
                event.role.clone(),
                event.email.clone(),
                event.provider.clone(),
                event.subject.clone(),
                false,
                None,
                Some(&event.meta),
                &now,
            );
            state.updated_at = Some(now);
            snapshot = Some(snapshot_from_state(next.accounts.get(&account), &account));
        }
        ChainEvent::LoginObserved(event) => {
            let account =
                AccountRef::new(AccountScope::User, normalize_account_id(&event.user_id)?);
            let state = next
                .accounts
                .entry(account.clone())
                .or_insert_with(|| AccountState::new(&account));
            let now = tx.ts.clone();
            update_identity(
                &mut state.identity,
                None,
                None,
                Some(
                    event
                        .auth_mode
                        .clone()
                        .unwrap_or_else(|| "session".to_string()),
                ),
                event.session_id.clone(),
                true,
                Some(event.system.clone()),
                Some(&event.meta),
                &now,
            );
            state.updated_at = Some(now);
            snapshot = Some(snapshot_from_state(next.accounts.get(&account), &account));
        }
        ChainEvent::PaymentCaptured(event) => {
            let account =
                AccountRef::new(AccountScope::User, normalize_account_id(&event.user_id)?);
            let state = next
                .accounts
                .entry(account.clone())
                .or_insert_with(|| AccountState::new(&account));
            let meta = enrich_payment_meta(&event.meta, event);
            let record = apply_token_transition(
                state,
                &account,
                tx,
                block_index,
                block_hash,
                TokenEntryType::Topup,
                event.tokens,
                meta,
            );
            next.ledger
                .entry(account.key())
                .or_default()
                .push(record.clone());
            snapshot = Some(snapshot_from_state(next.accounts.get(&account), &account));
            entry = Some(record);
        }
        ChainEvent::TokenMutation(event) => {
            let account = AccountRef::new(
                event.account_scope,
                normalize_account_id(&event.account_id)?,
            );
            let state = next
                .accounts
                .entry(account.clone())
                .or_insert_with(|| AccountState::new(&account));
            let record = apply_token_transition(
                state,
                &account,
                tx,
                block_index,
                block_hash,
                event.entry_type,
                event.delta,
                event.meta.clone(),
            );
            next.ledger
                .entry(account.key())
                .or_default()
                .push(record.clone());
            snapshot = Some(snapshot_from_state(next.accounts.get(&account), &account));
            entry = Some(record);
        }
        ChainEvent::TokenTransfer(event) => {
            let from = AccountRef::new(
                event.from_scope,
                normalize_account_id(&event.from_account_id)?,
            );
            let to = AccountRef::new(event.to_scope, normalize_account_id(&event.to_account_id)?);
            if event.tokens <= 0 {
                bail!("tokens must be positive");
            }
            if from == to {
                bail!("transfer sender and recipient must differ");
            }
            let tokens = event.tokens;
            let sender = next
                .accounts
                .entry(from.clone())
                .or_insert_with(|| AccountState::new(&from));
            let available = (sender.paid_balance + sender.free_balance - sender.reserved).max(0);
            if tokens > available {
                // All or nothing: on submit this aborts before a block is
                // sealed; on replay it can only mean the chain was altered.
                return Err(LedgerError::InsufficientTokens {
                    requested: tokens,
                    available,
                }
                .into());
            }
            let mut sender_meta = ensure_object(&event.meta);
            sender_meta.insert("transfer".to_string(), Value::Bool(true));
            sender_meta.insert(
                "counterparty_scope".to_string(),
                Value::from(to.scope.to_string()),
            );
            sender_meta.insert(
                "counterparty_account_id".to_string(),
                Value::from(to.id.clone()),
            );
            let sender_record = apply_token_transition(
                sender,
                &from,
                tx,
                block_index,
                block_hash,
                TokenEntryType::TransferOut,
                -tokens,
                Value::Object(sender_meta),
            );
            let free_used = as_i64(sender_record.meta.get("free_used")).unwrap_or(0);
            let paid_used = as_i64(sender_record.meta.get("paid_used")).unwrap_or(0);
            if free_used + paid_used != tokens {
                bail!("transfer debit did not cover the full amount");
            }
            let mut recipient_meta = ensure_object(&event.meta);
            recipient_meta.insert("transfer".to_string(), Value::Bool(true));
            recipient_meta.insert(
                "counterparty_scope".to_string(),
                Value::from(from.scope.to_string()),
            );
            recipient_meta.insert(
                "counterparty_account_id".to_string(),
                Value::from(from.id.clone()),
            );
            recipient_meta.insert("free_tokens".to_string(), Value::from(free_used));
            recipient_meta.insert("paid_tokens".to_string(), Value::from(paid_used));
            let recipient = next
                .accounts
                .entry(to.clone())
                .or_insert_with(|| AccountState::new(&to));
            let recipient_record = apply_token_transition(
                recipient,
                &to,
                tx,
                block_index,
                block_hash,
                TokenEntryType::TransferIn,
                tokens,
                Value::Object(recipient_meta),
            );
            next.ledger
                .entry(from.key())
                .or_default()
                .push(sender_record.clone());
            next.ledger
                .entry(to.key())
                .or_default()
                .push(recipient_record.clone());
            snapshot = Some(snapshot_from_state(next.accounts.get(&from), &from));
            entry = Some(sender_record);
            counterparty_snapshot = Some(snapshot_from_state(next.accounts.get(&to), &to));
            counterparty_entry = Some(recipient_record);
        }
    }

    if let Some(request_key) = request_key {
        next.processed_requests
            .insert(request_key, request_fingerprint(&tx.event)?);
    }

    Ok(AppliedEvent {
        projected: next,
        snapshot,
        entry,
        counterparty_snapshot,
        counterparty_entry,
    })
}

/// Metadata keys that change what a token mutation does to balances or
/// reservations. They join the fingerprint; free-form notes do not, so a
/// retry that only rewords a note is still recognised as the same operation.
const FINGERPRINT_META_KEYS: &[&str] = &[
    "capacity",
    "capacity_ts",
    "free_tokens",
    "free_used",
    "job_id",
    "paid_tokens",
    "paid_used",
    "require_full_amount",
    "reservation_id",
    "reserved",
    "target_balance",
    "target_free_balance",
    "target_paid_balance",
    "tokens",
];

/// Canonical digest of everything that defines an operation's ledger effect.
///
/// Two submissions under the same `actor_app:request_id` are the same
/// operation only if their fingerprints match, which binds a request id to
/// one account, one event kind, one entry type and one amount (IDPAY-G01).
fn request_fingerprint(event: &ChainEvent) -> anyhow::Result<RequestFingerprint> {
    let canonical = match event {
        ChainEvent::Genesis(_) => json!({ "event": "genesis" }),
        ChainEvent::IdentityUpsert(event) => json!({
            "event": "identity_upsert",
            "user_id": event.user_id.trim(),
            "role": event.role,
            "email": event.email,
            "provider": event.provider,
            "subject": event.subject,
        }),
        ChainEvent::LoginObserved(event) => json!({
            "event": "login_observed",
            "user_id": event.user_id.trim(),
            "system": event.system.trim(),
            "auth_mode": event.auth_mode,
            "session_id": event.session_id,
            "remote_addr": event.remote_addr,
        }),
        ChainEvent::PaymentCaptured(event) => json!({
            "event": "payment_captured",
            "user_id": event.user_id.trim(),
            "tokens": event.tokens,
            "amount_minor": event.amount_minor,
            "currency": event.currency,
            "provider": event.provider,
            "payment_id": event.payment_id,
            "checkout_flow": event.checkout_flow,
        }),
        ChainEvent::TokenMutation(event) => {
            let meta = event.meta.as_object();
            let semantic = FINGERPRINT_META_KEYS
                .iter()
                .filter_map(|key| {
                    meta.and_then(|map| map.get(*key))
                        .map(|value| ((*key).to_string(), value.clone()))
                })
                .collect::<BTreeMap<_, _>>();
            json!({
                "event": "token_mutation",
                "account_scope": event.account_scope,
                "account_id": event.account_id.trim(),
                "entry_type": event.entry_type,
                "delta": event.delta,
                "meta": semantic,
            })
        }
        ChainEvent::TokenTransfer(event) => json!({
            "event": "token_transfer",
            "from_scope": event.from_scope,
            "from_account_id": event.from_account_id.trim(),
            "to_scope": event.to_scope,
            "to_account_id": event.to_account_id.trim(),
            "tokens": event.tokens,
        }),
        // Every field is part of the audited fact.
        ChainEvent::AgentAction(event) => json!({
            "event": "agent_action",
            "principal": event.principal,
            "act_chain": event.act_chain,
            "server": event.server,
            "tool": event.tool,
            "args_digest": event.args_digest,
            "risk": event.risk,
            "approval_id": event.approval_id,
            "outcome": event.outcome,
            "result_digest": event.result_digest,
            "ts": event.ts,
        }),
    };
    let bytes =
        serde_json::to_vec(&canonical).context("failed to serialize request fingerprint")?;
    Ok(Sha256::digest(bytes).into())
}

fn update_identity(
    identity: &mut IdentityState,
    role: Option<String>,
    email: Option<String>,
    provider: Option<String>,
    subject: Option<String>,
    is_login: bool,
    system: Option<String>,
    meta: Option<&Value>,
    now: &str,
) {
    if let Some(role) = role.filter(|value| !value.trim().is_empty()) {
        identity.role = Some(role);
    }
    if let Some(meta_map) = meta.and_then(Value::as_object) {
        if let Some(groups) = meta_map.get("groups") {
            identity.groups = normalize_identity_groups(groups);
        }
        if let Some(active_team) = meta_map.get("active_team") {
            identity.active_team = normalize_active_team(active_team);
        }
        if let Some(team_count) = meta_map.get("team_count").and_then(json_value_as_u64) {
            identity.team_count = team_count;
        }
        if let Some(pending_invitation_count) = meta_map
            .get("pending_invitation_count")
            .and_then(json_value_as_u64)
        {
            identity.pending_invitation_count = pending_invitation_count;
        }
    }
    if let Some(email) = email.filter(|value| !value.trim().is_empty()) {
        identity.email = Some(email);
    }
    if let Some(provider) = provider.filter(|value| !value.trim().is_empty()) {
        identity.provider = Some(provider);
    }
    if let Some(subject) = subject.filter(|value| !value.trim().is_empty()) {
        identity.subject = Some(subject);
    }
    if is_login {
        identity.last_login_at = Some(now.to_string());
        identity.last_login_system = system;
        identity.login_count = identity.login_count.saturating_add(1);
    }
    identity.updated_at = Some(now.to_string());
}

fn normalize_identity_groups(value: &Value) -> Vec<String> {
    let mut groups = Vec::new();
    let mut push_group = |candidate: &str| {
        let cleaned = candidate.trim().to_ascii_lowercase();
        if cleaned.is_empty() || groups.iter().any(|existing| existing == &cleaned) {
            return;
        }
        groups.push(cleaned);
    };
    match value {
        Value::String(raw) => {
            for item in raw.split(',') {
                push_group(item);
            }
        }
        Value::Array(items) => {
            for item in items {
                match item {
                    Value::String(raw) => push_group(raw),
                    other => push_group(&other.to_string()),
                }
            }
        }
        _ => {}
    }
    groups
}

fn normalize_active_team(value: &Value) -> Option<Value> {
    match value {
        Value::Object(map) => {
            let team_id = map
                .get("team_id")
                .and_then(Value::as_str)
                .or_else(|| map.get("id").and_then(Value::as_str))
                .map(str::trim)
                .filter(|candidate| !candidate.is_empty())?;
            let mut normalized = map.clone();
            normalized.insert("team_id".to_string(), Value::String(team_id.to_string()));
            Some(Value::Object(normalized))
        }
        Value::String(raw) => {
            let team_id = raw.trim();
            if team_id.is_empty() {
                None
            } else {
                Some(serde_json::json!({ "team_id": team_id }))
            }
        }
        _ => None,
    }
}

fn json_value_as_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(raw) => raw.trim().parse::<u64>().ok(),
        _ => None,
    }
}

fn enrich_payment_meta(meta: &Value, event: &PaymentCaptureRequest) -> Value {
    let mut map = ensure_object(meta);
    map.entry("tokens".to_string())
        .or_insert_with(|| Value::from(event.tokens));
    if let Some(amount_minor) = event.amount_minor {
        map.insert("amount_minor".to_string(), Value::from(amount_minor));
    }
    if let Some(currency) = event
        .currency
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        map.insert("currency".to_string(), Value::String(currency.clone()));
    }
    if let Some(provider) = event
        .provider
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        map.insert(
            "payment_provider".to_string(),
            Value::String(provider.clone()),
        );
    }
    if let Some(payment_id) = event
        .payment_id
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        map.insert("payment_id".to_string(), Value::String(payment_id.clone()));
    }
    if let Some(checkout_flow) = event
        .checkout_flow
        .as_ref()
        .filter(|value| !value.trim().is_empty())
    {
        map.insert(
            "checkout_flow".to_string(),
            Value::String(checkout_flow.clone()),
        );
    }
    Value::Object(map)
}

fn apply_token_transition(
    state: &mut AccountState,
    account: &AccountRef,
    tx: &TxEnvelope,
    block_index: u64,
    block_hash: &str,
    entry_type: TokenEntryType,
    delta: i64,
    meta: Value,
) -> LedgerEntry {
    let mut meta = ensure_object(&meta);
    let mut requested_delta = delta;
    let mut new_paid = state.paid_balance;
    let mut new_free = state.free_balance;
    let mut shortfall = 0i64;

    match entry_type {
        TokenEntryType::Topup | TokenEntryType::Refund => {
            if requested_delta > 0 {
                new_paid += requested_delta;
            } else {
                requested_delta = 0;
            }
        }
        TokenEntryType::Grant => {
            if requested_delta > 0 {
                new_free += requested_delta;
            } else {
                requested_delta = 0;
            }
        }
        TokenEntryType::TransferIn => {
            if requested_delta <= 0 {
                requested_delta = requested_delta.abs();
            }
            let desired = requested_delta.abs();
            let free_tokens = as_i64(meta.get("free_tokens"))
                .or_else(|| as_i64(meta.get("free_used")))
                .unwrap_or(0)
                .max(0)
                .min(desired);
            let paid_tokens = as_i64(meta.get("paid_tokens"))
                .or_else(|| as_i64(meta.get("paid_used")))
                .unwrap_or(desired - free_tokens)
                .max(0)
                .min(desired - free_tokens);
            let paid_tokens = paid_tokens + (desired - free_tokens - paid_tokens);
            new_free += free_tokens;
            new_paid += paid_tokens;
            requested_delta = free_tokens + paid_tokens;
            meta.insert("free_used".to_string(), Value::from(free_tokens));
            meta.insert("paid_used".to_string(), Value::from(paid_tokens));
            meta.insert("used_total".to_string(), Value::from(requested_delta));
        }
        TokenEntryType::TransferOut => {
            if requested_delta >= 0 {
                requested_delta = -requested_delta.abs();
            }
            let desired = requested_delta.abs();
            let available = (new_paid + new_free - state.reserved).max(0);
            if desired > available {
                shortfall = desired;
                meta.insert("shortfall".to_string(), Value::from(shortfall));
                meta.insert("free_used".to_string(), Value::from(0));
                meta.insert("paid_used".to_string(), Value::from(0));
                meta.insert("used_total".to_string(), Value::from(0));
                requested_delta = 0;
            } else {
                let free_used = new_free.min(desired);
                new_free -= free_used;
                let remaining = desired - free_used;
                let paid_used = new_paid.min(remaining);
                new_paid -= paid_used;
                meta.insert("free_used".to_string(), Value::from(free_used));
                meta.insert("paid_used".to_string(), Value::from(paid_used));
                meta.insert("used_total".to_string(), Value::from(free_used + paid_used));
                requested_delta = -(free_used + paid_used);
            }
        }
        TokenEntryType::Cashout => {
            if requested_delta >= 0 {
                requested_delta = -requested_delta.abs();
            }
            let desired = requested_delta.abs();
            // Opt-in semantics preserve replay of historical cashouts. Card
            // refunds must withdraw the entire amount or nothing, respecting
            // reservations, so a concurrent spend cannot create a partial hold.
            let require_full = meta
                .get("require_full_amount")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let available = (new_paid + new_free - state.reserved).max(0);
            let paid_used = if require_full && (desired > new_paid || desired > available) {
                0
            } else {
                new_paid.min(desired)
            };
            new_paid -= paid_used;
            shortfall = desired - paid_used;
            if shortfall > 0 {
                meta.insert("shortfall".to_string(), Value::from(shortfall));
            }
            meta.insert("paid_used".to_string(), Value::from(paid_used));
            meta.insert("free_used".to_string(), Value::from(0));
            meta.insert("used_total".to_string(), Value::from(paid_used));
            requested_delta = -paid_used;
        }
        TokenEntryType::Debit => {
            if requested_delta >= 0 {
                requested_delta = -requested_delta.abs();
            }
            let desired = requested_delta.abs();
            let free_used = new_free.min(desired);
            new_free -= free_used;
            let remaining = desired - free_used;
            let paid_used = new_paid.min(remaining);
            new_paid -= paid_used;
            shortfall = remaining - paid_used;
            if shortfall > 0 {
                meta.insert("shortfall".to_string(), Value::from(shortfall));
            }
            meta.insert("free_used".to_string(), Value::from(free_used));
            meta.insert("paid_used".to_string(), Value::from(paid_used));
            meta.insert("used_total".to_string(), Value::from(free_used + paid_used));
            requested_delta = -(free_used + paid_used);
        }
        TokenEntryType::Reserve => {
            let reservation_key = reservation_key(&meta, tx.request_id.as_deref(), &tx.tx_id);
            let requested = as_i64(meta.get("reserved")).unwrap_or_else(|| requested_delta.abs());
            let amount = requested.max(0);
            let entry = state.reservations.entry(reservation_key).or_insert(0);
            *entry += amount;
            state.reserved = state.reservations.values().copied().sum();
            requested_delta = 0;
            meta.insert("reserved".to_string(), Value::from(amount));
        }
        TokenEntryType::Release => {
            let reservation_key = reservation_key(&meta, tx.request_id.as_deref(), &tx.tx_id);
            let requested = as_i64(meta.get("reserved")).unwrap_or_else(|| requested_delta.abs());
            let amount = requested.max(0);
            if let Some(entry) = state.reservations.get_mut(&reservation_key) {
                *entry -= amount;
                if *entry <= 0 {
                    state.reservations.remove(&reservation_key);
                }
            }
            state.reserved = state.reservations.values().copied().sum();
            requested_delta = 0;
            meta.insert("reserved".to_string(), Value::from(amount));
        }
        TokenEntryType::Sync => {
            let balance = state.paid_balance + state.free_balance;
            let target_paid = as_i64(meta.get("target_paid_balance"));
            let target_free = as_i64(meta.get("target_free_balance"));
            let target_balance =
                as_i64(meta.get("target_balance")).unwrap_or(balance + requested_delta);
            if target_paid.is_some() || target_free.is_some() {
                if let Some(target_paid) = target_paid {
                    new_paid = target_paid.max(0);
                }
                if let Some(target_free) = target_free {
                    new_free = target_free.max(0);
                }
            } else {
                let target_balance = target_balance.max(0);
                if target_balance >= new_free {
                    new_paid = target_balance - new_free;
                } else {
                    new_free = target_balance;
                    new_paid = 0;
                }
            }
            requested_delta = (new_paid + new_free) - balance;
        }
        TokenEntryType::Adjust => {}
    }

    let final_type = if requested_delta == 0
        && !matches!(
            entry_type,
            TokenEntryType::Reserve | TokenEntryType::Release | TokenEntryType::Sync
        ) {
        TokenEntryType::Adjust
    } else {
        entry_type
    };

    let balance_after = (new_paid + new_free).max(0);
    state.paid_balance = new_paid.max(0);
    state.free_balance = new_free.max(0);
    state.balance = balance_after;
    state.updated_at = Some(tx.ts.clone());

    meta.insert("paid_after".to_string(), Value::from(state.paid_balance));
    meta.insert("free_after".to_string(), Value::from(state.free_balance));
    if matches!(entry_type, TokenEntryType::Topup) {
        let tokens = as_i64(meta.get("tokens")).unwrap_or_else(|| requested_delta.abs());
        state.last_topup_tokens = tokens;
        state.last_topup_at = Some(tx.ts.clone());
    }
    if matches!(entry_type, TokenEntryType::Sync) {
        if let Some(capacity) = as_i64(meta.get("capacity")) {
            state.last_topup_tokens = capacity;
            state.last_topup_at = Some(
                meta.get("capacity_ts")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| tx.ts.clone()),
            );
        }
    }
    if matches!(entry_type, TokenEntryType::Debit) {
        state.spent_total += as_i64(meta.get("used_total")).unwrap_or(requested_delta.abs());
        state.shortfall_total += shortfall;
    }
    if matches!(entry_type, TokenEntryType::Cashout) {
        state.cashout_total += requested_delta.abs();
    }
    if matches!(entry_type, TokenEntryType::Grant) {
        state.free_grant_total += requested_delta.abs();
    }
    state.reserved = state.reservations.values().copied().sum();

    LedgerEntry {
        tx_id: tx.tx_id.clone(),
        request_id: tx.request_id.clone(),
        block_index,
        block_hash: block_hash.to_string(),
        ts: tx.ts.clone(),
        account_scope: account.scope,
        account_id: account.id.clone(),
        entry_type: final_type.to_string(),
        delta: requested_delta,
        balance_after: state.balance,
        paid_after: state.paid_balance,
        free_after: state.free_balance,
        reserved_after: state.reserved,
        shortfall,
        actor_app: tx.actor_app.clone(),
        meta: Value::Object(meta),
    }
}

fn snapshot_from_state(state: Option<&AccountState>, account: &AccountRef) -> AccountSnapshot {
    let fallback;
    let state = match state {
        Some(state) => state,
        None => {
            fallback = AccountState::new(account);
            &fallback
        }
    };
    let balance = state.balance;
    let capacity = state.last_topup_tokens.max(balance);
    let display_capacity = 1.max(capacity).max(balance);
    let low_threshold = if capacity > 0 {
        ((capacity as f64) * 0.2).round() as i64
    } else {
        0
    };
    let status = if capacity > 0 && balance <= low_threshold {
        "low"
    } else {
        "ok"
    };
    let identity = if account.scope == AccountScope::User {
        Some(state.identity.clone())
    } else {
        None
    };
    AccountSnapshot {
        scope: account.scope,
        account_id: account.id.clone(),
        balance,
        tokens: balance,
        paid_balance: state.paid_balance,
        free_balance: state.free_balance,
        reserved: state.reserved,
        available: (balance - state.reserved).max(0),
        in_use: 0,
        last_topup_tokens: state.last_topup_tokens,
        capacity,
        display_capacity,
        low_threshold,
        status: status.to_string(),
        last_topup_at: state.last_topup_at.clone(),
        updated_at: state.updated_at.clone(),
        spent_total: state.spent_total,
        cashout_total: state.cashout_total,
        shortfall_total: state.shortfall_total,
        free_grant_total: state.free_grant_total,
        identity,
    }
}

fn append_block(path: &Path, block: &Block) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("failed to append '{}'", path.display()))?;
    let line = serde_json::to_string(block).context("failed to serialize block")?;
    file.write_all(line.as_bytes())?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

fn verify_block(
    block: &Block,
    previous_hash: Option<&str>,
    chain_id: &str,
    validator_public_key: &VerifyingKey,
) -> anyhow::Result<()> {
    if block.chain_id != chain_id {
        bail!("unexpected chain id '{}'", block.chain_id);
    }
    let expected_previous = previous_hash.unwrap_or("GENESIS");
    if block.previous_hash != expected_previous {
        bail!(
            "block {} previous hash mismatch: expected {}, found {}",
            block.index,
            expected_previous,
            block.previous_hash
        );
    }
    if block.validator_public_key != hex::encode(validator_public_key.to_bytes()) {
        bail!("unexpected validator public key at block {}", block.index);
    }
    let expected_tx_hash = sha256_json(&block.transactions)?;
    if expected_tx_hash != block.transactions_hash {
        bail!("transactions hash mismatch at block {}", block.index);
    }
    let header = BlockHeaderToSign {
        index: block.index,
        chain_id: &block.chain_id,
        ts: &block.ts,
        previous_hash: &block.previous_hash,
        transactions_hash: &block.transactions_hash,
        state_hash: &block.state_hash,
        validator_id: &block.validator_id,
        validator_public_key: &block.validator_public_key,
    };
    let header_bytes = serde_json::to_vec(&header)?;
    let signature_bytes: [u8; 64] = hex::decode(&block.signature_hex)
        .context("invalid signature hex")?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid signature length"))?;
    let signature = Signature::from_bytes(&signature_bytes);
    validator_public_key
        .verify(&header_bytes, &signature)
        .context("block signature verification failed")?;
    let expected_hash = sha256_json(&json!({
        "header": header,
        "signature_hex": block.signature_hex,
    }))?;
    if expected_hash != block.hash {
        bail!("block hash mismatch at block {}", block.index);
    }
    Ok(())
}

fn load_or_create_validator(
    path: &Path,
    validator_id: &str,
) -> anyhow::Result<(SigningKey, VerifyingKey)> {
    if path.exists() {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read validator file '{}'", path.display()))?;
        let keyfile: ValidatorKeyFile = serde_json::from_str(&raw)
            .with_context(|| format!("invalid validator file '{}'", path.display()))?;
        let secret_bytes: [u8; 32] = hex::decode(keyfile.secret_key_hex)
            .context("invalid validator secret key hex")?
            .try_into()
            .map_err(|_| anyhow::anyhow!("validator secret key must be 32 bytes"))?;
        let validator = SigningKey::from_bytes(&secret_bytes);
        let verifying = validator.verifying_key();
        return Ok((validator, verifying));
    }

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create '{}'", parent.display()))?;
    }
    let mut secret_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret_bytes);
    let validator = SigningKey::from_bytes(&secret_bytes);
    let verifying = validator.verifying_key();
    let keyfile = ValidatorKeyFile {
        validator_id: validator_id.to_string(),
        secret_key_hex: hex::encode(secret_bytes),
        public_key_hex: hex::encode(verifying.to_bytes()),
        created_at: now_rfc3339(),
    };
    let payload = serde_json::to_string_pretty(&keyfile)?;
    std::fs::write(path, payload)
        .with_context(|| format!("failed to write validator file '{}'", path.display()))?;
    Ok((validator, verifying))
}

fn compute_state_hash(accounts: &BTreeMap<AccountRef, AccountState>) -> anyhow::Result<String> {
    let stable_accounts = accounts
        .iter()
        .map(|(account, state)| {
            json!({
                "scope": account.scope,
                "account_id": account.id,
                "state": state,
            })
        })
        .collect::<Vec<_>>();
    sha256_json(&stable_accounts)
}

fn compute_legacy_state_hash(
    accounts: &BTreeMap<AccountRef, AccountState>,
) -> anyhow::Result<String> {
    let stable_accounts = accounts
        .iter()
        .map(|(account, state)| {
            json!({
                "scope": account.scope,
                "account_id": account.id,
                "state": {
                    "scope": state.scope,
                    "account_id": state.account_id,
                    "balance": state.balance,
                    "paid_balance": state.paid_balance,
                    "free_balance": state.free_balance,
                    "reserved": state.reserved,
                    "last_topup_tokens": state.last_topup_tokens,
                    "last_topup_at": state.last_topup_at,
                    "updated_at": state.updated_at,
                    "spent_total": state.spent_total,
                    "cashout_total": state.cashout_total,
                    "shortfall_total": state.shortfall_total,
                    "free_grant_total": state.free_grant_total,
                    "reservations": state.reservations,
                    "identity": {
                        "role": state.identity.role,
                        "email": state.identity.email,
                        "provider": state.identity.provider,
                        "subject": state.identity.subject,
                        "last_login_at": state.identity.last_login_at,
                        "last_login_system": state.identity.last_login_system,
                        "login_count": state.identity.login_count,
                        "updated_at": state.identity.updated_at,
                    }
                }
            })
        })
        .collect::<Vec<_>>();
    sha256_json(&stable_accounts)
}

fn sha256_json<T: Serialize>(value: &T) -> anyhow::Result<String> {
    let bytes = serde_json::to_vec(value).context("failed to serialize value for hashing")?;
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

fn normalize_account_id(value: &str) -> anyhow::Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("account id is required");
    }
    Ok(trimmed.to_string())
}

fn request_key_for(actor_app: &str, request_id: Option<&str>) -> Option<String> {
    request_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|request_id| format!("{}:{}", actor_app.trim(), request_id))
}

fn event_request_id(event: &ChainEvent) -> Option<&str> {
    match event {
        ChainEvent::Genesis(_) => Some("genesis"),
        ChainEvent::IdentityUpsert(event) => event.request_id.as_deref(),
        ChainEvent::LoginObserved(event) => event.request_id.as_deref(),
        ChainEvent::PaymentCaptured(event) => event.request_id.as_deref(),
        ChainEvent::TokenMutation(event) => event.request_id.as_deref(),
        ChainEvent::TokenTransfer(event) => event.request_id.as_deref(),
        ChainEvent::AgentAction(event) => event.request_id.as_deref(),
    }
}

/// Checks an agent action before it is sealed (D-008: digests and
/// identifiers only). Values are trimmed; nothing else is rewritten.
fn validate_agent_action(request: AgentActionRequest) -> anyhow::Result<AgentActionRequest> {
    fn text(field: &str, value: &str, max: usize) -> anyhow::Result<String> {
        let value = value.trim();
        if value.is_empty() || value.chars().count() > max {
            bail!("{field} must be 1 to {max} characters");
        }
        if value.chars().any(char::is_control) {
            bail!("{field} must not contain control characters");
        }
        Ok(value.to_string())
    }
    fn name(field: &str, value: &str, max: usize, extra: &[char]) -> anyhow::Result<String> {
        let value = text(field, value, max)?;
        if !value.chars().all(|ch| {
            ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':') || extra.contains(&ch)
        }) {
            bail!("{field} may contain only ASCII letters, digits and . _ - :");
        }
        Ok(value)
    }
    fn digest(field: &str, value: &str) -> anyhow::Result<String> {
        let value = value.trim();
        let hex = value.strip_prefix("sha256:").unwrap_or_default();
        if hex.len() != 64 || !hex.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')) {
            bail!("{field} must be sha256:<64 lowercase hex characters>");
        }
        Ok(value.to_string())
    }

    let request_id = text(
        "request_id",
        request.request_id.as_deref().unwrap_or_default(),
        200,
    )
    .map_err(|_| {
        anyhow::anyhow!("request_id is required for agent actions (1 to 200 characters)")
    })?;
    if request.act_chain.len() > 8 {
        bail!("act_chain may name at most 8 actors");
    }
    let act_chain = request
        .act_chain
        .iter()
        .map(|actor| text("act_chain entries", actor, 200))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let risk = request.risk.trim().to_ascii_uppercase();
    if !AGENT_ACTION_RISKS.contains(&risk.as_str()) {
        bail!("risk must be one of {}", AGENT_ACTION_RISKS.join(", "));
    }
    let outcome = request.outcome.trim().to_ascii_lowercase();
    if !AGENT_ACTION_OUTCOMES.contains(&outcome.as_str()) {
        bail!(
            "outcome must be one of {}",
            AGENT_ACTION_OUTCOMES.join(", ")
        );
    }
    let ts = match request
        .ts
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => {
            chrono::DateTime::parse_from_rfc3339(value)
                .map_err(|_| anyhow::anyhow!("ts must be an RFC 3339 timestamp"))?;
            Some(value.to_string())
        }
        None => None,
    };
    Ok(AgentActionRequest {
        request_id: Some(request_id),
        principal: text("principal", &request.principal, 200)?,
        act_chain,
        server: name("server", &request.server, 64, &[])?,
        tool: name("tool", &request.tool, 128, &['/'])?,
        args_digest: digest("args_digest", &request.args_digest)?,
        risk,
        approval_id: request
            .approval_id
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| text("approval_id", value, 200))
            .transpose()?,
        outcome,
        result_digest: request
            .result_digest
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| digest("result_digest", value))
            .transpose()?,
        ts,
    })
}

fn ensure_object(value: &Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    }
}

fn as_i64(value: Option<&Value>) -> Option<i64> {
    let value = value?;
    if let Some(v) = value.as_i64() {
        return Some(v);
    }
    if let Some(v) = value.as_u64() {
        return Some(v as i64);
    }
    value
        .as_str()
        .and_then(|raw| raw.trim().parse::<i64>().ok())
}

fn reservation_key(meta: &Map<String, Value>, request_id: Option<&str>, tx_id: &str) -> String {
    meta.get("reservation_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            meta.get("job_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
        })
        .or_else(|| {
            request_id
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| tx_id.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AccountScope, TokenMutationRequest};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_settings() -> Settings {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nmchain-test-{}", ts));
        Settings {
            listen: "127.0.0.1:0".to_string(),
            data_dir: dir.clone(),
            chain_id: format!("test-chain-{}", ts),
            validator_id: "validator-test".to_string(),
            validator_key_path: dir.join("validator.key.json"),
            app_tokens: HashMap::new(),
            auth_session_url: None,
            auth_cache_ttl_ms: 15_000,
            auth_timeout_ms: 3_000,
            insecure_allow_unauthenticated: false,
            agent_action_writers: Vec::new(),
        }
    }

    // Two blocks as they are stored, signed with a test key of which only the public half
    // is here. Fixed values on purpose: they show when a change makes stored chains
    // unreadable. The second state hash has the older form that
    // compute_legacy_state_hash() reproduces. The hashes and signatures cover every
    // field, including the names: change one and the blocks must be rebuilt.
    const STORED_BLOCKS: &str = concat!(
        "{\"index\":0,\"chain_id\":\"legacy-fixture-chain\",\"ts\":\"2026-01-01T00:00:00Z\",\"previous_hash\":\"GENESIS\",\"transactions_hash\":\"5714d9a62eee18527259c15476a8f6872b791d4f75d49ef4d67efbca68c60dc8\",\"state_hash\":\"4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945\",\"validator_id\":\"validator-test\",\"validator_public_key\":\"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\",\"signature_hex\":\"41527d847ec3b620d9ee98c507cd774220937b0658b235f1cca63b0949bc87cf696c4d3b522a3c284bf91dcec08fb803b3e084bcc7934018d3687aee91ce090c\",\"hash\":\"e694e6d6b13b81798bc026991c1ad40f68b776a86a61fa4f96893696fbb610d4\",\"transactions\":[{\"tx_id\":\"00000000000000000000000000000000\",\"request_id\":\"genesis\",\"ts\":\"2026-01-01T00:00:00Z\",\"actor_app\":\"system\",\"event\":{\"event\":\"genesis\",\"chain_id\":\"legacy-fixture-chain\",\"validator_id\":\"validator-test\",\"validator_public_key\":\"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\"}}]}\n",
        "{\"index\":1,\"chain_id\":\"legacy-fixture-chain\",\"ts\":\"2026-01-02T00:00:00Z\",\"previous_hash\":\"e694e6d6b13b81798bc026991c1ad40f68b776a86a61fa4f96893696fbb610d4\",\"transactions_hash\":\"5ffa4bf13fe796a53a0e1d50f19666e7162695d79ae8738674661f52f84ef9b0\",\"state_hash\":\"15933dad83d619be545b340cc3a13588c52c02a4e21477a3d25739040fc7d10a\",\"validator_id\":\"validator-test\",\"validator_public_key\":\"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c\",\"signature_hex\":\"a4b3301d705626d9dbcf28c34c4ea2cf06944957f67d23b35c9a3f21c1e5646100ceb48613e31c35d26f88d029e31c706c29e4db0d162156696849f197b07e06\",\"hash\":\"1a50d240b68f7cc8e087c8c1d6db9f5685cd1cbf2adb1d3d58ea8552071ffd5e\",\"transactions\":[{\"tx_id\":\"11111111111111111111111111111111\",\"request_id\":null,\"ts\":\"2026-01-02T00:00:00Z\",\"actor_app\":\"aarnn\",\"event\":{\"event\":\"identity_upsert\",\"request_id\":null,\"user_id\":\"test-user\",\"role\":\"user\",\"email\":null,\"provider\":\"local\",\"subject\":null,\"meta\":{\"source\":\"signup\"}}}]}\n"
    );

    fn stored_blocks() -> Vec<Block> {
        STORED_BLOCKS
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    // The same chain with a validator key made for this run.
    fn write_legacy_identity_chain_fixture(settings: &Settings) {
        let runtime = ChainRuntime::load(settings.clone()).unwrap();
        let stored = stored_blocks().remove(1);
        let block = runtime
            .seal_block(
                1,
                runtime.blocks[0].hash.clone(),
                stored.state_hash,
                stored.transactions,
            )
            .unwrap();
        append_block(&runtime.blocks_path, &block).unwrap();
    }

    #[test]
    fn stored_blocks_still_verify() {
        let blocks = stored_blocks();
        let public_key: [u8; 32] = hex::decode(&blocks[0].validator_public_key)
            .unwrap()
            .try_into()
            .unwrap();
        let public_key = VerifyingKey::from_bytes(&public_key).unwrap();
        verify_block(&blocks[0], None, "legacy-fixture-chain", &public_key).unwrap();
        verify_block(
            &blocks[1],
            Some(&blocks[0].hash),
            "legacy-fixture-chain",
            &public_key,
        )
        .unwrap();
    }

    #[test]
    fn payment_and_debit_flow_updates_balances() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_payment(
                "refiner",
                PaymentCaptureRequest {
                    request_id: Some("topup-1".to_string()),
                    user_id: "alice".to_string(),
                    tokens: 100,
                    amount_minor: Some(1000),
                    currency: Some("GBP".to_string()),
                    provider: Some("cardstream".to_string()),
                    payment_id: Some("pmt_1".to_string()),
                    checkout_flow: Some("hosted".to_string()),
                    meta: json!({"source": "portal"}),
                },
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("grant-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::Grant,
                    delta: 20,
                    meta: json!({"source": "promo"}),
                },
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("debit-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::Debit,
                    delta: -90,
                    meta: json!({"job_id": "job-1"}),
                },
            )
            .unwrap();

        let snapshot = runtime.account_snapshot(&AccountRef::new(AccountScope::User, "alice"));
        assert_eq!(snapshot.balance, 30);
        assert_eq!(snapshot.paid_balance, 30);
        assert_eq!(snapshot.free_balance, 0);
        assert_eq!(snapshot.spent_total, 90);
    }

    #[test]
    fn transfer_flow_preserves_composition_and_honors_reservations() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_payment(
                "refiner",
                PaymentCaptureRequest {
                    request_id: Some("topup-1".to_string()),
                    user_id: "alice".to_string(),
                    tokens: 100,
                    amount_minor: None,
                    currency: None,
                    provider: None,
                    payment_id: None,
                    checkout_flow: None,
                    meta: json!({"source": "portal"}),
                },
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("grant-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::Grant,
                    delta: 30,
                    meta: json!({"source": "promo"}),
                },
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("reserve-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::Reserve,
                    delta: 15,
                    meta: json!({"reservation_id": "hold-1", "reserved": 15}),
                },
            )
            .unwrap();

        let blocked = runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("transfer-out-blocked".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::TransferOut,
                    delta: -120,
                    meta: json!({"to_user": "bob"}),
                },
            )
            .unwrap();
        let blocked_entry = blocked.entry.unwrap();
        assert_eq!(blocked_entry.delta, 0);
        assert_eq!(blocked_entry.entry_type, "adjust");
        assert_eq!(blocked_entry.shortfall, 120);

        let transfer_out = runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("transfer-out-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::TransferOut,
                    delta: -90,
                    meta: json!({"to_user": "bob"}),
                },
            )
            .unwrap();
        let transfer_out_entry = transfer_out.entry.unwrap();
        assert_eq!(transfer_out_entry.delta, -90);
        assert_eq!(transfer_out_entry.entry_type, "transfer_out");
        assert_eq!(transfer_out_entry.meta["free_used"], 30);
        assert_eq!(transfer_out_entry.meta["paid_used"], 60);

        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("transfer-in-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "bob".to_string(),
                    entry_type: TokenEntryType::TransferIn,
                    delta: 90,
                    meta: json!({"from_user": "alice", "free_tokens": 30, "paid_tokens": 60}),
                },
            )
            .unwrap();

        let alice = runtime.account_snapshot(&AccountRef::new(AccountScope::User, "alice"));
        assert_eq!(alice.balance, 40);
        assert_eq!(alice.paid_balance, 40);
        assert_eq!(alice.free_balance, 0);
        assert_eq!(alice.available, 25);

        let bob = runtime.account_snapshot(&AccountRef::new(AccountScope::User, "bob"));
        assert_eq!(bob.balance, 90);
        assert_eq!(bob.paid_balance, 60);
        assert_eq!(bob.free_balance, 30);
    }

    #[test]
    fn reserve_release_is_tracked_without_spending_balance() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_payment(
                "refiner",
                PaymentCaptureRequest {
                    request_id: Some("topup-1".to_string()),
                    user_id: "alice".to_string(),
                    tokens: 40,
                    amount_minor: None,
                    currency: None,
                    provider: None,
                    payment_id: None,
                    checkout_flow: None,
                    meta: json!({}),
                },
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("reserve-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::Reserve,
                    delta: 0,
                    meta: json!({"job_id": "job-1", "reserved": 15}),
                },
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                TokenMutationRequest {
                    request_id: Some("release-1".to_string()),
                    account_scope: AccountScope::User,
                    account_id: "alice".to_string(),
                    entry_type: TokenEntryType::Release,
                    delta: 0,
                    meta: json!({"job_id": "job-1", "reserved": 15}),
                },
            )
            .unwrap();

        let snapshot = runtime.account_snapshot(&AccountRef::new(AccountScope::User, "alice"));
        assert_eq!(snapshot.balance, 40);
        assert_eq!(snapshot.reserved, 0);
        assert_eq!(snapshot.available, 40);
    }

    #[test]
    fn request_id_is_idempotent() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_payment(
                "refiner",
                PaymentCaptureRequest {
                    request_id: Some("topup-1".to_string()),
                    user_id: "alice".to_string(),
                    tokens: 25,
                    amount_minor: None,
                    currency: None,
                    provider: None,
                    payment_id: None,
                    checkout_flow: None,
                    meta: json!({}),
                },
            )
            .unwrap();
        let duplicate = runtime
            .submit_payment(
                "refiner",
                PaymentCaptureRequest {
                    request_id: Some("topup-1".to_string()),
                    user_id: "alice".to_string(),
                    tokens: 25,
                    amount_minor: None,
                    currency: None,
                    provider: None,
                    payment_id: None,
                    checkout_flow: None,
                    meta: json!({}),
                },
            )
            .unwrap();
        let snapshot = runtime.account_snapshot(&AccountRef::new(AccountScope::User, "alice"));
        assert!(duplicate.duplicate);
        assert_eq!(duplicate.entry.unwrap().delta, 25);
        assert_eq!(snapshot.balance, 25);
        assert_eq!(runtime.blocks.len(), 2);
    }

    #[test]
    fn card_refund_cashout_is_atomic_and_respects_reserved_tokens() {
        let settings = temp_settings();
        let mut runtime = ChainRuntime::load(settings.clone()).unwrap();
        let mutation = |id: &str, kind, delta, meta| TokenMutationRequest {
            request_id: Some(id.to_string()),
            account_scope: AccountScope::User,
            account_id: "alice".to_string(),
            entry_type: kind,
            delta,
            meta,
        };
        runtime
            .submit_token(
                "billing",
                mutation("paid", TokenEntryType::Topup, 100, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "billing",
                mutation(
                    "hold",
                    TokenEntryType::Reserve,
                    0,
                    json!({"reserved": 20, "reservation_id": "job"}),
                ),
            )
            .unwrap();
        let blocked = runtime
            .submit_token(
                "billing",
                mutation(
                    "refund-blocked",
                    TokenEntryType::Cashout,
                    -100,
                    json!({"require_full_amount": true}),
                ),
            )
            .unwrap();
        assert_eq!(blocked.entry.unwrap().delta, 0);
        assert_eq!(
            runtime
                .account_snapshot(&AccountRef::new(AccountScope::User, "alice"))
                .paid_balance,
            100
        );
        let insufficient = runtime
            .submit_token(
                "billing",
                mutation(
                    "too-much",
                    TokenEntryType::Cashout,
                    -101,
                    json!({"require_full_amount": true}),
                ),
            )
            .unwrap();
        assert_eq!(insufficient.entry.unwrap().delta, 0);
        runtime
            .submit_token(
                "billing",
                mutation(
                    "release",
                    TokenEntryType::Release,
                    0,
                    json!({"reserved": 20, "reservation_id": "job"}),
                ),
            )
            .unwrap();
        let paid = runtime
            .submit_token(
                "billing",
                mutation(
                    "refund-paid",
                    TokenEntryType::Cashout,
                    -100,
                    json!({"require_full_amount": true}),
                ),
            )
            .unwrap();
        assert_eq!(paid.entry.unwrap().delta, -100);
        drop(runtime);
        let mut restored = ChainRuntime::load(settings).unwrap();
        let retry = restored
            .submit_token(
                "billing",
                mutation(
                    "refund-paid",
                    TokenEntryType::Cashout,
                    -100,
                    json!({"require_full_amount": true}),
                ),
            )
            .unwrap();
        assert!(retry.duplicate);
        assert_eq!(retry.entry.unwrap().delta, -100);
        assert_eq!(
            restored
                .account_snapshot(&AccountRef::new(AccountScope::User, "alice"))
                .paid_balance,
            0
        );
    }

    #[test]
    fn load_accepts_legacy_state_hash_fixture() {
        let mut settings = temp_settings();
        settings.chain_id = "legacy-fixture-chain".to_string();
        write_legacy_identity_chain_fixture(&settings);

        let runtime = ChainRuntime::load(settings).unwrap();
        let status = runtime.status();
        assert_eq!(status.height, 1);

        let snapshot = runtime.account_snapshot(&AccountRef::new(AccountScope::User, "test-user"));
        let identity = snapshot.identity.expect("identity should be present");
        assert_eq!(identity.role.as_deref(), Some("user"));
        assert_eq!(identity.provider.as_deref(), Some("local"));
        assert!(identity.groups.is_empty());
        assert_eq!(identity.team_count, 0);
        assert_eq!(identity.pending_invitation_count, 0);
    }

    #[test]
    fn reload_supports_mixed_legacy_and_current_state_hashes() {
        let mut settings = temp_settings();
        settings.chain_id = "legacy-fixture-chain".to_string();
        write_legacy_identity_chain_fixture(&settings);

        let mut runtime = ChainRuntime::load(settings.clone()).unwrap();
        runtime
            .submit_identity(
                "customers",
                IdentityUpsertRequest {
                    request_id: Some("identity-sync-1".to_string()),
                    user_id: "test-user".to_string(),
                    role: Some("admin".to_string()),
                    email: Some("test-user@example.com".to_string()),
                    provider: Some("central".to_string()),
                    subject: Some("customers:test-user".to_string()),
                    meta: json!({
                        "groups": ["admin"],
                        "active_team": {"team_id": "team-root"},
                        "team_count": 1,
                        "pending_invitation_count": 0
                    }),
                },
            )
            .unwrap();
        assert_eq!(runtime.status().height, 2);
        drop(runtime);

        let reloaded = ChainRuntime::load(settings).unwrap();
        assert_eq!(reloaded.status().height, 2);

        let snapshot = reloaded.account_snapshot(&AccountRef::new(AccountScope::User, "test-user"));
        let identity = snapshot.identity.expect("identity should be present");
        assert_eq!(identity.role.as_deref(), Some("admin"));
        assert_eq!(identity.provider.as_deref(), Some("central"));
        assert_eq!(identity.groups, vec!["admin".to_string()]);
        assert_eq!(identity.team_count, 1);
        assert_eq!(identity.active_team, Some(json!({"team_id": "team-root"})));
    }

    fn token(
        id: &str,
        account: &str,
        kind: TokenEntryType,
        delta: i64,
        meta: Value,
    ) -> TokenMutationRequest {
        TokenMutationRequest {
            request_id: Some(id.to_string()),
            account_scope: AccountScope::User,
            account_id: account.to_string(),
            entry_type: kind,
            delta,
            meta,
        }
    }

    fn transfer(id: &str, from: &str, to: &str, tokens: i64) -> TokenTransferRequest {
        TokenTransferRequest {
            request_id: Some(id.to_string()),
            from_scope: AccountScope::User,
            from_account_id: from.to_string(),
            to_scope: AccountScope::User,
            to_account_id: to.to_string(),
            tokens,
            meta: json!({"from_user": from, "to_user": to}),
        }
    }

    fn ledger_error(err: anyhow::Error) -> LedgerError {
        err.downcast::<LedgerError>()
            .expect("expected a LedgerError")
    }

    fn user(id: &str) -> AccountRef {
        AccountRef::new(AccountScope::User, id)
    }

    /// IDPAY-G01: a caller pre-claims the id of a later job debit with a
    /// 1-token debit. The real debit must be refused, not deduplicated into
    /// the attacker's entry.
    #[test]
    fn reused_request_id_for_a_different_amount_is_a_conflict() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("topup", "alice", TokenEntryType::Topup, 100, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "billing",
                token(
                    "job-debit:job-1:user",
                    "alice",
                    TokenEntryType::Debit,
                    -1,
                    json!({}),
                ),
            )
            .unwrap();
        let height = runtime.status().height;

        let err = runtime
            .submit_token(
                "billing",
                token(
                    "job-debit:job-1:user",
                    "alice",
                    TokenEntryType::Debit,
                    -90,
                    json!({"job_id": "job-1"}),
                ),
            )
            .unwrap_err();
        assert_eq!(
            ledger_error(err),
            LedgerError::RequestIdConflict {
                request_id: "job-debit:job-1:user".to_string()
            }
        );
        assert_eq!(
            runtime.status().height,
            height,
            "a conflict must not seal a block"
        );
        assert_eq!(runtime.account_snapshot(&user("alice")).balance, 99);
    }

    /// IDPAY-G01: the refund clawback id must not be satisfiable by a debit
    /// of free tokens, nor by any entry on another account.
    #[test]
    fn reused_request_id_across_entry_types_or_accounts_is_a_conflict() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("grant", "alice", TokenEntryType::Grant, 50, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "billing",
                token(
                    "cardstream-refund-debit:r1",
                    "alice",
                    TokenEntryType::Debit,
                    -10,
                    json!({}),
                ),
            )
            .unwrap();
        let clawback = runtime.submit_token(
            "billing",
            token(
                "cardstream-refund-debit:r1",
                "alice",
                TokenEntryType::Cashout,
                -10,
                json!({"require_full_amount": true}),
            ),
        );
        assert!(matches!(
            ledger_error(clawback.unwrap_err()),
            LedgerError::RequestIdConflict { .. }
        ));
        let other_account = runtime.submit_token(
            "billing",
            token(
                "cardstream-refund-debit:r1",
                "bob",
                TokenEntryType::Debit,
                -10,
                json!({}),
            ),
        );
        assert!(matches!(
            ledger_error(other_account.unwrap_err()),
            LedgerError::RequestIdConflict { .. }
        ));
        let other_kind = runtime.submit_payment(
            "billing",
            PaymentCaptureRequest {
                request_id: Some("cardstream-refund-debit:r1".to_string()),
                user_id: "alice".to_string(),
                tokens: 10,
                amount_minor: None,
                currency: None,
                provider: None,
                payment_id: None,
                checkout_flow: None,
                meta: json!({}),
            },
        );
        assert!(matches!(
            ledger_error(other_kind.unwrap_err()),
            LedgerError::RequestIdConflict { .. }
        ));
    }

    /// A genuine retry still replays the original outcome, even when a
    /// free-form note differs, and conflicts are detected after a restart
    /// because fingerprints are rebuilt from the sealed events.
    #[test]
    fn identical_retry_is_a_duplicate_and_conflicts_survive_reload() {
        let settings = temp_settings();
        let mut runtime = ChainRuntime::load(settings.clone()).unwrap();
        runtime
            .submit_token(
                "refiner",
                token("topup", "alice", TokenEntryType::Topup, 40, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "refiner",
                token(
                    "job-debit:j:user",
                    "alice",
                    TokenEntryType::Debit,
                    -15,
                    json!({"job_id": "j", "note": "first"}),
                ),
            )
            .unwrap();
        let retry = runtime
            .submit_token(
                "refiner",
                token(
                    "job-debit:j:user",
                    "alice",
                    TokenEntryType::Debit,
                    -15,
                    json!({"job_id": "j", "note": "retry"}),
                ),
            )
            .unwrap();
        assert!(retry.duplicate);
        assert_eq!(retry.entry.unwrap().delta, -15);
        drop(runtime);

        let mut restored = ChainRuntime::load(settings).unwrap();
        let conflict = restored.submit_token(
            "refiner",
            token(
                "job-debit:j:user",
                "alice",
                TokenEntryType::Debit,
                -1,
                json!({"job_id": "j"}),
            ),
        );
        assert!(matches!(
            ledger_error(conflict.unwrap_err()),
            LedgerError::RequestIdConflict { .. }
        ));
        // The same id under a different actor is a different namespace.
        let other_actor = restored
            .submit_token(
                "billing",
                token(
                    "job-debit:j:user",
                    "alice",
                    TokenEntryType::Debit,
                    -1,
                    json!({}),
                ),
            )
            .unwrap();
        assert!(!other_actor.duplicate);
        assert_eq!(restored.account_snapshot(&user("alice")).balance, 24);
    }

    /// IDPAY-G04: the legacy two-leg transfer reused one request id for both
    /// legs, so the credit was swallowed as a duplicate. It is now refused,
    /// which lets the caller roll back instead of reporting success.
    #[test]
    fn legacy_transfer_credit_with_the_debit_id_is_refused_not_swallowed() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("topup", "alice", TokenEntryType::Topup, 30, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "billing",
                token(
                    "billing-transfer:1",
                    "alice",
                    TokenEntryType::TransferOut,
                    -20,
                    json!({}),
                ),
            )
            .unwrap();
        let credit = runtime.submit_token(
            "billing",
            token(
                "billing-transfer:1",
                "bob",
                TokenEntryType::TransferIn,
                20,
                json!({"paid_tokens": 20}),
            ),
        );
        assert!(matches!(
            ledger_error(credit.unwrap_err()),
            LedgerError::RequestIdConflict { .. }
        ));
    }

    /// IDPAY-G04: an atomic transfer debits and credits in one block, keeps
    /// the paid/free composition and conserves the total supply.
    #[test]
    fn atomic_transfer_moves_both_legs_in_one_block() {
        let settings = temp_settings();
        let mut runtime = ChainRuntime::load(settings.clone()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("topup", "alice", TokenEntryType::Topup, 100, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "billing",
                token("grant", "alice", TokenEntryType::Grant, 30, json!({})),
            )
            .unwrap();
        let height = runtime.status().height;

        let result = runtime
            .submit_transfer("billing", transfer("transfer:alice:t1", "alice", "bob", 90))
            .unwrap();
        assert!(!result.duplicate);
        assert_eq!(
            runtime.status().height,
            height + 1,
            "both legs share one block"
        );
        let sent = result.entry.unwrap();
        let received = result.counterparty_entry.unwrap();
        assert_eq!(sent.entry_type, "transfer_out");
        assert_eq!(sent.delta, -90);
        assert_eq!(sent.meta["free_used"], 30);
        assert_eq!(sent.meta["paid_used"], 60);
        assert_eq!(received.entry_type, "transfer_in");
        assert_eq!(received.delta, 90);
        assert_eq!(received.account_id, "bob");
        assert_eq!(sent.tx_id, received.tx_id);
        assert_eq!(result.counterparty_snapshot.unwrap().balance, 90);

        let alice = runtime.account_snapshot(&user("alice"));
        let bob = runtime.account_snapshot(&user("bob"));
        assert_eq!(
            (alice.balance, alice.paid_balance, alice.free_balance),
            (40, 40, 0)
        );
        assert_eq!(
            (bob.balance, bob.paid_balance, bob.free_balance),
            (90, 60, 30)
        );

        let retry = runtime
            .submit_transfer("billing", transfer("transfer:alice:t1", "alice", "bob", 90))
            .unwrap();
        assert!(retry.duplicate);
        assert_eq!(retry.entry.unwrap().delta, -90);
        assert_eq!(retry.counterparty_entry.unwrap().delta, 90);
        assert_eq!(runtime.account_snapshot(&user("bob")).balance, 90);

        let conflict = runtime.submit_transfer(
            "billing",
            transfer("transfer:alice:t1", "alice", "carol", 90),
        );
        assert!(matches!(
            ledger_error(conflict.unwrap_err()),
            LedgerError::RequestIdConflict { .. }
        ));
        drop(runtime);

        let restored = ChainRuntime::load(settings).unwrap();
        assert_eq!(restored.account_snapshot(&user("alice")).balance, 40);
        assert_eq!(restored.account_snapshot(&user("bob")).balance, 90);
        assert_eq!(
            restored.account_ledger(&user("bob"), 10)[0].entry_type,
            "transfer_in"
        );
    }

    /// A transfer that exceeds the available (unreserved) balance writes
    /// nothing at all: no partial debit, no shortfall entry.
    #[test]
    fn atomic_transfer_is_all_or_nothing_and_respects_reservations() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("topup", "alice", TokenEntryType::Topup, 50, json!({})),
            )
            .unwrap();
        runtime
            .submit_token(
                "billing",
                token(
                    "hold",
                    "alice",
                    TokenEntryType::Reserve,
                    0,
                    json!({"reservation_id": "job", "reserved": 20}),
                ),
            )
            .unwrap();
        let height = runtime.status().height;

        let err = runtime
            .submit_transfer(
                "billing",
                transfer("transfer:alice:big", "alice", "bob", 31),
            )
            .unwrap_err();
        assert_eq!(
            ledger_error(err),
            LedgerError::InsufficientTokens {
                requested: 31,
                available: 30
            }
        );
        assert_eq!(runtime.status().height, height);
        assert_eq!(runtime.account_snapshot(&user("alice")).balance, 50);
        assert_eq!(runtime.account_snapshot(&user("bob")).balance, 0);
        assert!(runtime.account_ledger(&user("bob"), 10).is_empty());

        // The refused id was not consumed, so a corrected retry can succeed.
        let ok = runtime
            .submit_transfer("billing", transfer("transfer:alice:ok", "alice", "bob", 30))
            .unwrap();
        assert_eq!(ok.counterparty_entry.unwrap().delta, 30);
    }

    #[test]
    fn atomic_transfer_rejects_bad_requests() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("topup", "alice", TokenEntryType::Topup, 50, json!({})),
            )
            .unwrap();
        assert!(
            runtime
                .submit_transfer("billing", transfer("t-self", "alice", "alice", 5))
                .is_err()
        );
        assert!(
            runtime
                .submit_transfer("billing", transfer("t-zero", "alice", "bob", 0))
                .is_err()
        );
        let mut no_id = transfer("x", "alice", "bob", 5);
        no_id.request_id = Some("  ".to_string());
        assert!(runtime.submit_transfer("billing", no_id).is_err());
        assert_eq!(runtime.account_snapshot(&user("alice")).balance, 50);
    }

    fn agent_action(request_id: &str, outcome: &str) -> AgentActionRequest {
        AgentActionRequest {
            request_id: Some(request_id.to_string()),
            principal: "service_account:svc-conductor-agent".to_string(),
            act_chain: vec!["gail-mcp-hub".to_string()],
            server: "refiner".to_string(),
            tool: "solver_job_submit".to_string(),
            args_digest: format!("sha256:{}", "a".repeat(64)),
            risk: "R1".to_string(),
            approval_id: Some("appr-1".to_string()),
            outcome: outcome.to_string(),
            result_digest: None,
            ts: Some("2026-12-11T12:00:00Z".to_string()),
        }
    }

    #[test]
    fn agent_actions_are_sealed_replayed_and_change_no_account() {
        let settings = temp_settings();
        let mut runtime = ChainRuntime::load(settings.clone()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("grant-1", "alice", TokenEntryType::Grant, 10, json!({})),
            )
            .unwrap();
        let before = compute_state_hash(&runtime.projection.accounts).unwrap();
        let sealed = runtime
            .submit_agent_action("audit-sink", agent_action("act-1", "dispatched"))
            .unwrap();
        assert!(!sealed.duplicate);
        assert!(sealed.entry.is_none() && sealed.snapshot.is_none());
        assert_eq!(
            compute_state_hash(&runtime.projection.accounts).unwrap(),
            before
        );

        // An identical retry is a duplicate; the same id for another fact
        // is a conflict.
        let retry = runtime
            .submit_agent_action("audit-sink", agent_action("act-1", "dispatched"))
            .unwrap();
        assert!(retry.duplicate);
        let conflict = runtime
            .submit_agent_action("audit-sink", agent_action("act-1", "succeeded"))
            .unwrap_err();
        assert_eq!(
            ledger_error(conflict),
            LedgerError::RequestIdConflict {
                request_id: "act-1".to_string()
            }
        );
        assert_eq!(runtime.blocks.len(), 3);

        // The chain still loads, verifies and keeps idempotency on replay.
        drop(runtime);
        let mut reloaded = ChainRuntime::load(settings).unwrap();
        assert_eq!(reloaded.blocks.len(), 3);
        assert!(
            reloaded
                .submit_agent_action("audit-sink", agent_action("act-1", "dispatched"))
                .unwrap()
                .duplicate
        );
        assert_eq!(
            reloaded
                .account_snapshot(&AccountRef::new(AccountScope::User, "alice"))
                .balance,
            10
        );
    }

    #[test]
    fn agent_actions_carry_digests_and_identifiers_only() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        type Mutation = Box<dyn Fn(&mut AgentActionRequest)>;
        let cases: Vec<(&str, Mutation)> = vec![
            ("no request id", Box::new(|r| r.request_id = None)),
            (
                "blank request id",
                Box::new(|r| r.request_id = Some(" ".into())),
            ),
            ("blank principal", Box::new(|r| r.principal = String::new())),
            ("control chars", Box::new(|r| r.principal = "a\nb".into())),
            ("server spaces", Box::new(|r| r.server = "ref iner".into())),
            ("tool payload", Box::new(|r| r.tool = "x {\"a\":1}".into())),
            (
                "bare hex digest",
                Box::new(|r| r.args_digest = "a".repeat(64)),
            ),
            (
                "short digest",
                Box::new(|r| r.args_digest = "sha256:abc".into()),
            ),
            (
                "upper digest",
                Box::new(|r| r.args_digest = format!("sha256:{}", "A".repeat(64))),
            ),
            (
                "plain result",
                Box::new(|r| r.result_digest = Some("ok".into())),
            ),
            ("risk", Box::new(|r| r.risk = "R9".into())),
            ("outcome", Box::new(|r| r.outcome = "maybe".into())),
            ("ts", Box::new(|r| r.ts = Some("yesterday".into()))),
            (
                "long chain",
                Box::new(|r| r.act_chain = vec!["hub".into(); 9]),
            ),
        ];
        for (label, mutate) in cases {
            let mut request = agent_action(&format!("bad-{label}"), "dispatched");
            mutate(&mut request);
            assert!(
                runtime.submit_agent_action("audit-sink", request).is_err(),
                "accepted: {label}"
            );
        }
        assert_eq!(runtime.blocks.len(), 1, "nothing was sealed");

        // Values are trimmed and the risk and outcome normalised.
        let mut request = agent_action(" ok-1 ", " Dispatched ");
        request.risk = "r2".to_string();
        request.result_digest = Some(format!("sha256:{}", "0".repeat(64)));
        runtime.submit_agent_action("audit-sink", request).unwrap();
        let ChainEvent::AgentAction(stored) = &runtime.blocks[1].transactions[0].event else {
            panic!("not an agent action");
        };
        assert_eq!(stored.request_id.as_deref(), Some("ok-1"));
        assert_eq!(stored.risk, "R2");
        assert_eq!(stored.outcome, "dispatched");
    }

    #[test]
    fn events_are_filtered_by_type_actor_and_time_and_paged_by_block() {
        let mut runtime = ChainRuntime::load(temp_settings()).unwrap();
        runtime
            .submit_token(
                "billing",
                token("grant-1", "alice", TokenEntryType::Grant, 10, json!({})),
            )
            .unwrap();
        for id in ["a-1", "a-2", "a-3"] {
            runtime
                .submit_agent_action("audit-sink", agent_action(id, "dispatched"))
                .unwrap();
        }

        let all = runtime.query_events(&EventQuery::default()).unwrap();
        assert_eq!(
            all.events
                .iter()
                .map(|record| record.event_type.as_str())
                .collect::<Vec<_>>(),
            vec![
                "genesis",
                "token_mutation",
                "agent_action",
                "agent_action",
                "agent_action"
            ]
        );
        assert_eq!(all.next_after_block, None);

        let actions = runtime
            .query_events(&EventQuery {
                event_type: Some("Agent_Action".to_string()),
                actor: Some("audit-sink".to_string()),
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(actions.events.len(), 3);
        let billing = runtime
            .query_events(&EventQuery {
                actor: Some("billing".to_string()),
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(billing.events.len(), 1);
        assert_eq!(billing.events[0].event_type, "token_mutation");

        // Paging: two at a time, resuming after the last block returned.
        let first = runtime
            .query_events(&EventQuery {
                event_type: Some("agent_action".to_string()),
                limit: Some(2),
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(first.events.len(), 2);
        let cursor = first.next_after_block.expect("more pages");
        let second = runtime
            .query_events(&EventQuery {
                event_type: Some("agent_action".to_string()),
                after_block: Some(cursor),
                limit: Some(2),
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(second.events.len(), 1);
        assert_eq!(second.next_after_block, None);
        assert_eq!(
            second.events[0].request_id.as_deref(),
            Some("a-3"),
            "no event skipped or repeated"
        );

        // since: everything was written just now.
        let future = runtime
            .query_events(&EventQuery {
                since: Some("2999-01-01T00:00:00Z".to_string()),
                ..EventQuery::default()
            })
            .unwrap();
        assert!(future.events.is_empty());
        let past = runtime
            .query_events(&EventQuery {
                since: Some("2000-01-01T00:00:00+00:00".to_string()),
                ..EventQuery::default()
            })
            .unwrap();
        assert_eq!(past.events.len(), 5);

        for bad in [
            EventQuery {
                event_type: Some("agent".to_string()),
                ..EventQuery::default()
            },
            EventQuery {
                since: Some("yesterday".to_string()),
                ..EventQuery::default()
            },
        ] {
            assert!(runtime.query_events(&bad).is_err());
        }
    }
}
