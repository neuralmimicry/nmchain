use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt::{Display, Formatter};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountScope {
    User,
    Team,
    System,
}

impl Display for AccountScope {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User => write!(f, "user"),
            Self::Team => write!(f, "team"),
            Self::System => write!(f, "system"),
        }
    }
}

impl FromStr for AccountScope {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "user" | "users" | "personal" => Ok(Self::User),
            "team" | "teams" => Ok(Self::Team),
            "system" | "service" => Ok(Self::System),
            other => Err(format!("unsupported account scope '{other}'")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct AccountRef {
    pub scope: AccountScope,
    pub id: String,
}

impl AccountRef {
    pub fn new(scope: AccountScope, id: impl Into<String>) -> Self {
        Self {
            scope,
            id: id.into(),
        }
    }

    pub fn key(&self) -> String {
        format!("{}:{}", self.scope, self.id)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenEntryType {
    Topup,
    Grant,
    Refund,
    TransferIn,
    TransferOut,
    Cashout,
    Debit,
    Reserve,
    Release,
    Sync,
    Adjust,
}

impl Display for TokenEntryType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Topup => write!(f, "topup"),
            Self::Grant => write!(f, "grant"),
            Self::Refund => write!(f, "refund"),
            Self::TransferIn => write!(f, "transfer_in"),
            Self::TransferOut => write!(f, "transfer_out"),
            Self::Cashout => write!(f, "cashout"),
            Self::Debit => write!(f, "debit"),
            Self::Reserve => write!(f, "reserve"),
            Self::Release => write!(f, "release"),
            Self::Sync => write!(f, "sync"),
            Self::Adjust => write!(f, "adjust"),
        }
    }
}

impl FromStr for TokenEntryType {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "topup" => Ok(Self::Topup),
            "grant" => Ok(Self::Grant),
            "refund" => Ok(Self::Refund),
            "transfer_in" => Ok(Self::TransferIn),
            "transfer_out" => Ok(Self::TransferOut),
            "cashout" => Ok(Self::Cashout),
            "debit" => Ok(Self::Debit),
            "reserve" => Ok(Self::Reserve),
            "release" => Ok(Self::Release),
            "sync" => Ok(Self::Sync),
            "adjust" => Ok(Self::Adjust),
            other => Err(format!("unsupported token entry type '{other}'")),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IdentityState {
    pub role: Option<String>,
    pub groups: Vec<String>,
    pub active_team: Option<Value>,
    pub team_count: u64,
    pub pending_invitation_count: u64,
    pub email: Option<String>,
    pub provider: Option<String>,
    pub subject: Option<String>,
    pub last_login_at: Option<String>,
    pub last_login_system: Option<String>,
    pub login_count: u64,
    pub updated_at: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountState {
    pub scope: AccountScope,
    pub account_id: String,
    pub balance: i64,
    pub paid_balance: i64,
    pub free_balance: i64,
    pub reserved: i64,
    pub last_topup_tokens: i64,
    pub last_topup_at: Option<String>,
    pub updated_at: Option<String>,
    pub spent_total: i64,
    pub cashout_total: i64,
    pub shortfall_total: i64,
    pub free_grant_total: i64,
    pub reservations: std::collections::BTreeMap<String, i64>,
    pub identity: IdentityState,
}

impl AccountState {
    pub fn new(account: &AccountRef) -> Self {
        Self {
            scope: account.scope,
            account_id: account.id.clone(),
            balance: 0,
            paid_balance: 0,
            free_balance: 0,
            reserved: 0,
            last_topup_tokens: 0,
            last_topup_at: None,
            updated_at: None,
            spent_total: 0,
            cashout_total: 0,
            shortfall_total: 0,
            free_grant_total: 0,
            reservations: std::collections::BTreeMap::new(),
            identity: IdentityState::default(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountSnapshot {
    pub scope: AccountScope,
    pub account_id: String,
    pub balance: i64,
    pub tokens: i64,
    pub paid_balance: i64,
    pub free_balance: i64,
    pub reserved: i64,
    pub available: i64,
    pub in_use: i64,
    pub last_topup_tokens: i64,
    pub capacity: i64,
    pub display_capacity: i64,
    pub low_threshold: i64,
    pub status: String,
    pub last_topup_at: Option<String>,
    pub updated_at: Option<String>,
    pub spent_total: i64,
    pub cashout_total: i64,
    pub shortfall_total: i64,
    pub free_grant_total: i64,
    pub identity: Option<IdentityState>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub tx_id: String,
    pub request_id: Option<String>,
    pub block_index: u64,
    pub block_hash: String,
    pub ts: String,
    pub account_scope: AccountScope,
    pub account_id: String,
    #[serde(rename = "type")]
    pub entry_type: String,
    pub delta: i64,
    pub balance_after: i64,
    pub paid_after: i64,
    pub free_after: i64,
    pub reserved_after: i64,
    pub shortfall: i64,
    pub actor_app: String,
    pub meta: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TxEnvelope {
    pub tx_id: String,
    pub request_id: Option<String>,
    pub ts: String,
    pub actor_app: String,
    pub event: ChainEvent,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ChainEvent {
    Genesis(GenesisEvent),
    IdentityUpsert(IdentityUpsertRequest),
    LoginObserved(LoginObservedRequest),
    PaymentCaptured(PaymentCaptureRequest),
    TokenMutation(TokenMutationRequest),
    /// Both legs of a user-to-user (or account-to-account) transfer, sealed in
    /// one transaction so the debit and the credit commit or fail together.
    ///
    /// A chain that contains this event cannot be replayed by an nmchain
    /// build older than the one that introduced `atomic_transfer_v1`.
    TokenTransfer(TokenTransferRequest),
    /// One audited step of an agent action through the estate MCP hub
    /// (ExecPlan estate-mcp-agentic-interfaces, D-008): an R1+ tool call, an
    /// approval request, decision or consumption. Digests only: no
    /// arguments, results or secrets. It changes no account.
    ///
    /// Written only when `NMCHAIN_AGENT_ACTION_WRITERS` names the writer. A
    /// chain that contains this event cannot be replayed by an nmchain build
    /// older than the one that introduced `agent_action_v1`.
    AgentAction(AgentActionRequest),
}

impl ChainEvent {
    /// Every event type, as stored in the `event` tag and accepted by
    /// `GET /api/events?type=`.
    pub const TYPES: [&'static str; 7] = [
        "genesis",
        "identity_upsert",
        "login_observed",
        "payment_captured",
        "token_mutation",
        "token_transfer",
        "agent_action",
    ];

    /// The event's `event` tag.
    pub fn event_type(&self) -> &'static str {
        match self {
            Self::Genesis(_) => "genesis",
            Self::IdentityUpsert(_) => "identity_upsert",
            Self::LoginObserved(_) => "login_observed",
            Self::PaymentCaptured(_) => "payment_captured",
            Self::TokenMutation(_) => "token_mutation",
            Self::TokenTransfer(_) => "token_transfer",
            Self::AgentAction(_) => "agent_action",
        }
    }
}

/// An audited agent action (see [`ChainEvent::AgentAction`]).
///
/// The HTTP endpoint refuses any field not listed here, so a payload or a
/// secret cannot ride along; stored events are read leniently so a later
/// build may add fields without breaking replay here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentActionRequest {
    /// Required: the hub's idempotency key (its outbox retries it).
    pub request_id: Option<String>,
    /// The caller the action was made for, e.g. `user:alice` or
    /// `service_account:svc-conductor-agent`.
    pub principal: String,
    /// The delegation chain, outermost first (e.g. `["gail-mcp-hub"]`).
    #[serde(default)]
    pub act_chain: Vec<String>,
    /// Downstream MCP server, e.g. `refiner`.
    pub server: String,
    /// Tool name, e.g. `solver_job_submit`.
    pub tool: String,
    /// `sha256:<64 lowercase hex>` of the canonical arguments.
    pub args_digest: String,
    /// Risk class: `R0`..`R5` or `RP`.
    pub risk: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    /// What happened at this step; see `AGENT_ACTION_OUTCOMES`.
    pub outcome: String,
    /// `sha256:<64 lowercase hex>` of the result, when there is one.
    #[serde(default)]
    pub result_digest: Option<String>,
    /// When the hub observed the step (RFC 3339). The transaction also
    /// carries nmchain's own time.
    #[serde(default)]
    pub ts: Option<String>,
}

/// The fields `POST /api/events/agent_action` accepts.
pub const AGENT_ACTION_FIELDS: [&str; 11] = [
    "request_id",
    "principal",
    "act_chain",
    "server",
    "tool",
    "args_digest",
    "risk",
    "approval_id",
    "outcome",
    "result_digest",
    "ts",
];

/// Risk classes (ExecPlan section 5.3).
pub const AGENT_ACTION_RISKS: [&str; 7] = ["R0", "R1", "R2", "R3", "R4", "R5", "RP"];

/// Steps of an audited agent action (ExecPlan section 6.5).
pub const AGENT_ACTION_OUTCOMES: [&str; 10] = [
    "approval_requested",
    "approval_granted",
    "approval_denied",
    "approval_expired",
    "approval_consumed",
    "dispatched",
    "succeeded",
    "failed",
    "refused",
    "reconciliation_required",
];

/// One transaction returned by `GET /api/events`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventRecord {
    pub block_index: u64,
    pub block_hash: String,
    pub tx_id: String,
    pub request_id: Option<String>,
    pub ts: String,
    pub actor_app: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub event: ChainEvent,
}

/// Filters for `GET /api/events`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct EventQuery {
    /// One of [`ChainEvent::TYPES`].
    #[serde(rename = "type")]
    pub event_type: Option<String>,
    /// Exact `actor_app`, e.g. `billing` or `user:svc-gail-mcp-hub`.
    pub actor: Option<String>,
    /// RFC 3339; only transactions at or after this time.
    pub since: Option<String>,
    /// Cursor: only blocks after this index (use `next_after_block`).
    pub after_block: Option<u64>,
    pub limit: Option<usize>,
}

/// A page of [`EventRecord`]s, oldest first.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventPage {
    pub events: Vec<EventRecord>,
    /// Set when more blocks may match: pass it back as `after_block`.
    pub next_after_block: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GenesisEvent {
    pub chain_id: String,
    pub validator_id: String,
    pub validator_public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IdentityUpsertRequest {
    pub request_id: Option<String>,
    pub user_id: String,
    pub role: Option<String>,
    pub email: Option<String>,
    pub provider: Option<String>,
    pub subject: Option<String>,
    #[serde(default)]
    pub meta: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LoginObservedRequest {
    pub request_id: Option<String>,
    pub user_id: String,
    pub system: String,
    pub auth_mode: Option<String>,
    pub session_id: Option<String>,
    pub remote_addr: Option<String>,
    #[serde(default)]
    pub meta: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaymentCaptureRequest {
    pub request_id: Option<String>,
    pub user_id: String,
    pub tokens: i64,
    pub amount_minor: Option<i64>,
    pub currency: Option<String>,
    pub provider: Option<String>,
    pub payment_id: Option<String>,
    pub checkout_flow: Option<String>,
    #[serde(default)]
    pub meta: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenMutationRequest {
    pub request_id: Option<String>,
    pub account_scope: AccountScope,
    pub account_id: String,
    pub entry_type: TokenEntryType,
    pub delta: i64,
    #[serde(default)]
    pub meta: Value,
}

/// Moves `tokens` from one account to another in a single ledger transaction.
///
/// The sender must hold at least `tokens` available (balance minus
/// reservations); otherwise the request is refused and nothing is written.
/// Free tokens are spent first, and the recipient receives the same paid and
/// free composition, so a transfer can never mint or destroy tokens.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TokenTransferRequest {
    /// Required: retries with the same id and the same transfer are
    /// idempotent; the same id with a different transfer is a conflict.
    pub request_id: Option<String>,
    #[serde(default = "default_user_scope")]
    pub from_scope: AccountScope,
    pub from_account_id: String,
    #[serde(default = "default_user_scope")]
    pub to_scope: AccountScope,
    pub to_account_id: String,
    pub tokens: i64,
    #[serde(default)]
    pub meta: Value,
}

fn default_user_scope() -> AccountScope {
    AccountScope::User
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Block {
    pub index: u64,
    pub chain_id: String,
    pub ts: String,
    pub previous_hash: String,
    pub transactions_hash: String,
    pub state_hash: String,
    pub validator_id: String,
    pub validator_public_key: String,
    pub signature_hex: String,
    pub hash: String,
    pub transactions: Vec<TxEnvelope>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainStatus {
    pub chain_id: String,
    pub height: u64,
    pub head_hash: String,
    pub validator_id: String,
    pub validator_public_key: String,
    pub account_count: usize,
    pub auth_mode: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SubmitResult {
    /// True when the request id was already processed for this caller with
    /// the same operation; `entry` then carries the original outcome.
    pub duplicate: bool,
    pub tx_id: Option<String>,
    pub block_index: u64,
    pub chain_height: u64,
    pub head_hash: String,
    pub snapshot: Option<AccountSnapshot>,
    pub entry: Option<LedgerEntry>,
    /// The recipient side of a [`TokenTransferRequest`]; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_snapshot: Option<AccountSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counterparty_entry: Option<LedgerEntry>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct ListQuery {
    pub limit: Option<usize>,
}

pub fn now_rfc3339() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}
