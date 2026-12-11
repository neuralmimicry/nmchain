use crate::chain::{ChainRuntime, LedgerError};
use crate::config::Settings;
use crate::model::{
    AGENT_ACTION_FIELDS, AccountRef, AccountScope, AgentActionRequest, EventQuery,
    IdentityUpsertRequest, ListQuery, LoginObservedRequest, PaymentCaptureRequest, SubmitResult,
    TokenMutationRequest, TokenTransferRequest,
};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::RwLock as AsyncRwLock;

/// Shared state for the HTTP API.
///
/// Authentication has two sources, checked in this order:
/// 1. `tokens`: static app tokens (`NMCHAIN_APP_TOKENS`). These are the
///    platform's own services and may read and write.
/// 2. `auth_session_url`: a Customers `/api/session` endpoint. A token it
///    vouches for is only as strong as the `nmchain` service-access claim
///    Customers resolves for it; see [`Principal::from_session`].
#[derive(Clone)]
pub struct ApiState {
    pub runtime: Arc<RwLock<ChainRuntime>>,
    pub tokens: Arc<HashMap<String, String>>,
    pub auth_session_url: Option<String>,
    pub auth_client: reqwest::Client,
    pub auth_cache_ttl_ms: u64,
    pub auth_cache: Arc<AsyncRwLock<HashMap<String, AuthCacheEntry>>>,
    /// `NMCHAIN_INSECURE_ALLOW_UNAUTHENTICATED`: with no credential source,
    /// serve as the `development` actor instead of failing closed.
    pub allow_unauthenticated: bool,
    /// `NMCHAIN_AGENT_ACTION_WRITERS`; empty keeps `agent_action` off.
    pub agent_action_writers: Arc<Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct AuthCacheEntry {
    principal: Option<Principal>,
    expires_at: Instant,
}

/// What an endpoint needs from its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// Chain status, blocks, account snapshots and ledgers.
    Read,
    /// Any `/api/events/*` submission.
    Write,
}

/// A resolved caller and the operations it may perform.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// Recorded as `actor_app` on every transaction and used to namespace
    /// request ids, so it must stay stable for a given caller.
    pub actor: String,
    pub can_read: bool,
    pub can_write: bool,
}

impl Principal {
    fn allows(&self, access: Access) -> bool {
        match access {
            Access::Read => self.can_read,
            Access::Write => self.can_write,
        }
    }

    /// Maps a Customers session to nmchain permissions (IDPAY-G02).
    ///
    /// Being signed in is not enough. The identity needs an explicit
    /// `service_access.nmchain` claim:
    /// - `use` or `control` may read;
    /// - writing additionally needs `control`, a service account, and the
    ///   explicit internal-service claim (`internal_service: true`), because
    ///   writes mint and move money. Human accounts can never write.
    ///
    /// Customers releases that predate the `internal_service` field omit it;
    /// only then is `control` on a service account accepted without it, so
    /// a rolling upgrade does not cut off existing service writers. Once
    /// Customers sends the field, `false` is enforced.
    ///
    /// The actor keeps the historical `user:<name>` form so request-id
    /// namespaces, and therefore idempotency, survive the upgrade.
    fn from_session(payload: &SessionResponse) -> Option<Self> {
        if !payload.authenticated {
            return None;
        }
        let user = payload
            .user
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())?;
        let is_service_account = payload
            .identity_type
            .as_deref()
            .map(|value| value.trim().eq_ignore_ascii_case("service_account"))
            .unwrap_or(false);
        let level = payload
            .service_access
            .as_ref()
            .and_then(|value| value.get("nmchain"))
            .and_then(|value| value.get("access_level"))
            .and_then(Value::as_str)
            .map(|value| value.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let can_read = matches!(level.as_str(), "use" | "control");
        let internal_claim_ok = match payload.internal_service.as_ref() {
            None | Some(Value::Null) => true,
            Some(value) => value.as_bool() == Some(true),
        };
        let can_write = level == "control" && is_service_account && internal_claim_ok;
        Some(Self {
            actor: format!("user:{user}"),
            can_read,
            can_write,
        })
    }
}

#[derive(Debug, Deserialize)]
struct SessionResponse {
    authenticated: bool,
    user: Option<String>,
    #[serde(default)]
    identity_type: Option<String>,
    #[serde(default)]
    service_access: Option<Value>,
    #[serde(default)]
    internal_service: Option<Value>,
}

impl ApiState {
    /// State for `runtime` with the auth settings from `settings`.
    pub fn new(runtime: ChainRuntime, settings: &Settings, auth_client: reqwest::Client) -> Self {
        Self {
            runtime: Arc::new(RwLock::new(runtime)),
            tokens: Arc::new(settings.app_tokens.clone()),
            auth_session_url: settings.auth_session_url.clone(),
            auth_client,
            auth_cache_ttl_ms: settings.auth_cache_ttl_ms,
            auth_cache: Arc::new(AsyncRwLock::new(HashMap::new())),
            allow_unauthenticated: settings.insecure_allow_unauthenticated,
            agent_action_writers: Arc::new(settings.agent_action_writers.clone()),
        }
    }

    fn agent_actions_enabled(&self) -> bool {
        !self.agent_action_writers.is_empty()
    }

    fn auth_enabled(&self) -> bool {
        !self.tokens.is_empty()
            || self
                .auth_session_url
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .is_some()
    }

    fn negative_cache_ttl_ms(&self) -> u64 {
        self.auth_cache_ttl_ms.min(2_000).max(250)
    }

    /// Matches a static app token without an early exit or a byte-wise
    /// comparison, so response timing does not reveal how much of a token
    /// was right. Digests are compared to equalise lengths.
    fn match_static_token(&self, token: &str) -> Option<String> {
        let presented = Sha256::digest(token.as_bytes());
        let mut matched = None;
        for (app, candidate) in self.tokens.iter() {
            let expected = Sha256::digest(candidate.as_bytes());
            let diff = presented
                .iter()
                .zip(expected.iter())
                .fold(0u8, |acc, (left, right)| acc | (left ^ right));
            if diff == 0 && matched.is_none() {
                matched = Some(app.clone());
            }
        }
        matched
    }

    async fn cached_principal(&self, token: &str) -> Option<Option<Principal>> {
        let now = Instant::now();
        {
            let cache = self.auth_cache.read().await;
            if let Some(entry) = cache.get(token)
                && entry.expires_at > now
            {
                return Some(entry.principal.clone());
            }
        }
        let mut cache = self.auth_cache.write().await;
        if let Some(entry) = cache.get(token)
            && entry.expires_at > now
        {
            return Some(entry.principal.clone());
        }
        cache.remove(token);
        None
    }

    async fn cache_principal(&self, token: &str, principal: Option<Principal>, ttl_ms: u64) {
        const MAX_CACHE_ENTRIES: usize = 1024;

        let now = Instant::now();
        let mut cache = self.auth_cache.write().await;
        cache.retain(|_, entry| entry.expires_at > now);
        if cache.len() >= MAX_CACHE_ENTRIES {
            cache.clear();
        }
        cache.insert(
            token.to_string(),
            AuthCacheEntry {
                principal,
                expires_at: now + std::time::Duration::from_millis(ttl_ms.max(1)),
            },
        );
    }

    async fn validate_central_session(&self, token: &str) -> Result<Option<Principal>, ()> {
        let Some(session_url) = self
            .auth_session_url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            return Ok(None);
        };

        let response = self
            .auth_client
            .get(session_url)
            .header("Accept", "application/json")
            .bearer_auth(token)
            .send()
            .await
            .map_err(|_| ())?;

        let status = response.status();
        if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            return Ok(None);
        }
        if status.is_server_error() || !status.is_success() {
            return Err(());
        }

        let payload = response.json::<SessionResponse>().await.map_err(|_| ())?;
        Ok(Principal::from_session(&payload))
    }
}

pub fn router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/chain", get(chain_status))
        .route("/api/blocks", get(list_blocks))
        .route("/api/blocks/{index}", get(get_block))
        .route("/api/accounts/{scope}/{account_id}", get(account_snapshot))
        .route(
            "/api/accounts/{scope}/{account_id}/ledger",
            get(account_ledger),
        )
        .route("/api/events/identity", post(submit_identity))
        .route("/api/events/login", post(submit_login))
        .route("/api/events/payment", post(submit_payment))
        .route("/api/events/token", post(submit_token))
        .route("/api/events/transfer", post(submit_transfer))
        .route("/api/events/agent_action", post(submit_agent_action))
        .route("/api/events", get(list_events))
        .with_state(state)
}

async fn health(State(state): State<ApiState>) -> impl IntoResponse {
    let runtime = state.runtime.read().unwrap();
    Json(json!({
        "ok": true,
        "chain": runtime.status(),
        // Clients feature-detect before relying on newer semantics:
        // - request_conflict_v1: a reused request_id for a different
        //   operation returns 409 request_id_conflict (IDPAY-G01);
        // - atomic_transfer_v1: POST /api/events/transfer (IDPAY-G04);
        // - scoped_session_auth_v1: Customers sessions need nmchain claims
        //   and only internal service accounts may write (IDPAY-G02);
        // - fail_closed_auth_v1: without a credential source the API answers
        //   503 auth_not_configured unless the insecure dev flag is set;
        // - events_query_v1: GET /api/events?type&actor&since&after_block;
        // - agent_action_v1: POST /api/events/agent_action is enabled.
        "features": features(&state),
    }))
}

fn features(state: &ApiState) -> Vec<&'static str> {
    let mut features = vec![
        "atomic_cashout_v1",
        "idempotent_entry_v1",
        "request_conflict_v1",
        "atomic_transfer_v1",
        "scoped_session_auth_v1",
        "fail_closed_auth_v1",
        "events_query_v1",
    ];
    if state.agent_actions_enabled() {
        features.push("agent_action_v1");
    }
    features
}

async fn chain_status(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let app = match authorize(&state, &headers, Access::Read).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    let runtime = state.runtime.read().unwrap();
    Json(json!({
        "app": app,
        "chain": runtime.status(),
    }))
    .into_response()
}

async fn list_blocks(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    if let Err(response) = authorize(&state, &headers, Access::Read).await {
        return response;
    }
    let runtime = state.runtime.read().unwrap();
    let limit = query.limit.unwrap_or(20).clamp(1, 200);
    Json(json!({ "blocks": runtime.list_blocks(limit) })).into_response()
}

async fn get_block(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(index): Path<u64>,
) -> Response {
    if let Err(response) = authorize(&state, &headers, Access::Read).await {
        return response;
    }
    let runtime = state.runtime.read().unwrap();
    match runtime.block(index) {
        Some(block) => Json(json!({ "block": block })).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "block_not_found" })),
        )
            .into_response(),
    }
}

async fn account_snapshot(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((scope, account_id)): Path<(String, String)>,
) -> Response {
    if let Err(response) = authorize(&state, &headers, Access::Read).await {
        return response;
    }
    let scope = match scope.parse::<AccountScope>() {
        Ok(scope) => scope,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response();
        }
    };
    let runtime = state.runtime.read().unwrap();
    let account = AccountRef::new(scope, account_id);
    Json(runtime.account_snapshot(&account)).into_response()
}

async fn account_ledger(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((scope, account_id)): Path<(String, String)>,
    Query(query): Query<ListQuery>,
) -> Response {
    if let Err(response) = authorize(&state, &headers, Access::Read).await {
        return response;
    }
    let scope = match scope.parse::<AccountScope>() {
        Ok(scope) => scope,
        Err(err) => {
            return (StatusCode::BAD_REQUEST, Json(json!({ "error": err }))).into_response();
        }
    };
    let runtime = state.runtime.read().unwrap();
    let account = AccountRef::new(scope, account_id);
    let limit = query.limit.unwrap_or(50).clamp(1, 500);
    Json(json!({ "entries": runtime.account_ledger(&account, limit) })).into_response()
}

async fn submit_identity(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<IdentityUpsertRequest>,
) -> Response {
    let app = match authorize(&state, &headers, Access::Write).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    let mut runtime = state.runtime.write().unwrap();
    match runtime.submit_identity(&app, payload) {
        Ok(result) => Json(result).into_response(),
        Err(err) => submit_error_response(err),
    }
}

async fn submit_login(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<LoginObservedRequest>,
) -> Response {
    let app = match authorize(&state, &headers, Access::Write).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    let mut runtime = state.runtime.write().unwrap();
    match runtime.submit_login(&app, payload) {
        Ok(result) => Json(result).into_response(),
        Err(err) => submit_error_response(err),
    }
}

async fn submit_payment(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<PaymentCaptureRequest>,
) -> Response {
    let app = match authorize(&state, &headers, Access::Write).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    let mut runtime = state.runtime.write().unwrap();
    match runtime.submit_payment(&app, payload) {
        Ok(result) => Json(result).into_response(),
        Err(err) => submit_error_response(err),
    }
}

async fn submit_token(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<TokenMutationRequest>,
) -> Response {
    let app = match authorize(&state, &headers, Access::Write).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    let mut runtime = state.runtime.write().unwrap();
    match runtime.submit_token(&app, payload) {
        Ok(result) => Json(result).into_response(),
        Err(err) => submit_error_response(err),
    }
}

async fn submit_transfer(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(payload): Json<TokenTransferRequest>,
) -> Response {
    let app = match authorize(&state, &headers, Access::Write).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    let mut runtime = state.runtime.write().unwrap();
    let result: anyhow::Result<SubmitResult> = runtime.submit_transfer(&app, payload);
    match result {
        Ok(result) => Json(result).into_response(),
        Err(err) => submit_error_response(err),
    }
}

/// `GET /api/events?type&actor&since&after_block&limit`: transactions,
/// oldest first. Needs read access, like `/api/blocks`.
async fn list_events(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<EventQuery>,
) -> Response {
    if let Err(response) = authorize(&state, &headers, Access::Read).await {
        return response;
    }
    let runtime = state.runtime.read().unwrap();
    match runtime.query_events(&query) {
        Ok(page) => Json(page).into_response(),
        Err(err) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response(),
    }
}

/// `POST /api/events/agent_action` (D-008). Off (404) unless
/// `NMCHAIN_AGENT_ACTION_WRITERS` is set, and then only for those actors.
/// The body may carry only the audited fields: no payloads, no `meta`.
async fn submit_agent_action(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !state.agent_actions_enabled() {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "agent_actions_disabled" })),
        )
            .into_response();
    }
    let app = match authorize(&state, &headers, Access::Write).await {
        Ok(app) => app,
        Err(response) => return response,
    };
    if !state.agent_action_writers.contains(&app) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "agent_action_writer_not_allowed" })),
        )
            .into_response();
    }
    let Some(fields) = body.as_object() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "agent action must be a JSON object" })),
        )
            .into_response();
    };
    let unknown: Vec<&str> = fields
        .keys()
        .map(String::as_str)
        .filter(|key| !AGENT_ACTION_FIELDS.contains(key))
        .collect();
    if !unknown.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("unknown agent action fields: {}", unknown.join(", ")),
            })),
        )
            .into_response();
    }
    let payload: AgentActionRequest = match serde_json::from_value(body) {
        Ok(payload) => payload,
        Err(err) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": err.to_string() })),
            )
                .into_response();
        }
    };
    let mut runtime = state.runtime.write().unwrap();
    match runtime.submit_agent_action(&app, payload) {
        Ok(result) => Json(result).into_response(),
        Err(err) => submit_error_response(err),
    }
}

/// Business-rule refusals are `409` with a stable `error` code; anything
/// else is treated as a malformed request, as before.
fn submit_error_response(err: anyhow::Error) -> Response {
    if let Some(ledger_error) = err.downcast_ref::<LedgerError>() {
        let mut body = json!({
            "error": ledger_error.code(),
            "details": ledger_error.to_string(),
        });
        if let LedgerError::InsufficientTokens {
            requested,
            available,
        } = ledger_error
        {
            body["requested"] = json!(requested);
            body["available"] = json!(available);
        }
        return (StatusCode::CONFLICT, Json(body)).into_response();
    }
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": err.to_string() })),
    )
        .into_response()
}

fn insufficient_scope() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": "insufficient_scope" })),
    )
        .into_response()
}

/// Resolves the caller and checks it may perform `access`.
///
/// Returns the actor recorded on the chain. Static app tokens are checked
/// first and locally, so they are never forwarded to Customers.
async fn authorize(
    state: &ApiState,
    headers: &HeaderMap,
    access: Access,
) -> Result<String, Response> {
    if !state.auth_enabled() {
        // Fail closed: an unconfigured ledger is never open by accident.
        if state.allow_unauthenticated {
            return Ok("development".to_string());
        }
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "auth_not_configured" })),
        )
            .into_response());
    }
    let Some(raw_auth) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing_authorization" })),
        )
            .into_response());
    };
    let Some(token) = raw_auth.strip_prefix("Bearer ") else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_authorization" })),
        )
            .into_response());
    };
    let token = token.trim();
    if token.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_authorization" })),
        )
            .into_response());
    }

    if let Some(app) = state.match_static_token(token) {
        // Platform services: full read and write, actor is the app id.
        return Ok(app);
    }

    let principal = match state.cached_principal(token).await {
        Some(cached) => cached,
        None => match state.validate_central_session(token).await {
            Ok(principal) => {
                let ttl_ms = if principal.is_some() {
                    state.auth_cache_ttl_ms
                } else {
                    state.negative_cache_ttl_ms()
                };
                state
                    .cache_principal(token, principal.clone(), ttl_ms)
                    .await;
                principal
            }
            Err(()) => {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": "auth_unavailable" })),
                )
                    .into_response());
            }
        },
    };

    match principal {
        Some(principal) if principal.allows(access) => Ok(principal.actor),
        Some(_) => Err(insufficient_scope()),
        None => Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "invalid_token" })),
        )
            .into_response()),
    }
}
