//! End-to-end checks of the HTTP authorisation boundary (IDPAY-G02) and of
//! the 409 responses for request-id conflicts (IDPAY-G01) and atomic
//! transfers (IDPAY-G04).
//!
//! Each test serves the real router on a loopback port next to a stub of
//! Customers' `/api/session`, so the tests exercise the same JSON contract
//! the deployed services use.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use nmchain::api::{ApiState, router};
use nmchain::chain::ChainRuntime;
use nmchain::config::Settings;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

const APP_TOKEN: &str = "static-billing-token";

#[derive(Clone)]
struct CustomersStub {
    sessions: Arc<HashMap<String, Value>>,
    calls: Arc<AtomicUsize>,
    seen_tokens: Arc<RwLock<Vec<String>>>,
}

async fn stub_session(
    State(stub): State<CustomersStub>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    stub.calls.fetch_add(1, Ordering::SeqCst);
    let token = headers
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default()
        .to_string();
    stub.seen_tokens.write().unwrap().push(token.clone());
    match stub.sessions.get(&token) {
        Some(payload) => (StatusCode::OK, Json(payload.clone())),
        None => (
            StatusCode::OK,
            Json(json!({"authenticated": false, "user": null})),
        ),
    }
}

fn session(user: &str, identity_type: &str, level: Option<&str>, internal: Option<bool>) -> Value {
    let mut payload = json!({
        "authenticated": true,
        "user": user,
        "identity_type": identity_type,
        "service_access": {},
    });
    if let Some(level) = level {
        payload["service_access"]["nmchain"] = json!({
            "service_key": "nmchain",
            "access_level": level,
        });
    }
    if let Some(internal) = internal {
        payload["internal_service"] = json!(internal);
    }
    payload
}

struct Harness {
    base: String,
    client: reqwest::Client,
    customers_calls: Arc<AtomicUsize>,
    customers_seen: Arc<RwLock<Vec<String>>>,
}

impl Harness {
    async fn start() -> Self {
        let sessions: HashMap<String, Value> = [
            // A self-registered customer: signed in, but no nmchain claim.
            ("human-none", session("mallory", "user", None, None)),
            // A platform admin: Customers resolves nmchain:control for humans
            // in the admin group, but humans must never write the ledger.
            (
                "human-admin",
                session("root", "user", Some("control"), None),
            ),
            (
                "svc-observe",
                session("watcher", "service_account", Some("observe"), Some(false)),
            ),
            (
                "svc-use",
                session("reporter", "service_account", Some("use"), Some(false)),
            ),
            (
                "svc-internal",
                session("billing", "service_account", Some("control"), Some(true)),
            ),
            // A delegated manager's service account that was granted control
            // on its group but is not an operator-declared internal service.
            (
                "svc-not-internal",
                session("evil-bot", "service_account", Some("control"), Some(false)),
            ),
            // Customers releases older than the internal_service field.
            (
                "svc-legacy",
                session("customers", "service_account", Some("control"), None),
            ),
        ]
        .into_iter()
        .map(|(token, payload)| (token.to_string(), payload))
        .collect();
        let stub = CustomersStub {
            sessions: Arc::new(sessions),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_tokens: Arc::new(RwLock::new(Vec::new())),
        };
        let customers_calls = stub.calls.clone();
        let customers_seen = stub.seen_tokens.clone();
        let customers = Router::new()
            .route("/api/session", get(stub_session))
            .with_state(stub);
        let customers_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let customers_addr = customers_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(customers_listener, customers).await.unwrap();
        });

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nmchain-api-test-{ts}"));
        let settings = Settings {
            listen: "127.0.0.1:0".to_string(),
            data_dir: dir.clone(),
            chain_id: format!("api-test-{ts}"),
            validator_id: "validator-test".to_string(),
            validator_key_path: dir.join("validator.key.json"),
            app_tokens: HashMap::from([("billing".to_string(), APP_TOKEN.to_string())]),
            auth_session_url: Some(format!("http://{customers_addr}/api/session")),
            auth_cache_ttl_ms: 15_000,
            auth_timeout_ms: 3_000,
            insecure_allow_unauthenticated: false,
            agent_action_writers: Vec::new(),
        };
        let runtime = ChainRuntime::load(settings.clone()).unwrap();
        let state = ApiState {
            runtime: Arc::new(RwLock::new(runtime)),
            tokens: Arc::new(settings.app_tokens.clone()),
            auth_session_url: settings.auth_session_url.clone(),
            auth_client: reqwest::Client::new(),
            auth_cache_ttl_ms: settings.auth_cache_ttl_ms,
            auth_cache: Arc::new(tokio::sync::RwLock::new(HashMap::new())),
            allow_unauthenticated: false,
            agent_action_writers: Arc::new(Vec::new()),
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });
        Self {
            base: format!("http://{addr}"),
            client: reqwest::Client::new(),
            customers_calls,
            customers_seen,
        }
    }

    async fn get(&self, token: &str, path: &str) -> (StatusCode, Value) {
        let response = self
            .client
            .get(format!("{}{}", self.base, path))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    async fn post(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let response = self
            .client
            .post(format!("{}{}", self.base, path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

fn grant(request_id: &str, account: &str, delta: i64) -> Value {
    json!({
        "request_id": request_id,
        "account_scope": "user",
        "account_id": account,
        "entry_type": "grant",
        "delta": delta,
        "meta": {},
    })
}

#[tokio::test]
async fn static_app_token_reads_and_writes_without_calling_customers() {
    let h = Harness::start().await;
    let (status, _) = h.get(APP_TOKEN, "/api/accounts/user/alice").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = h
        .post(APP_TOKEN, "/api/events/token", grant("g1", "alice", 5))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["entry"]["actor_app"], "billing");
    assert_eq!(
        h.customers_calls.load(Ordering::SeqCst),
        0,
        "static nmchain credentials must never be sent to Customers"
    );
}

/// IDPAY-G02: any signed-in Customers user used to be a full reader and writer.
#[tokio::test]
async fn signed_in_user_without_nmchain_claim_is_refused() {
    let h = Harness::start().await;
    let (status, body) = h.get("human-none", "/api/accounts/user/alice/ledger").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "insufficient_scope");
    let (status, _) = h.get("human-none", "/api/blocks").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = h
        .post(
            "human-none",
            "/api/events/token",
            grant("g-mallory", "mallory", 1_000_000),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "insufficient_scope");
    let (status, body) = h.get(APP_TOKEN, "/api/accounts/user/mallory").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["balance"], 0);
}

#[tokio::test]
async fn human_admin_can_read_but_never_write() {
    let h = Harness::start().await;
    let (status, _) = h.get("human-admin", "/api/chain").await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = h
        .post(
            "human-admin",
            "/api/events/token",
            grant("g-root", "root", 10),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "insufficient_scope");
}

#[tokio::test]
async fn read_needs_use_and_write_needs_control_on_an_internal_service_account() {
    let h = Harness::start().await;
    let (status, _) = h.get("svc-observe", "/api/accounts/user/alice").await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "observe is not enough to read balances"
    );
    let (status, _) = h.get("svc-use", "/api/accounts/user/alice").await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = h
        .post("svc-use", "/api/events/token", grant("g-use", "alice", 1))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = h
        .post(
            "svc-not-internal",
            "/api/events/token",
            grant("g-evil", "evil-bot", 1),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "control without the internal claim must not write"
    );
    assert_eq!(body["error"], "insufficient_scope");

    let (status, body) = h
        .post(
            "svc-internal",
            "/api/events/token",
            grant("g-internal", "alice", 3),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // The historical actor form is kept, so idempotency keys are unchanged.
    assert_eq!(body["entry"]["actor_app"], "user:billing");
}

#[tokio::test]
async fn service_account_from_a_customers_release_without_the_claim_keeps_writing() {
    let h = Harness::start().await;
    let (status, body) = h
        .post(
            "svc-legacy",
            "/api/events/token",
            grant("g-legacy", "alice", 2),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn unknown_token_is_invalid_and_negatively_cached() {
    let h = Harness::start().await;
    let (status, body) = h.get("nonsense", "/api/chain").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "invalid_token");
    let (status, _) = h.get("nonsense", "/api/chain").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.customers_calls.load(Ordering::SeqCst), 1);
    assert!(
        !h.customers_seen
            .read()
            .unwrap()
            .iter()
            .any(|t| t == APP_TOKEN)
    );
}

/// IDPAY-G01 over HTTP: reusing a request id for a different operation is a
/// 409, not a silent 200 with someone else's entry.
#[tokio::test]
async fn request_id_reuse_for_a_different_operation_returns_409() {
    let h = Harness::start().await;
    let (status, _) = h
        .post(APP_TOKEN, "/api/events/token", grant("same-id", "alice", 5))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = h
        .post(APP_TOKEN, "/api/events/token", grant("same-id", "alice", 5))
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["duplicate"], true);
    let (status, body) = h
        .post(
            APP_TOKEN,
            "/api/events/token",
            grant("same-id", "alice", 500),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "request_id_conflict");
}

/// IDPAY-G04 over HTTP: one call moves both legs, and a shortfall is a 409
/// that writes nothing.
#[tokio::test]
async fn atomic_transfer_endpoint_credits_the_recipient() {
    let h = Harness::start().await;
    let (_, health) = h.get(APP_TOKEN, "/health").await;
    assert!(
        health["features"]
            .as_array()
            .unwrap()
            .iter()
            .any(|feature| feature == "atomic_transfer_v1")
    );
    h.post(APP_TOKEN, "/api/events/token", grant("seed", "alice", 40))
        .await;
    let transfer = json!({
        "request_id": "transfer:alice:1",
        "from_account_id": "alice",
        "to_account_id": "bob",
        "tokens": 25,
        "meta": {"from_user": "alice", "to_user": "bob"},
    });
    let (status, body) = h.post(APP_TOKEN, "/api/events/transfer", transfer).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["entry"]["delta"], -25);
    assert_eq!(body["counterparty_entry"]["delta"], 25);
    assert_eq!(body["counterparty_snapshot"]["balance"], 25);

    let too_much = json!({
        "request_id": "transfer:alice:2",
        "from_account_id": "alice",
        "to_account_id": "bob",
        "tokens": 16,
    });
    let (status, body) = h.post(APP_TOKEN, "/api/events/transfer", too_much).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "insufficient_tokens");
    assert_eq!(body["available"], 15);
    let (_, bob) = h.get(APP_TOKEN, "/api/accounts/user/bob").await;
    assert_eq!(bob["balance"], 25);

    let (status, _) = h
        .post(
            "human-admin",
            "/api/events/transfer",
            json!({"request_id": "t", "from_account_id": "bob", "to_account_id": "root", "tokens": 1}),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}
