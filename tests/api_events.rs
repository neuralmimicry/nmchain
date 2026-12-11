//! HTTP checks for fail-closed auth, `POST /api/events/agent_action` and
//! `GET /api/events` (ExecPlan estate-mcp-agentic-interfaces M0, G4).

use nmchain::api::{ApiState, router};
use nmchain::chain::ChainRuntime;
use nmchain::config::Settings;
use reqwest::StatusCode;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const AUDIT_TOKEN: &str = "static-audit-sink-token";
const BILLING_TOKEN: &str = "static-billing-token";

fn settings(app_tokens: HashMap<String, String>, writers: &[&str], insecure: bool) -> Settings {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("nmchain-events-test-{ts}"));
    Settings {
        listen: "127.0.0.1:0".to_string(),
        data_dir: dir.clone(),
        chain_id: format!("events-test-{ts}"),
        validator_id: "validator-test".to_string(),
        validator_key_path: dir.join("validator.key.json"),
        app_tokens,
        auth_session_url: None,
        auth_cache_ttl_ms: 15_000,
        auth_timeout_ms: 3_000,
        insecure_allow_unauthenticated: insecure,
        agent_action_writers: writers.iter().map(|writer| writer.to_string()).collect(),
    }
}

fn tokens() -> HashMap<String, String> {
    HashMap::from([
        ("audit-sink".to_string(), AUDIT_TOKEN.to_string()),
        ("billing".to_string(), BILLING_TOKEN.to_string()),
    ])
}

async fn serve(settings: Settings) -> String {
    let runtime = ChainRuntime::load(settings.clone()).unwrap();
    let state = ApiState::new(runtime, &settings, reqwest::Client::new());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router(state)).await.unwrap();
    });
    format!("http://{addr}")
}

async fn call(
    method: reqwest::Method,
    url: String,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new().request(method, url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    (status, response.json().await.unwrap_or(Value::Null))
}

fn action(request_id: &str) -> Value {
    json!({
        "request_id": request_id,
        "principal": "service_account:svc-conductor-agent",
        "act_chain": ["gail-mcp-hub"],
        "server": "refiner",
        "tool": "solver_job_submit",
        "args_digest": format!("sha256:{}", "b".repeat(64)),
        "risk": "R1",
        "approval_id": "appr-9",
        "outcome": "dispatched",
    })
}

#[tokio::test]
async fn unconfigured_auth_fails_closed_unless_the_dev_flag_is_set() {
    let base = serve(settings(HashMap::new(), &[], false)).await;
    let (status, health) = call(reqwest::Method::GET, format!("{base}/health"), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["chain"]["auth_mode"], json!("unconfigured"));
    for path in ["/api/chain", "/api/blocks", "/api/events"] {
        let (status, body) = call(reqwest::Method::GET, format!("{base}{path}"), None, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");
        assert_eq!(body["error"], json!("auth_not_configured"));
    }
    let (status, _) = call(
        reqwest::Method::POST,
        format!("{base}/api/events/token"),
        None,
        Some(
            json!({"request_id": "g", "account_scope": "user", "account_id": "a",
                    "entry_type": "grant", "delta": 1}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let base = serve(settings(HashMap::new(), &[], true)).await;
    let (status, chain) = call(
        reqwest::Method::GET,
        format!("{base}/api/chain"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(chain["app"], json!("development"));
    assert_eq!(chain["chain"]["auth_mode"], json!("open"));
}

#[tokio::test]
async fn agent_actions_are_off_by_default() {
    let base = serve(settings(tokens(), &[], false)).await;
    let (status, body) = call(
        reqwest::Method::POST,
        format!("{base}/api/events/agent_action"),
        Some(AUDIT_TOKEN),
        Some(action("act-1")),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], json!("agent_actions_disabled"));
    let (_, health) = call(reqwest::Method::GET, format!("{base}/health"), None, None).await;
    let features = health["features"].as_array().unwrap();
    assert!(features.contains(&json!("events_query_v1")));
    assert!(features.contains(&json!("fail_closed_auth_v1")));
    assert!(!features.contains(&json!("agent_action_v1")));
}

#[tokio::test]
async fn only_named_writers_append_agent_actions_and_events_can_be_queried() {
    let base = serve(settings(tokens(), &["audit-sink"], false)).await;
    let (_, health) = call(reqwest::Method::GET, format!("{base}/health"), None, None).await;
    assert!(
        health["features"]
            .as_array()
            .unwrap()
            .contains(&json!("agent_action_v1"))
    );

    let url = format!("{base}/api/events/agent_action");
    let (status, sealed) = call(
        reqwest::Method::POST,
        url.clone(),
        Some(AUDIT_TOKEN),
        Some(action("act-1")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sealed}");
    assert_eq!(sealed["duplicate"], json!(false));

    // Another platform writer is not an audit sink.
    let (status, body) = call(
        reqwest::Method::POST,
        url.clone(),
        Some(BILLING_TOKEN),
        Some(action("act-2")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], json!("agent_action_writer_not_allowed"));
    let (status, _) = call(
        reqwest::Method::POST,
        url.clone(),
        None,
        Some(action("act-3")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Payloads cannot ride along, and malformed digests are refused.
    for (field, value) in [
        ("args", json!({"prompt": "secret"})),
        ("meta", json!({})),
        ("result", json!("ok")),
    ] {
        let mut body = action("act-4");
        body[field] = value;
        let (status, response) = call(
            reqwest::Method::POST,
            url.clone(),
            Some(AUDIT_TOKEN),
            Some(body),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {response}");
    }
    let mut body = action("act-5");
    body["args_digest"] = json!("not-a-digest");
    let (status, _) = call(
        reqwest::Method::POST,
        url.clone(),
        Some(AUDIT_TOKEN),
        Some(body),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A retry is idempotent; the same id for another fact is 409.
    let (status, retry) = call(
        reqwest::Method::POST,
        url.clone(),
        Some(AUDIT_TOKEN),
        Some(action("act-1")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(retry["duplicate"], json!(true));
    let mut changed = action("act-1");
    changed["outcome"] = json!("succeeded");
    let (status, body) = call(reqwest::Method::POST, url, Some(AUDIT_TOKEN), Some(changed)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], json!("request_id_conflict"));

    // GET /api/events filters by type and actor.
    let (status, page) = call(
        reqwest::Method::GET,
        format!("{base}/api/events?type=agent_action&actor=audit-sink&since=2000-01-01T00:00:00Z"),
        Some(BILLING_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["type"], json!("agent_action"));
    assert_eq!(events[0]["actor_app"], json!("audit-sink"));
    assert_eq!(events[0]["event"]["tool"], json!("solver_job_submit"));
    assert_eq!(page["next_after_block"], Value::Null);

    let (status, _) = call(
        reqwest::Method::GET,
        format!("{base}/api/events?type=nope"),
        Some(BILLING_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        reqwest::Method::GET,
        format!("{base}/api/events"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
