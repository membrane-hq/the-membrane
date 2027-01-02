//! End-to-end tests: a real in-process Membrane gate, a mock GitHub API, and
//! the adapter, wired the way the operator guide wires them. These cover the
//! behaviors the ship-list requires: unauthenticated discovery, the 401 on
//! the MCP endpoint, allowed and denied calls, the evidence the adapter
//! surfaces, restart behavior, and the gate's own replay and refusal
//! handling on the adapter's requests.

use axum::{
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use jsonwebtoken::{encode, EncodingKey, Header};
use membrane_core::nostr_bus::{BusPublisher, BusPublisherConfig};
use membrane_core::SessionChainState;
use membrane_gate::approval::{ApprovalPolicy, ApprovalStore};
use membrane_gate::github::{GitHubConnector, GitHubConnectorConfig, TOOL_GITHUB_COMMENT};
use membrane_gate::server::{run_gate_server, GateServerState};
use membrane_gate::{ChannelRegistry, Gate, LlmProxy};
use membrane_mcp::config::AdapterConfig;
use membrane_mcp::gate::GateClient;
use membrane_mcp::oauth::TokenValidator;
use membrane_mcp::server::{router, AdapterState};
use nostr::Keys;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::Mutex;

const TEST_KEY_PEM: &str = include_str!("fixtures/rsa-test-key.pem");
const TEST_JWKS: &str = include_str!("test_jwks.json");

const ISSUER: &str = "https://tenant.us.auth0.com/";
const SUBJECT: &str = "auth0|owner-only";
const SCOPE: &str = "issue:read";

/// The gate's audit telemetry binds a fixed default address; serialize gate
/// startup across tests so two gates never race for it.
fn gate_startup_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

struct Rig {
    gate_url: String,
    adapter_url: String,
    github_hits: Arc<AtomicUsize>,
    comments: Arc<Mutex<Vec<Value>>>,
    gate: Arc<Gate>,
    approvals: Option<Arc<ApprovalStore>>,
    resource: String,
    cfg: AdapterConfig,
    caller: Keys,
    iac: membrane_core::iac::IntentAuthorizationCredential,
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

fn free_addr() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    addr.to_string()
}

fn make_token(claims: &Value) -> String {
    let key = EncodingKey::from_rsa_pem(TEST_KEY_PEM.as_bytes()).unwrap();
    let mut header = Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some("test-key-1".into());
    encode(&header, claims, &key).unwrap()
}

fn good_token(resource: &str) -> String {
    make_token(&json!({
        "iss": ISSUER,
        "aud": resource,
        "sub": SUBJECT,
        "scope": SCOPE,
        "exp": 4_102_444_800i64,
    }))
}

async fn post_mcp(adapter_url: &str, token: Option<&str>, body: Value) -> (u16, String, String) {
    let client = reqwest::Client::new();
    let mut req = client
        .post(format!("{adapter_url}/mcp"))
        .header("accept", "application/json, text/event-stream")
        .json(&body);
    if let Some(token) = token {
        req = req.bearer_auth(token);
    }
    let response = req.send().await.unwrap();
    let status = response.status().as_u16();
    let challenge = response
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let body = response.text().await.unwrap();
    (status, challenge, body)
}

/// Parse the single SSE `message` event back into JSON-RPC.
fn parse_sse(body: &str) -> Value {
    let data = body
        .lines()
        .find_map(|line| line.strip_prefix("data: "))
        .unwrap_or(body);
    serde_json::from_str(data).unwrap()
}

async fn start_rig() -> Rig {
    start_rig_with_comment(false, false, false).await
}

async fn start_rig_with_comment(enabled: bool, granted: bool, holdable: bool) -> Rig {
    let guard = gate_startup_lock().lock().await;

    // Mock GitHub API.
    let hits = Arc::new(AtomicUsize::new(0));
    let hit_counter = hits.clone();
    let comments = Arc::new(Mutex::new(Vec::new()));
    let observed_comments = comments.clone();
    let github_app = Router::new()
        .route(
            "/repos/acme/pilot/issues/62",
            get(move || {
                let hits = hit_counter.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"number": 62, "state": "open", "title": "pilot issue"}))
                }
            }),
        )
        .route(
            "/repos/acme/pilot/issues/62/comments",
            post(move |Json(body): Json<Value>| {
                let comments = observed_comments.clone();
                async move {
                    comments.lock().await.push(body);
                    (StatusCode::CREATED, Json(json!({"id": 17})))
                }
            }),
        );
    let github_addr = free_addr();
    let github_url = format!("http://{github_addr}");
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(github_addr).await.unwrap();
        axum::serve(listener, github_app).await.unwrap();
    });

    // Real gate, built the way the in-crate fixtures build it. The identity
    // registry is keyed by the caller key the IAC binds.
    let operator = Keys::generate();
    let caller = Keys::generate();
    let mut tools = vec!["github.issue.read".into()];
    if granted {
        tools.push(TOOL_GITHUB_COMMENT.into());
    }
    let registry = ChannelRegistry {
        approval: holdable.then(|| ApprovalPolicy {
            holdable_tools: vec![TOOL_GITHUB_COMMENT.into()],
            ttl_secs: 300,
        }),
        identities: [(
            caller.public_key().to_hex(),
            membrane_gate::identity::IdentityGrant {
                revoked: false,
                scopes: vec!["mcp-pilot".into()],
                permitted_channels: vec!["local-llm".into()],
                model_allowlist: vec!["chatgpt".into()],
                tool_allowlist: tools.clone(),
                github_repo_allowlist: vec!["acme/pilot".into()],
                deploy_target_allowlist: vec![],
                ml_dsa_pubkey: None,
                not_before: None,
                expires_at: None,
                valid_for: None,
                spend: None,
            },
        )]
        .into(),
        permitted_channels: vec!["local-llm".into()],
        forbidden_exports: vec![],
        model_allowlist: vec!["chatgpt".into()],
        delta_t_secs: 300,
        model_api_url: None,
        github_repo_allowlist: vec!["acme/pilot".into()],
        deploy_target_allowlist: vec![],
        canary_scope_ids: vec![],
        canary_caller_pubkeys: vec![],
        revision: 0,
    };
    let publisher = BusPublisher::new(BusPublisherConfig {
        relay_url: format!(
            "memory://mcp-e2e-{}",
            Keys::generate().public_key().to_hex()
        ),
        keys: operator.clone(),
    });
    let gate = Arc::new(Gate::new(registry, publisher));
    let approvals = holdable.then(|| Arc::new(ApprovalStore::in_memory()));
    let mut iac = membrane_core::iac::IntentAuthorizationCredential::new_session_with_tools(
        "mcp-pilot",
        "chatgpt",
        "0".repeat(64),
        4_102_444_800,
        vec!["local-llm".into()],
        vec![],
        tools,
    );
    iac.caller_pubkey = Some(caller.public_key().to_hex());
    iac.sign(&operator).unwrap();
    let state = GateServerState {
        gate: gate.clone(),
        proxy: Arc::new(LlmProxy::new(None).with_dev_mock(true)),
        default_iac: Some(iac.clone()),
        session_chain: Arc::new(Mutex::new(SessionChainState::genesis())),
        github: Arc::new(GitHubConnector::new(GitHubConnectorConfig {
            repo_allowlist: vec!["acme/pilot".into()],
            api_base: github_url,
            token: Some("test-token".into()),
        })),
        operations: Arc::new(membrane_gate::operations::OperationJournal::new(
            std::env::temp_dir().join(Keys::generate().public_key().to_hex()),
        )),
        audit: Arc::new(membrane_gate::audit::AuditLog::default()),
        deploy: None,
        spend: None,
        approvals: approvals.clone(),
        delegation: None,
    };
    let gate_addr = free_addr();
    let gate_url = format!("http://{gate_addr}");
    std::env::set_var("MEMBRANE_AUDIT_LISTEN", free_addr());
    tokio::spawn(async move {
        run_gate_server(state, &gate_addr).await.unwrap();
    });

    // Adapter config and credentials in a temp dir.
    let dir = std::env::temp_dir().join(Keys::generate().public_key().to_hex());
    std::fs::create_dir_all(&dir).unwrap();
    let iac_path = dir.join("iac.json");
    std::fs::write(&iac_path, serde_json::to_string(&iac).unwrap()).unwrap();
    let key_path = dir.join("caller.key");
    std::fs::write(&key_path, caller.secret_key().to_secret_hex()).unwrap();
    let jwks_path = dir.join("jwks.json");
    std::fs::write(&jwks_path, TEST_JWKS).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let resource = "https://mcp.example.com/mcp";
    let mut cfg = AdapterConfig {
        listen: free_addr(),
        public_base_url: "https://mcp.example.com".into(),
        gate: membrane_mcp::config::GateConfig {
            url: gate_url.clone(),
            pubkey: operator.public_key().to_hex(),
            iac_path,
            caller_key_path: key_path,
            model: "chatgpt".into(),
            allow_remote_gate: false,
        },
        oauth: membrane_mcp::config::OAuthConfig {
            issuer: ISSUER.into(),
            resource: resource.into(),
            subject: SUBJECT.into(),
            scope: SCOPE.into(),
            jwks_path,
        },
        mcp: Default::default(),
        tools: vec!["github_issue_read".into()],
    };
    if enabled {
        cfg.tools.push("github_comment".into());
    }
    assert!(cfg.validate().is_empty(), "{:?}", cfg.validate());

    // Wait for the gate to come up, then start the adapter.
    let adapter_state = wait_for_state(&cfg).await;
    let adapter_addr = cfg.listen.clone();
    let adapter_url = format!("http://{adapter_addr}");
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(adapter_addr).await.unwrap();
        axum::serve(listener, router(Arc::new(adapter_state)))
            .await
            .unwrap();
    });
    // Adapter readiness.
    for _ in 0..50 {
        if reqwest::get(format!("{adapter_url}/health"))
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    Rig {
        gate_url,
        adapter_url,
        github_hits: hits,
        comments,
        gate,
        approvals,
        resource: resource.into(),
        cfg,
        caller,
        iac,
        _guard: guard,
    }
}

/// The gate needs a moment to bind; keep retrying the adapter's fail-fast
/// startup handshake until the live handoff answers.
async fn wait_for_state(cfg: &AdapterConfig) -> AdapterState {
    for attempt in 0..50 {
        let validator = TokenValidator::from_jwks_file(
            &cfg.oauth.jwks_path,
            &cfg.oauth.issuer,
            &cfg.oauth.resource,
            &cfg.oauth.subject,
            &cfg.oauth.scope,
        )
        .unwrap();
        match GateClient::connect(&cfg.gate).await {
            Ok(gate) => {
                return AdapterState {
                    config: cfg.clone(),
                    validator,
                    gate,
                }
            }
            Err(e) => {
                assert!(attempt < 49, "gate never came up: {e:#}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    unreachable!()
}

fn initialize() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "e2e", "version": "0"}
    }})
}

fn issue_read_call(id: i64, repo: &str, issue: u64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
        "name": "github_issue_read",
        "arguments": {"owner": "acme", "repo": repo, "issue_number": issue}
    }})
}

#[tokio::test]
async fn discovery_is_unauthenticated_and_complete() {
    let rig = start_rig().await;
    let metadata: Value = reqwest::get(format!(
        "{}/.well-known/oauth-protected-resource",
        rig.adapter_url
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(metadata["resource"], rig.resource);
    assert_eq!(metadata["authorization_servers"][0], ISSUER);
    assert_eq!(metadata["scopes_supported"][0], SCOPE);
    assert!(metadata["bearer_methods_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("header")));
}

#[tokio::test]
async fn mcp_endpoint_refuses_anonymous_calls_without_touching_the_gate() {
    let rig = start_rig().await;
    let (status, challenge, _body) = post_mcp(&rig.adapter_url, None, initialize()).await;
    assert_eq!(status, 401);
    assert!(challenge.contains("resource_metadata="), "{challenge}");
    assert!(challenge.contains("/.well-known/oauth-protected-resource"));
    assert_eq!(rig.github_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tokens_for_anyone_else_or_anything_else_are_refused() {
    let rig = start_rig().await;
    for claims in [
        json!({"iss": ISSUER, "aud": rig.resource, "sub": "auth0|someone-else", "scope": SCOPE, "exp": 4_102_444_800i64}),
        json!({"iss": ISSUER, "aud": rig.resource, "sub": SUBJECT, "scope": "admin:all", "exp": 4_102_444_800i64}),
        json!({"iss": "https://other-tenant.us.auth0.com/", "aud": rig.resource, "sub": SUBJECT, "scope": SCOPE, "exp": 4_102_444_800i64}),
        json!({"iss": ISSUER, "aud": "https://other.example.com/mcp", "sub": SUBJECT, "scope": SCOPE, "exp": 4_102_444_800i64}),
        json!({"iss": ISSUER, "aud": rig.resource, "sub": SUBJECT, "scope": SCOPE, "exp": 1_600_000_000i64}),
    ] {
        let (status, _, _) =
            post_mcp(&rig.adapter_url, Some(&make_token(&claims)), initialize()).await;
        assert_eq!(status, 401, "{claims}");
    }
    assert_eq!(rig.github_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn allowed_call_flows_through_the_gate_with_evidence() {
    let rig = start_rig().await;
    let token = good_token(&rig.resource);

    let (status, _, body) = post_mcp(&rig.adapter_url, Some(&token), initialize()).await;
    assert_eq!(status, 200);
    let response = parse_sse(&body);
    assert_eq!(response["result"]["protocolVersion"], "2025-06-18");

    let (status, _, body) = post_mcp(
        &rig.adapter_url,
        Some(&token),
        issue_read_call(2, "pilot", 62),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let response = parse_sse(&body);
    let result = &response["result"];
    assert_eq!(result["isError"], false, "{result}");
    let text = result["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["gate_status"], 200, "{payload}");
    // Receipt evidence from the gate survives the hop to the MCP client.
    let evidence = &payload["result"]["evidence"];
    assert!(evidence["x-membrane-cp-hash"].is_string(), "{payload}");
    assert_eq!(rig.github_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn denied_call_surfaces_the_gates_answer_not_a_retry_hint() {
    let rig = start_rig().await;
    let token = good_token(&rig.resource);
    // "other" is not in the operator's repo allowlist.
    let (status, _, body) = post_mcp(
        &rig.adapter_url,
        Some(&token),
        issue_read_call(3, "other", 62),
    )
    .await;
    assert_eq!(status, 200, "{body}"); // transport fine; the answer is the gate's
    let response = parse_sse(&body);
    let result = &response["result"];
    assert_eq!(result["isError"], true, "{result}");
    let text = result["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(text).unwrap();
    assert_eq!(payload["gate_status"], 403, "{payload}");
    assert_eq!(rig.github_hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn replayed_downstream_proof_is_refused_by_the_gate() {
    // The adapter signs fresh per call, so replay refusal is the gate's job.
    // Prove the composition on the same path the adapter uses: sign one
    // valid downstream request, send it twice, and the second send is a
    // replay the gate must refuse.
    let rig = start_rig().await;
    let health: Value = reqwest::get(format!("{}/health", rig.gate_url))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let audience = health["caller_audience"].as_str().unwrap();
    let req = membrane_gate::github::ToolInvokeRequest {
        tool: membrane_gate::github::TOOL_GITHUB_ISSUE_READ.to_string(),
        operation_id: None,
        model: "chatgpt".into(),
        owner: "acme".into(),
        repo: "pilot".into(),
        issue_number: Some(62),
        pull_number: None,
        body: None,
        commit_title: None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let nonce = "ab".repeat(32);
    let proof = membrane_core::caller::CallerProof::sign(
        &rig.caller,
        audience,
        "/v1/tools/invoke",
        &req,
        &rig.iac,
        now,
        nonce,
    )
    .unwrap();
    use base64::Engine;
    let iac_b64 =
        base64::engine::general_purpose::STANDARD.encode(serde_json::to_string(&rig.iac).unwrap());
    let send = || {
        reqwest::Client::new()
            .post(format!("{}/v1/tools/invoke", rig.gate_url))
            .header("x-membrane-iac", &iac_b64)
            .header(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap(),
            )
            .json(&req)
    };
    let first = send().send().await.unwrap();
    assert_eq!(first.status().as_u16(), 200);
    let second = send().send().await.unwrap();
    assert_eq!(second.status().as_u16(), 403);
    let body: Value = second.json().await.unwrap();
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("replay"),
        "{body}"
    );
}

#[tokio::test]
async fn restart_leaves_no_state_behind() {
    let rig = start_rig().await;
    let token = good_token(&rig.resource);
    let (status, _, _) = post_mcp(
        &rig.adapter_url,
        Some(&token),
        issue_read_call(6, "pilot", 62),
    )
    .await;
    assert_eq!(status, 200);

    // A fresh adapter process from the same config and gate answers
    // identically: no session state survives a restart because none exists.
    let mut cfg = rig.cfg.clone();
    cfg.listen = free_addr();
    let restarted = wait_for_state(&cfg).await;
    let addr = cfg.listen.clone();
    tokio::spawn(async move {
        let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
        axum::serve(listener, router(Arc::new(restarted)))
            .await
            .unwrap();
    });
    let url = format!("http://{}", cfg.listen);
    for _ in 0..50 {
        if reqwest::get(format!("{url}/health"))
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (status, _, body) = post_mcp(&url, Some(&token), issue_read_call(7, "pilot", 62)).await;
    assert_eq!(status, 200, "{body}");
    let response = parse_sse(&body);
    assert_eq!(response["result"]["isError"], false, "{body}");
    assert_eq!(rig.github_hits.load(Ordering::SeqCst), 2);
}

fn comment_call() -> Value {
    json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
        "name": "github_comment",
        "arguments": {"owner": "acme", "repo": "pilot", "issue_number": 62,
                      "body": "Fixture comment", "operation_id": "fixture-comment-1"}
    }})
}

async fn comment(rig: &Rig) -> (Value, Value) {
    let (status, _, body) = post_mcp(
        &rig.adapter_url,
        Some(&good_token(&rig.resource)),
        comment_call(),
    )
    .await;
    assert_eq!(status, 200);
    let result = parse_sse(&body)["result"].clone();
    let payload = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    (result, payload)
}

#[tokio::test]
async fn comment_is_opt_in_and_requires_oauth_and_exact_arguments() {
    let rig = start_rig().await;
    let token = good_token(&rig.resource);
    let (_, _, body) = post_mcp(
        &rig.adapter_url,
        Some(&token),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/list"}),
    )
    .await;
    assert_eq!(
        parse_sse(&body)["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let (_, _, body) = post_mcp(&rig.adapter_url, Some(&token), comment_call()).await;
    assert_eq!(parse_sse(&body)["error"]["code"], -32602);
    assert!(rig.comments.lock().await.is_empty());
    drop(rig);

    let rig = start_rig_with_comment(true, true, false).await;
    let token = good_token(&rig.resource);
    let (_, _, body) = post_mcp(
        &rig.adapter_url,
        Some(&token),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/list"}),
    )
    .await;
    let result = parse_sse(&body);
    let tools = result["result"]["tools"].as_array().unwrap();
    assert!(tools
        .iter()
        .any(|t| t["name"] == "github_comment" && t["annotations"]["readOnlyHint"] == false));
    assert_eq!(
        post_mcp(&rig.adapter_url, None, comment_call()).await.0,
        401
    );
    let mut bad = comment_call();
    bad["params"]["arguments"]["operation_id"] = json!(" ");
    let (_, _, body) = post_mcp(&rig.adapter_url, Some(&token), bad).await;
    assert_eq!(parse_sse(&body)["error"]["code"], -32602);
    assert!(rig.comments.lock().await.is_empty());
    assert!(rig.gate.publisher().retained_local_events().is_empty());
}

#[tokio::test]
async fn scoped_comment_writes_once_and_returns_gate_receipt() {
    let rig = start_rig_with_comment(true, true, false).await;
    let (result, payload) = comment(&rig).await;
    assert_eq!(result["isError"], false);
    assert_eq!(payload["gate_status"], 200);
    assert_eq!(payload["result"]["gate"]["result"]["comment_id"], 17);
    assert!(payload["result"]["evidence"]["x-membrane-cp-hash"].is_string());
    let (result, denied) = comment(&rig).await;
    assert_eq!(result["isError"], true);
    assert_eq!(denied["gate_status"], 403);
    assert_eq!(
        *rig.comments.lock().await,
        [json!({"body": "Fixture comment"})]
    );
}

#[tokio::test]
async fn comment_outside_signed_scope_is_denied_at_gate() {
    let rig = start_rig_with_comment(true, false, false).await;
    let (result, payload) = comment(&rig).await;
    assert_eq!(result["isError"], true);
    assert_eq!(payload["gate_status"], 403);
    let events = rig.gate.publisher().retained_local_events();
    assert!(events.iter().any(|envelope| {
        let event = membrane_core::nostr_bus::parse_membrane_event(envelope).unwrap();
        let membrane_core::event::MembranePayload::Generic(payload) = event.payload else {
            return false;
        };
        event.event_type == membrane_core::event::EventType::ActionBlocked
            && payload["tool_id"] == TOOL_GITHUB_COMMENT
    }));
    assert!(rig.comments.lock().await.is_empty());
}

#[tokio::test]
async fn held_comment_dispatches_only_after_operator_decision_and_identical_call() {
    let rig = start_rig_with_comment(true, false, true).await;
    let (result, payload) = comment(&rig).await;
    assert_eq!(result["isError"], true);
    assert_eq!(payload["gate_status"], 202);
    let held = &payload["result"]["gate"];
    assert_eq!(held["status"], "held");
    assert!(rig.comments.lock().await.is_empty());
    let id = held["approval_id"].as_str().unwrap();
    // Only the fixture operator holds the store. The adapter receives no approval capability.
    rig.approvals
        .as_ref()
        .unwrap()
        .decide(
            id,
            true,
            "fixture-operator",
            None,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
    assert!(rig.comments.lock().await.is_empty());
    let (result, payload) = comment(&rig).await;
    assert_eq!(result["isError"], false);
    assert_eq!(payload["gate_status"], 200);
    assert!(payload["result"]["evidence"]["x-membrane-cp-hash"].is_string());
    assert_eq!(
        *rig.comments.lock().await,
        [json!({"body": "Fixture comment"})]
    );
}
