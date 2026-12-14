//! M4 chat route tests: auth/CSRF on every chat route, per-user isolation,
//! the SSE send path against a scripted mock `LlmClient` + a real (tiny
//! fixture) rules index, citation resolution, the patch-proposal
//! approval gate (approve applies through the M2 path; reject; conflict;
//! no CSRF → 403), history search, offline state, and the wizard assist.
//!
//! `#![allow(unwrap/expect)]`: integration tests are test code.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use dnd_companion_ai::client::{
    BoxFuture, BoxStream, ChatRequest, ChatRole, LlmClient, LlmError, ModelCapabilities,
    StreamEvent, ToolCall,
};
use dnd_companion_ai::ports::{NotesAccess, RulesSearch};
use dnd_companion_core::{Ruleset, Sheet};
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::characters;
use dnd_companion_http::state::{
    AiSettings, AiStatus, AppState, HttpSettings, IndexSettings, NotesSettings,
};
use dnd_companion_http::{CSRF_HEADER, router};
use dnd_companion_index::provider::SourceProvider;
use dnd_companion_index::{IndexRulesSearch, reindex};
use dnd_companion_notes::StubNotes;
use tower::ServiceExt;
use url::Url;

const STRONG_PASSWORD: &str = "correct-horse-battery";
const FIXTURE_2024: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rules-2024");

// --- Scripted mock LLM --------------------------------------------------------

struct MockLlm {
    scripts: Mutex<Vec<Result<Vec<StreamEvent>, LlmError>>>,
    caps: Mutex<Vec<Result<ModelCapabilities, LlmError>>>,
    requests: Mutex<Vec<ChatRequest>>,
}

impl MockLlm {
    fn new(scripts: Vec<Result<Vec<StreamEvent>, LlmError>>) -> Arc<Self> {
        Self::new_with_caps(scripts, Vec::new())
    }
    fn new_with_caps(
        scripts: Vec<Result<Vec<StreamEvent>, LlmError>>,
        caps: Vec<Result<ModelCapabilities, LlmError>>,
    ) -> Arc<Self> {
        Arc::new(MockLlm {
            scripts: Mutex::new(scripts),
            caps: Mutex::new(caps),
            requests: Mutex::new(Vec::new()),
        })
    }
}

impl LlmClient for MockLlm {
    fn capabilities(&self) -> BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
        let scripted = self.caps.lock().unwrap().pop();
        Box::pin(async move { scripted.unwrap_or_else(|| Ok(ModelCapabilities { tools: true })) })
    }
    fn chat_stream(&self, req: ChatRequest) -> BoxStream<'static, Result<StreamEvent, LlmError>> {
        self.requests.lock().unwrap().push(req);
        let script = self.scripts.lock().unwrap().pop().unwrap_or_else(|| {
            Ok(vec![StreamEvent::Done {
                finish_reason: "stop".into(),
            }])
        });
        let items: Vec<Result<StreamEvent, LlmError>> = match script {
            Ok(evs) => evs.into_iter().map(Ok).collect(),
            Err(e) => vec![Err(e)],
        };
        Box::pin(futures::stream::iter(items))
    }
    fn embed(&self, _input: &[String]) -> BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
        Box::pin(async { Ok(vec![]) })
    }
}

// --- Test app -------------------------------------------------------------------

struct TestApp {
    app: axum::Router,
    _dir: tempfile::TempDir,
    pool: sqlx::SqlitePool,
}

fn base_settings() -> HttpSettings {
    HttpSettings {
        public_base_url: Url::parse("https://dnd.example.com").unwrap(),
        trusted_proxy: true,
        cookie_secure: true,
        docs_2014_url: Url::parse("http://127.0.0.1:9").unwrap(),
        docs_2024_url: Url::parse("http://127.0.0.1:9").unwrap(),
        notes_url: Url::parse("http://127.0.0.1:9").unwrap(),
    }
}

async fn test_app(ai: AiSettings) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .unwrap();
    // Index the tiny fixture so search_rules/resolve work for real.
    let providers = vec![SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()];
    reindex(&pool, &providers, false).await.unwrap();
    let state = AppState::new(
        pool.clone(),
        base_settings(),
        LoginRateLimiter::new(),
        IndexSettings::empty(),
        ai,
        NotesSettings::unconfigured(),
    )
    .unwrap();
    TestApp {
        app: router(state),
        _dir: dir,
        pool,
    }
}

async fn send(
    app: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(body).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

async fn send_json(
    app: &TestApp,
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: &str,
    json: &str,
) -> (StatusCode, HeaderMap, String) {
    send(
        app,
        method,
        uri,
        &[
            ("cookie", cookie),
            (CSRF_HEADER, csrf),
            ("content-type", "application/json"),
        ],
        Body::from(json.to_string()),
    )
    .await
}

async fn send_form(
    app: &TestApp,
    method: &str,
    uri: &str,
    cookie: &str,
    csrf: &str,
    form: &str,
) -> (StatusCode, HeaderMap, String) {
    send(
        app,
        method,
        uri,
        &[
            ("cookie", cookie),
            (CSRF_HEADER, csrf),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(form.to_string()),
    )
    .await
}

async fn login(app: &TestApp, username: &str, password: &str) -> String {
    let (_, headers, body) = send(app, "GET", "/login", &[], Body::empty()).await;
    let cookie = headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap_or_default()
        .to_string();
    let token = body
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string();
    let form = format!("csrf_token={token}&username={username}&password={password}");
    let (status, headers, _) = send(
        app,
        "POST",
        "/login",
        &[
            ("cookie", &cookie),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(form),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "login should succeed");
    headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string()
}

async fn csrf_of(app: &TestApp, cookie: &str) -> String {
    let (_, _, body) = send(app, "GET", "/", &[("cookie", cookie)], Body::empty()).await;
    body.split(r#"X-CSRF-Token": ""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string()
}

struct Session {
    cookie: String,
    csrf: String,
    user_id: i64,
}

async fn owner_session(app: &TestApp) -> Session {
    auth::create_user(&app.pool, "owner", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let cookie = login(app, "owner", STRONG_PASSWORD).await;
    let csrf = csrf_of(app, &cookie).await;
    let user_id = auth::user_by_username(&app.pool, "owner")
        .await
        .unwrap()
        .unwrap()
        .id;
    Session {
        cookie,
        csrf,
        user_id,
    }
}

async fn friend_session(app: &TestApp) -> Session {
    auth::create_user(&app.pool, "friend", STRONG_PASSWORD, "friend")
        .await
        .unwrap();
    let cookie = login(app, "friend", STRONG_PASSWORD).await;
    let csrf = csrf_of(app, &cookie).await;
    let user_id = auth::user_by_username(&app.pool, "friend")
        .await
        .unwrap()
        .unwrap()
        .id;
    Session {
        cookie,
        csrf,
        user_id,
    }
}

async fn make_character(app: &TestApp, user_id: i64) -> i64 {
    let sheet = Sheet::empty(Ruleset::V2024, "Tester");
    let row = characters::create_character(&app.pool, user_id, &sheet)
        .await
        .unwrap();
    row.id
}

async fn new_conversation(app: &TestApp, s: &Session, character_id: Option<i64>) -> i64 {
    let field = match character_id {
        Some(id) => format!("character_id={id}"),
        None => "character_id=".to_string(),
    };
    let (status, _, body) = send_form(
        app,
        "POST",
        "/chat/conversations",
        &s.cookie,
        &s.csrf,
        &field,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "create conversation: {body}");
    // The newest conversation is the first option in the panel.
    body.split("<option value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse::<i64>().ok())
        .expect("conversation id in panel")
}

/// Sends a chat message and returns the raw SSE body.
async fn send_message(
    app: &TestApp,
    s: &Session,
    conv: i64,
    content: &str,
) -> (StatusCode, String) {
    let (status, _, body) = send_json(
        app,
        "POST",
        &format!("/chat/conversations/{conv}/message"),
        &s.cookie,
        &s.csrf,
        &serde_json::json!({ "content": content }).to_string(),
    )
    .await;
    (status, body)
}

// --- Tests ----------------------------------------------------------------------

#[tokio::test]
async fn chat_routes_require_auth() {
    let app = test_app(AiSettings::offline("test-model")).await;
    for (method, uri) in [
        ("GET", "/chat"),
        ("GET", "/chat/status"),
        ("GET", "/chat/search?q=x"),
        ("GET", "/chat/conversations/1"),
    ] {
        let (status, headers, _) = send(&app, method, uri, &[], Body::empty()).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers.get("location").unwrap(), "/login");
    }
    let (status, _, _) =
        send_json(&app, "POST", "/chat/conversations/1/message", "", "", "{}").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send_form(&app, "POST", "/chat/conversations", "", "", "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = send_form(
        &app,
        "POST",
        "/wizard/assist",
        "",
        "",
        "step=species&ruleset=2024",
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn chat_posts_require_csrf() {
    let app = test_app(AiSettings::offline("test-model")).await;
    let s = owner_session(&app).await;
    // No CSRF header on any mutating chat route → 403.
    let (status, _, _) = send_form(
        &app,
        "POST",
        "/chat/conversations",
        &s.cookie,
        "wrong",
        "character_id=",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send_json(
        &app,
        "POST",
        "/chat/conversations/1/message",
        &s.cookie,
        "wrong",
        "{}",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send_form(
        &app,
        "POST",
        "/chat/conversations/1/proposals/1/approve",
        &s.cookie,
        "wrong",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = send_form(
        &app,
        "POST",
        "/wizard/assist",
        &s.cookie,
        "wrong",
        "step=species&ruleset=2024",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn offline_state_when_endpoint_down() {
    let app = test_app(AiSettings::offline("test-model")).await;
    let s = owner_session(&app).await;
    let (status, _, body) = send(
        &app,
        "GET",
        "/chat/status",
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"available\":false"), "{body}");
    // The panel renders the offline state.
    let (status, _, body) = send(
        &app,
        "GET",
        "/chat",
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("chat-offline"),
        "panel should show offline state"
    );
    // Sending yields an SSE error event with code offline.

    let (status, _, body) = send_form(
        &app,
        "POST",
        "/chat/conversations",
        &s.cookie,
        &s.csrf,
        "character_id=",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let conv: i64 = body
        .split("<option value=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .and_then(|v| v.parse().ok())
        .unwrap();
    let (status, body) = send_message(&app, &s, conv, "hello?").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("event: error"), "{body}");
    assert!(body.contains("\"code\":\"offline\""), "{body}");
}

/// AiSettings around a MockLlm with a given cached availability (rules/notes
/// are inert ports — these tests never execute tools).
fn ai_with(client: Arc<dyn LlmClient>, available: bool) -> AiSettings {
    AiSettings::new(
        client,
        Arc::new(dnd_companion_ai::ports::NoRules),
        Arc::new(StubNotes),
        AiStatus {
            available,
            tools: true,
            model: "mock-model".into(),
        },
        Duration::from_secs(5),
        Duration::from_secs(20),
    )
}

fn ai_mock(client: Arc<MockLlm>, available: bool) -> AiSettings {
    ai_with(client, available)
}

/// #51: /chat/status re-probes unconditionally (bounded), so a mid-session
/// endpoint loss flips a cached "available" to unavailable.
#[tokio::test]
async fn status_reprobes_unconditionally_and_flips_offline_on_endpoint_loss() {
    // Cached status: available. Endpoint now dead (probe fails).
    let client = MockLlm::new_with_caps(
        vec![],
        vec![Err(LlmError::Unreachable("connection refused".into()))],
    );
    let app = test_app(ai_mock(client, true)).await;
    let s = owner_session(&app).await;
    let (status, _, body) = send(
        &app,
        "GET",
        "/chat/status",
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("\"available\":false"),
        "status must re-probe despite cached available=true: {body}"
    );
}

/// #51: the reverse direction — cached offline, endpoint back: status
/// recovers via the same unconditional re-probe.
#[tokio::test]
async fn status_reprobe_recovers_when_endpoint_returns() {
    let client = MockLlm::new_with_caps(vec![], vec![Ok(ModelCapabilities { tools: true })]);
    let app = test_app(ai_mock(client, false)).await;
    let s = owner_session(&app).await;
    let (status, _, body) = send(
        &app,
        "GET",
        "/chat/status",
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"available\":true"), "{body}");
}

/// #51: on a hard LLM failure (Unreachable/Timeout) before any assistant
/// message exists, the just-persisted user row is rolled back — no orphan
/// question without an answer.
#[tokio::test]
async fn send_rolls_back_user_message_on_hard_llm_failure() {
    let client = MockLlm::new(vec![Err(LlmError::Unreachable(
        "connection refused".into(),
    ))]);
    let app = test_app(ai_mock(client, true)).await;
    let s = owner_session(&app).await;
    let conv = new_conversation(&app, &s, None).await;
    let (status, body) = send_message(&app, &s, conv, "hello?").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"code\":\"offline\""), "{body}");
    // The spawned task sends the error event after the rollback, and the
    // stream ends when it returns — so by now the delete has run.
    let msgs = dnd_companion_http::chat::list_messages(&app.pool, conv)
        .await
        .unwrap();
    assert!(
        msgs.is_empty(),
        "user row must be rolled back on hard LLM failure, got {msgs:?}"
    );
}

// --- #55: the SSE turn task is aborted when the client disconnects ---------

use std::sync::atomic::{AtomicBool, Ordering};

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Mock LLM whose chat stream never yields; dropping the stream (which
/// happens when the spawned turn task is aborted) sets the flag.
struct HangLlm {
    stream_dropped: Arc<AtomicBool>,
}

impl LlmClient for HangLlm {
    fn capabilities(&self) -> BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
        Box::pin(async { Ok(ModelCapabilities { tools: true }) })
    }
    fn chat_stream(&self, _req: ChatRequest) -> BoxStream<'static, Result<StreamEvent, LlmError>> {
        let flag = self.stream_dropped.clone();
        let fut: std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<StreamEvent, LlmError>> + Send>,
        > = Box::pin(async move {
            let _flag = DropFlag(flag);
            futures::future::pending::<()>().await;
            Err(LlmError::Unreachable("unreachable".into()))
        });
        Box::pin(futures::stream::once(fut))
    }
    fn embed(&self, _input: &[String]) -> BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
        Box::pin(async { Ok(vec![]) })
    }
}

#[tokio::test]
async fn sse_turn_task_aborted_on_client_disconnect() {
    let flag = Arc::new(AtomicBool::new(false));
    let client = Arc::new(HangLlm {
        stream_dropped: flag.clone(),
    });
    let app = test_app(ai_with(client, true)).await;
    let s = owner_session(&app).await;
    let conv = new_conversation(&app, &s, None).await;

    // Send without consuming the body (a hanging SSE stream never ends).
    let mut request = Request::builder()
        .method("POST")
        .uri(format!("/chat/conversations/{conv}/message"))
        .header("cookie", &s.cookie)
        .header(CSRF_HEADER, &s.csrf)
        .header("content-type", "application/json")
        .body(Body::from(r#"{"content":"hang"}"#))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);

    // Let the spawned turn reach the (hanging) LLM stream first.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !flag.load(Ordering::SeqCst),
        "stream must not be dropped while the client is connected"
    );

    // Client disconnects: the response (and its SSE stream) is dropped.
    drop(response);
    // The abort cascades: guard dropped -> task aborted -> LLM stream dropped.
    let mut seen = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if flag.load(Ordering::SeqCst) {
            seen = true;
            break;
        }
    }
    assert!(
        seen,
        "the turn's LLM stream must be dropped after client disconnect (#55)"
    );
}

#[tokio::test]
async fn end_to_end_chat_with_citation_and_approved_patch() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .unwrap();
    let providers = vec![SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()];
    reindex(&pool, &providers, false).await.unwrap();

    // Mock LLM scripts (popped from the back):
    //  1. propose_sheet_patch + search_rules, then final answer citing Testbolt.
    let client = MockLlm::new(vec![
        // consumed last: final answer
        Ok(vec![
            StreamEvent::Delta(
                "Testbolt deals 1d6 damage [Testbolt|TEST]. I proposed adding it.".into(),
            ),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ]),
        // consumed first: tool calls
        Ok(vec![
            StreamEvent::ToolCalls(vec![
                ToolCall {
                    id: "call-0".into(),
                    name: "search_rules".into(),
                    arguments: serde_json::json!({"query": "testbolt spell", "limit": 3}),
                },
                ToolCall {
                    id: "call-1".into(),
                    name: "propose_sheet_patch".into(),
                    arguments: serde_json::json!({
                        "summary": "add Testbolt to spells",
                        "patches": [{"path": "spells.append", "op": "set", "value": "testbolt|test"}]
                    }),
                },
            ]),
            StreamEvent::Done {
                finish_reason: "tool_calls".into(),
            },
        ]),
    ]);
    let rules: Arc<dyn RulesSearch> = Arc::new(IndexRulesSearch::fts_only(pool.clone()));
    let notes: Arc<dyn NotesAccess> = Arc::new(StubNotes);
    let ai = AiSettings::new(
        client.clone(),
        rules,
        notes,
        AiStatus {
            available: true,
            tools: true,
            model: "mock-model".into(),
        },
        Duration::from_secs(5),
        Duration::from_secs(20),
    );
    let state = AppState::new(
        pool.clone(),
        base_settings(),
        LoginRateLimiter::new(),
        IndexSettings::empty(),
        ai,
        NotesSettings::unconfigured(),
    )
    .unwrap();
    let app = TestApp {
        app: router(state),
        _dir: dir,
        pool: pool.clone(),
    };

    let s = owner_session(&app).await;
    let character_id = make_character(&app, s.user_id).await;
    let conv = new_conversation(&app, &s, Some(character_id)).await;

    // --- send the message: SSE stream ---
    let (status, body) = send_message(
        &app,
        &s,
        conv,
        "what does testbolt do, and add it to my sheet?",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("event: delta"), "{body}");
    assert!(body.contains("event: tool"), "{body}");
    assert!(body.contains("event: proposal"), "{body}");
    // Exactly one terminal `done` per turn (the loop's internal Done is not
    // forwarded — live-verified against a real Ollama, which showed two).
    assert_eq!(body.matches("event: done").count(), 1, "{body}");
    // #52: exactly one `proposal` event per proposal — the loop's echo without
    // an id is dropped; only the persisted event (with the row id) is sent.
    assert_eq!(body.matches("event: proposal").count(), 1, "{body}");
    assert!(body.contains("Testbolt deals 1d6 damage"), "{body}");

    // --- persisted: user + assistant messages, citation resolved ---
    let msgs = dnd_companion_http::chat::list_messages(&app.pool, conv)
        .await
        .unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].role, "user");
    assert_eq!(msgs[1].role, "assistant");
    let citations = msgs[1].citations();
    assert_eq!(
        citations.len(),
        1,
        "citations: {:?}",
        msgs[1].citations_json
    );
    assert_eq!(citations[0].name, "Testbolt");
    assert_eq!(citations[0].source, "TEST");
    assert_eq!(citations[0].hash_path, "spells.html#testbolt_test");
    assert_eq!(
        citations[0].docs_url(),
        "/docs/2024/spells.html#testbolt_test"
    );
    assert!(msgs[1].tool_json.is_some());

    // --- the proposal is pending ---
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].status, "pending");
    assert_eq!(proposals[0].character_id, character_id);
    assert_eq!(proposals[0].base_revision, 1);

    // --- messages partial renders the citation as a validated link + the card ---
    let (status, _, body) = send(
        &app,
        "GET",
        &format!("/chat/conversations/{conv}"),
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("data-docs-link=\"/docs/2024/spells.html#testbolt_test\""),
        "{body}"
    );
    assert!(body.contains("proposal-card"), "{body}");
    assert!(body.contains("hx-post=\"/chat/conversations/"), "{body}");

    // --- approve WITHOUT CSRF → 403, nothing applied ---
    let (status, _, _) = send_form(
        &app,
        "POST",
        &format!(
            "/chat/conversations/{conv}/proposals/{}/approve",
            proposals[0].id
        ),
        &s.cookie,
        "wrong",
        "",
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let row = characters::get_character(&app.pool, s.user_id, character_id)
        .await
        .unwrap()
        .unwrap();
    assert!(row.sheet().unwrap().spells.is_empty());

    // --- approve WITH CSRF → applied through the M2 path ---
    let (status, headers, body) = send_form(
        &app,
        "POST",
        &format!(
            "/chat/conversations/{conv}/proposals/{}/approve",
            proposals[0].id
        ),
        &s.cookie,
        &s.csrf,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("applied"), "{body}");
    assert!(
        headers.get("hx-trigger").is_some(),
        "sheetUpdated trigger expected"
    );
    let row = characters::get_character(&app.pool, s.user_id, character_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.revision, 2, "revision bumped");
    let sheet = row.sheet().unwrap();
    assert_eq!(sheet.spells.len(), 1);
    assert_eq!(sheet.spells[0].to_key(), "testbolt|test");
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    assert_eq!(proposals[0].status, "applied");

    // --- approving again → 409 (not pending) ---
    let (status, _, _) = send_form(
        &app,
        "POST",
        &format!(
            "/chat/conversations/{conv}/proposals/{}/approve",
            proposals[0].id
        ),
        &s.cookie,
        &s.csrf,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // --- search finds the history ---
    let (status, _, body) = send(
        &app,
        "GET",
        &format!("/chat/search?q={}", "testbolt"),
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Testbolt deals"), "{body}");

    // --- the model saw the compact sheet block, not the raw JSON ---
    let reqs = client.requests.lock().unwrap();
    let sys = &reqs[0].messages[0];
    let sheet_msgs: Vec<&String> = reqs[0]
        .messages
        .iter()
        .filter(|m| m.content.contains("Character sheet"))
        .map(|m| &m.content)
        .collect();
    assert_eq!(sheet_msgs.len(), 1, "compact sheet block present once");
    assert!(sheet_msgs[0].contains("Name: Tester"));
    assert!(
        !sheet_msgs[0].contains("\"schemaVersion\""),
        "no raw JSON dump"
    );
    assert!(
        sys.content.contains("NEVER roll dice"),
        "no-dice rule in system prompt"
    );
    assert!(reqs[0].tools.len() == 5, "fixed tool set sent");

    // #49 regression pin: the just-sent user message appears exactly once
    // per captured LLM request (the history must exclude the persisted row —
    // otherwise the model sees the turn twice).
    const SENT: &str = "what does testbolt do, and add it to my sheet?";
    for (i, req) in reqs.iter().enumerate() {
        let user_turns: Vec<&String> = req
            .messages
            .iter()
            .filter(|m| m.role == ChatRole::User && m.content == SENT)
            .map(|m| &m.content)
            .collect();
        assert_eq!(
            user_turns.len(),
            1,
            "request {i}: user message must appear exactly once, got {}",
            user_turns.len()
        );
    }
}

#[tokio::test]
async fn unresolved_citation_never_becomes_a_link() {
    let client = MockLlm::new(vec![Ok(vec![
        StreamEvent::Delta("See [NotReal|XXX] and [Testbolt|TEST].".into()),
        StreamEvent::Done {
            finish_reason: "stop".into(),
        },
    ])]);
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("t.db");
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&format!(
        "sqlite://{}?mode=rwc",
        db_path.display()
    ))
    .unwrap()
    .create_if_missing(true)
    .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
    .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .unwrap();
    reindex(
        &pool,
        &[SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()],
        false,
    )
    .await
    .unwrap();
    let rules: Arc<dyn RulesSearch> = Arc::new(IndexRulesSearch::fts_only(pool.clone()));
    let notes: Arc<dyn NotesAccess> = Arc::new(StubNotes);
    let ai = AiSettings::new(
        client,
        rules,
        notes,
        AiStatus {
            available: true,
            tools: true,
            model: "m".into(),
        },
        Duration::from_secs(5),
        Duration::from_secs(20),
    );
    let state = AppState::new(
        pool.clone(),
        base_settings(),
        LoginRateLimiter::new(),
        IndexSettings::empty(),
        ai,
        NotesSettings::unconfigured(),
    )
    .unwrap();
    let app = TestApp {
        app: router(state),
        _dir: dir,
        pool: pool.clone(),
    };
    let s = owner_session(&app).await;
    let conv: i64 = new_conversation(&app, &s, None).await;
    let (status, _body) = send_message(&app, &s, conv, "cite something fake").await;
    assert_eq!(status, StatusCode::OK);
    let msgs = dnd_companion_http::chat::list_messages(&app.pool, conv)
        .await
        .unwrap();
    let citations = msgs[1].citations();
    assert_eq!(citations.len(), 1, "only the resolved one: {:?}", citations);
    assert_eq!(citations[0].name, "Testbolt");
    // Rendered partial: the fake ref stays plain text, no link for it.
    let (_, _, html) = send(
        &app,
        "GET",
        &format!("/chat/conversations/{conv}"),
        &[("cookie", &s.cookie)],
        Body::empty(),
    )
    .await;
    assert!(
        html.contains("[NotReal|XXX]"),
        "unresolved ref stays as text"
    );
    assert!(
        !html.contains("NotReal|XXX\" data-docs-link")
            && !html.contains("data-docs-link=\"/docs/2024/#notreal"),
        "{html}"
    );
    assert!(html.contains("data-docs-link=\"/docs/2024/spells.html#testbolt_test\""));
}

#[tokio::test]
async fn cross_user_isolation() {
    let client = MockLlm::new(vec![Ok(vec![
        StreamEvent::Delta("hi [Testbolt|TEST]".into()),
        StreamEvent::Done {
            finish_reason: "stop".into(),
        },
    ])]);
    let app = build_app_with_mock(client).await;
    let owner = owner_session(&app).await;
    let friend = friend_session(&app).await;
    let character_id = make_character(&app, owner.user_id).await;
    let conv = new_conversation(&app, &owner, Some(character_id)).await;
    let (status, _) = send_message(&app, &owner, conv, "secret plans about testbolt").await;
    assert_eq!(status, StatusCode::OK);

    // Friend cannot read, message, or approve in the owner's conversation.
    let (status, _, _) = send(
        &app,
        "GET",
        &format!("/chat/conversations/{conv}"),
        &[("cookie", &friend.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = send_json(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/message"),
        &friend.cookie,
        &friend.csrf,
        "{\"content\":\"hi\"}",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    if let Some(p) = proposals.first() {
        let (status, _, _) = send_form(
            &app,
            "POST",
            &format!("/chat/conversations/{conv}/proposals/{}/approve", p.id),
            &friend.cookie,
            &friend.csrf,
            "",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
    // Friend's search does not leak the owner's messages.
    let (status, _, body) = send(
        &app,
        "GET",
        "/chat/search?q=testbolt",
        &[("cookie", &friend.cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("secret plans"), "{body}");
    // Friend's own conversation list is empty of the owner's.
    let (_, _, body) = send(
        &app,
        "GET",
        "/chat",
        &[("cookie", &friend.cookie)],
        Body::empty(),
    )
    .await;
    assert!(!body.contains("secret plans"));
}

#[tokio::test]
async fn reject_proposal_applies_nothing() {
    let client = MockLlm::new(vec![
        Ok(vec![
            StreamEvent::Delta("Proposed.".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ]),
        Ok(vec![
            StreamEvent::ToolCalls(vec![ToolCall {
                id: "call-0".into(),
                name: "propose_sheet_patch".into(),
                arguments: serde_json::json!({
                    "summary": "rename",
                    "patches": [{"path": "name", "op": "set", "value": "NewName"}]
                }),
            }]),
            StreamEvent::Done {
                finish_reason: "tool_calls".into(),
            },
        ]),
    ]);
    let app = build_app_with_mock(client).await;
    let s = owner_session(&app).await;
    let character_id = make_character(&app, s.user_id).await;
    let (status, _, body) = send_form(
        &app,
        "POST",
        "/chat/conversations",
        &s.cookie,
        &s.csrf,
        &format!("character_id={character_id}"),
    )
    .await;
    let _ = status;
    assert_eq!(status, StatusCode::OK);
    let conv: i64 = body
        .split("<option value=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .and_then(|v| v.parse().ok())
        .unwrap();
    let (status, body) = send_message(&app, &s, conv, "rename me").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("event: proposal"), "{body}");
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    assert_eq!(proposals.len(), 1);
    let pid = proposals[0].id;
    let (status, _, body) = send_form(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/proposals/{pid}/reject"),
        &s.cookie,
        &s.csrf,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("rejected"), "{body}");
    let row = characters::get_character(&app.pool, s.user_id, character_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        row.sheet().unwrap().name,
        "Tester",
        "reject applies nothing"
    );
    assert_eq!(row.revision, 1);
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    assert_eq!(proposals[0].status, "rejected");
}

#[tokio::test]
async fn approve_after_revision_moved_conflicts() {
    let client = MockLlm::new(vec![
        Ok(vec![
            StreamEvent::Delta("Proposed.".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ]),
        Ok(vec![
            StreamEvent::ToolCalls(vec![ToolCall {
                id: "call-0".into(),
                name: "propose_sheet_patch".into(),
                arguments: serde_json::json!({
                    "summary": "rename",
                    "patches": [{"path": "name", "op": "set", "value": "NewName"}]
                }),
            }]),
            StreamEvent::Done {
                finish_reason: "tool_calls".into(),
            },
        ]),
    ]);
    let app = build_app_with_mock(client).await;
    let s = owner_session(&app).await;
    let character_id = make_character(&app, s.user_id).await;
    let (status, _, body) = send_form(
        &app,
        "POST",
        "/chat/conversations",
        &s.cookie,
        &s.csrf,
        &format!("character_id={character_id}"),
    )
    .await;
    let _ = status;
    assert_eq!(status, StatusCode::OK);
    let conv: i64 = body
        .split("<option value=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .and_then(|v| v.parse().ok())
        .unwrap();
    let (status, _) = send_message(&app, &s, conv, "rename me").await;
    assert_eq!(status, StatusCode::OK);
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    let pid = proposals[0].id;
    // Move the sheet forward (revision 1 → 2) behind the proposal's back.
    let row = characters::get_character(&app.pool, s.user_id, character_id)
        .await
        .unwrap()
        .unwrap();
    let mut sheet = row.sheet().unwrap();
    sheet.notes = "edited elsewhere".into();
    let outcome = characters::update_character_sheet_at_revision(
        &app.pool,
        s.user_id,
        character_id,
        1,
        &sheet,
    )
    .await
    .unwrap();
    assert_eq!(outcome, characters::UpdateOutcome::Updated);
    // Approve → 409 conflict, status failed, sheet untouched by the proposal.
    let (status, _, body) = send_form(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/proposals/{pid}/approve"),
        &s.cookie,
        &s.csrf,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(
        body.contains("revision moved") || body.contains("changed"),
        "{body}"
    );
    let row = characters::get_character(&app.pool, s.user_id, character_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.sheet().unwrap().name, "Tester");
    let proposals = dnd_companion_http::chat::list_proposals(&app.pool, conv)
        .await
        .unwrap();
    assert_eq!(proposals[0].status, "failed");
}

#[tokio::test]
async fn wizard_assist_returns_grounded_suggestions_with_citations() {
    let client = MockLlm::new(vec![Ok(vec![
        StreamEvent::Delta(
            "- Testbolt|TEST — a bolt of test energy\n- Testheal|TEST — mending".into(),
        ),
        StreamEvent::Done {
            finish_reason: "stop".into(),
        },
    ])]);
    let app = build_app_with_mock(client).await;
    let s = owner_session(&app).await;
    let (status, _, body) = send_form(
        &app,
        "POST",
        "/wizard/assist",
        &s.cookie,
        &s.csrf,
        "step=species&ruleset=2024&name=Aria&context=",
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Testbolt|TEST"), "{body}");
    assert!(
        body.contains("data-docs-link=\"/docs/2024/spells.html#testbolt_test\""),
        "{body}"
    );
    assert!(body.contains("data-fill-target=\"species\""), "{body}");
    // Bad step → 400.
    let (status, _, _) = send_form(
        &app,
        "POST",
        "/wizard/assist",
        &s.cookie,
        &s.csrf,
        "step=dice&ruleset=2024",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Bad ruleset → 400.
    let (status, _, _) = send_form(
        &app,
        "POST",
        "/wizard/assist",
        &s.cookie,
        &s.csrf,
        "step=species&ruleset=1999",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn wizard_assist_offline_keeps_manual_path_message() {
    let app = test_app(AiSettings::offline("test-model")).await;
    let s = owner_session(&app).await;
    let (status, _, body) = send_form(
        &app,
        "POST",
        "/wizard/assist",
        &s.cookie,
        &s.csrf,
        "step=class&ruleset=2024",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("offline"), "{body}");
    assert!(body.contains("manually"), "{body}");
}

async fn build_app_with_mock(client: Arc<MockLlm>) -> TestApp {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("t.db");
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&format!(
        "sqlite://{}?mode=rwc",
        db_path.display()
    ))
    .unwrap()
    .create_if_missing(true)
    .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
    .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .unwrap();
    reindex(
        &pool,
        &[SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap()],
        false,
    )
    .await
    .unwrap();
    let rules: Arc<dyn RulesSearch> = Arc::new(IndexRulesSearch::fts_only(pool.clone()));
    let notes: Arc<dyn NotesAccess> = Arc::new(StubNotes);
    let ai = AiSettings::new(
        client,
        rules,
        notes,
        AiStatus {
            available: true,
            tools: true,
            model: "mock-model".into(),
        },
        Duration::from_secs(5),
        Duration::from_secs(20),
    );
    let state = AppState::new(
        pool.clone(),
        base_settings(),
        LoginRateLimiter::new(),
        IndexSettings::empty(),
        ai,
        NotesSettings::unconfigured(),
    )
    .unwrap();
    TestApp {
        app: router(state),
        _dir: dir,
        pool,
    }
}
