//! M6 extension route tests (issue #6): the encounter/prep view's composed
//! page flows through the note-proposal approval gate (nothing is written
//! before approval; approve performs the read-merge-write against a
//! wiremock SilverBullet), unknown refs are rejected (canonicalized page
//! content only), per-user isolation holds, and the index-backed picker
//! endpoint (#60) answers ruleset-scoped, preset-filtered refs.
//! The chat "save this to notes" snippet command is covered here too:
//! it produces a gated proposal of the last assistant message and never
//! writes directly.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use dnd_companion_ai::client::{
    BoxFuture, BoxStream, ChatRequest, LlmClient, LlmError, ModelCapabilities, StreamEvent,
};
use dnd_companion_ai::ports::{NoteExcerpt, NoteHit, NotesAccess, ToolError};
use dnd_companion_core::Ruleset;
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::state::{
    AiSettings, AiStatus, AppState, HttpSettings, IndexSettings, NotesSettings,
};
use dnd_companion_http::{CSRF_HEADER, router};
use dnd_companion_index::provider::SourceProvider;
use dnd_companion_index::reindex;
use dnd_companion_notes::rest::SilverBulletClient;
use sqlx::Row;
use tower::ServiceExt;
use url::Url;
use wiremock::matchers::{method, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STRONG_PASSWORD: &str = "correct-horse-battery";
const SB_TOKEN: &str = "test-sb-token";
const FIXTURE_2014: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../dnd-companion-index/tests/fixtures/rules-2014"
);

// --- Mocks -----------------------------------------------------------------------

struct MockLlm {
    scripts: Mutex<Vec<Vec<StreamEvent>>>,
}

impl LlmClient for MockLlm {
    fn capabilities(&self) -> BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
        Box::pin(async { Ok(ModelCapabilities { tools: true }) })
    }
    fn chat_stream(&self, _req: ChatRequest) -> BoxStream<'static, Result<StreamEvent, LlmError>> {
        let script = self.scripts.lock().unwrap().pop().unwrap_or_else(|| {
            vec![StreamEvent::Done {
                finish_reason: "stop".into(),
            }]
        });
        Box::pin(futures::stream::iter(script.into_iter().map(Ok)))
    }
    fn embed(&self, _input: &[String]) -> BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
        Box::pin(async { Ok(vec![]) })
    }
}

struct MockNotesAccess;

impl NotesAccess for MockNotesAccess {
    fn search_notes(&self, _q: &str, _l: u8) -> BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn read_note(&self, _p: &str) -> BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
        Box::pin(async {
            Err(ToolError::NotFound {
                tool: "read_note".into(),
                message: "not found".into(),
            })
        })
    }
}

// --- Harness ----------------------------------------------------------------------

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

fn sb_notes(server: &MockServer) -> NotesSettings {
    NotesSettings {
        client: Arc::new(
            SilverBulletClient::new(Url::parse(&server.uri()).unwrap(), Some(SB_TOKEN.into()))
                .unwrap(),
        ),
    }
}

/// App with an INDEXED rules index (the synthetic 5etools fixture) —
/// the picker and encounter canonicalization need real rows.
async fn test_app(llm_scripts: Vec<Vec<StreamEvent>>, sb: &MockServer) -> TestApp {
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
    let providers = vec![SourceProvider::new(FIXTURE_2014, Ruleset::V2014, "test-2014").unwrap()];
    reindex(&pool, &providers, false).await.unwrap();
    let ai = AiSettings::new(
        Arc::new(MockLlm {
            scripts: Mutex::new(llm_scripts),
        }),
        Arc::new(dnd_companion_ai::ports::NoRules),
        Arc::new(MockNotesAccess),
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
        IndexSettings {
            providers,
            embeddings_enabled: false,
        },
        ai,
        sb_notes(sb),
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
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::empty()).unwrap();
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

async fn send_body(
    app: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: String,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::from(body)).unwrap();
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

async fn login(app: &TestApp, username: &str, password: &str) -> String {
    let (_, headers, body) = send(app, "GET", "/login", &[]).await;
    let login_csrf_cookie = headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap_or_default()
        .to_string();
    let form_token = body
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string();
    let body = format!("username={username}&password={password}&csrf_token={form_token}");
    let mut request = Request::builder()
        .method("POST")
        .uri("/login")
        .header("cookie", login_csrf_cookie.as_str())
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    response
        .headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap_or_default()
        .to_string()
}

async fn csrf_of(app: &TestApp, cookie: &str, uri: &str) -> String {
    let (_, _, body) = send(app, "GET", uri, &[("cookie", cookie)]).await;
    body.split("hx-headers='")
        .nth(1)
        .and_then(|rest| rest.split("X-CSRF-Token\": \"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string()
}

struct Session {
    cookie: String,
    csrf: String,
}

async fn session(app: &TestApp, username: &str, role: &str) -> Session {
    auth::create_user(&app.pool, username, STRONG_PASSWORD, role)
        .await
        .unwrap();
    let cookie = login(app, username, STRONG_PASSWORD).await;
    let csrf = csrf_of(app, &cookie, "/encounter").await;
    Session { cookie, csrf }
}

async fn proposal_status(app: &TestApp, id: i64) -> String {
    let row = sqlx::query("SELECT status FROM note_proposals WHERE id = ?")
        .bind(id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    row.get::<String, _>("status")
}

fn proposal_id_of(body: &str) -> i64 {
    body.split("id=\"note-proposal-")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse::<i64>().ok())
        .expect("note proposal id in the card")
}

// --- The encounter view ------------------------------------------------------------

/// The encounter page's composed markdown flows through the gate exactly
/// like journal and mirror: propose → pending, ZERO writes to the space,
/// approve → the page is written (read-merge-write), notesUpdated fires.
#[tokio::test]
async fn encounter_page_is_gated_and_canonicalized() {
    let sb = MockServer::start().await;
    // The page must be absent at proposal time (read → 404).
    Mock::given(method("GET"))
        .and(path_regex(r"^/\.fs/encounters%2F.*\.md$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&sb)
        .await;
    // Any PUT succeeds (the write the approve performs).
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&sb)
        .await;
    let put_count = || async {
        sb.received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .count()
    };

    let app = test_app(vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;

    // The page renders for an authenticated user.
    let (status, _, body) = send(&app, "GET", "/encounter", &[("cookie", s.cookie.as_str())]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Encounter prep"));
    assert!(body.contains("/encounter/propose"));

    // Propose: one fixture monster + one fixture spell ref (picker shape).
    let form = "title=The%20count%20house%20heist&ruleset=2014&note=Scout%20first.&refs=%5B%22Aether%20Hound%7CTEST%22%2C%22Zephyr%20Bolt%7CTEST%22%5D";
    let (status, _, body) = send_body(
        &app,
        "POST",
        "/encounter/propose",
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        form.to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Encounter page"), "{body}");
    let proposal_id = proposal_id_of(&body);
    assert_eq!(proposal_status(&app, proposal_id).await, "pending");

    // The card previews the canonicalized content (index names, grouped).
    assert!(body.contains("Aether Hound (TEST)"));
    assert!(body.contains("Zephyr Bolt (TEST)"));
    // No dice anywhere on the composed page.
    assert!(!body.contains("1d6"));

    // NOTHING is written before approval: zero PUTs so far.
    assert_eq!(put_count().await, 0, "no write before approval");

    // Approve → written (read-merge-write: the 404 read above stands for
    // the merge base; the gate re-reads, then PUTs).
    let (status, headers, body) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{proposal_id}/approve"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("applied"));
    assert_eq!(
        headers.get("hx-trigger").and_then(|v| v.to_str().ok()),
        Some("{\"notesUpdated\":true}")
    );
    assert_eq!(proposal_status(&app, proposal_id).await, "applied");
    assert_eq!(put_count().await, 1, "exactly one write on approval");
}

/// Unknown refs are rejected (CWE-22: the page only ever carries
/// index-canonicalized names); malformed input is a 400.
#[tokio::test]
async fn encounter_rejects_unknown_refs_and_bad_input() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&sb)
        .await;
    let app = test_app(vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;

    let post = |form: String| {
        let app = &app;
        let cookie = s.cookie.clone();
        let csrf = s.csrf.clone();
        async move {
            send_body(
                app,
                "POST",
                "/encounter/propose",
                &[
                    ("cookie", cookie.as_str()),
                    (CSRF_HEADER, csrf.as_str()),
                    ("content-type", "application/x-www-form-urlencoded"),
                ],
                form,
            )
            .await
        }
    };

    // Unknown ref → 422, nothing persisted.
    let (status, _, body) = post("title=t&ruleset=2014&refs=%5B%22Nope%7CTEST%22%5D".into()).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(body.contains("Nope|TEST"));

    // Bad ruleset → 400.
    let (status, _, _) = post("title=t&ruleset=1999&refs=%5B%5D".into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Malformed refs JSON → 400.
    let (status, _, _) = post("title=t&ruleset=2014&refs=not-json".into()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Over-long ref list → 422.
    let many: Vec<String> = (0..51)
        .map(|_| "\"Zephyr Bolt|TEST\"".to_string())
        .collect();
    let form = format!("title=t&ruleset=2014&refs=[{}]", many.join(","));
    let (status, _, _) = post(form).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // CSRF is enforced centrally: without the header → 403.
    let (status, _, _) = send_body(
        &app,
        "POST",
        "/encounter/propose",
        &[("cookie", s.cookie.as_str())],
        "title=t&ruleset=2014&refs=[]".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Unauthenticated → login redirect, nothing leaked.
    let (status, headers, _) = send(&app, "GET", "/encounter", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|l| l.starts_with("/login"))
    );
}

/// Another user cannot approve (or even see) someone else's encounter
/// proposal: 404 semantics (ADR-004 isolation).
#[tokio::test]
async fn encounter_proposals_are_user_scoped() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/\.fs/.*$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&sb)
        .await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&sb)
        .await;
    let app = test_app(vec![], &sb).await;
    let a = session(&app, "alice", "friend").await;
    let b = session(&app, "bob", "friend").await;

    let (status, _, body) = send_body(
        &app,
        "POST",
        "/encounter/propose",
        &[
            ("cookie", a.cookie.as_str()),
            (CSRF_HEADER, a.csrf.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        "title=t&ruleset=2014&refs=%5B%22Aether%20Hound%7CTEST%22%5D".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let proposal_id = proposal_id_of(&body);

    // Bob cannot approve Alice's proposal (404, nothing written).
    let (status, _, _) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{proposal_id}/approve"),
        &[
            ("cookie", b.cookie.as_str()),
            (CSRF_HEADER, b.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(proposal_status(&app, proposal_id).await, "pending");
}

// --- The picker endpoint (#60) --------------------------------------------------------

#[tokio::test]
async fn picker_endpoint_answers_ruleset_scoped_refs() {
    let sb = MockServer::start().await;
    let app = test_app(vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;

    // Spell preset: finds the fixture spell, carries the canonical ref.
    let (status, _, body) = send(
        &app,
        "GET",
        "/rules/pick?q=zephyr&ruleset=2014&field=spells",
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("\"ref\":\"Zephyr Bolt|TEST\""), "{body}");
    assert!(
        !body.contains("monster"),
        "spell preset must exclude monsters: {body}"
    );

    // Monster preset: finds the fixture monster, excludes spells.
    let (status, _, body) = send(
        &app,
        "GET",
        "/rules/pick?q=aether&ruleset=2014&field=monsters",
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("\"ref\":\"Aether Hound|TEST\""), "{body}");
    assert!(
        !body.contains("spell"),
        "monster preset must exclude spells: {body}"
    );

    // Ruleset scoping: the 2014 fixture must not leak into 2024.
    let (status, _, body) = send(
        &app,
        "GET",
        "/rules/pick?q=aether&ruleset=2024&field=monsters",
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.trim(), "[]", "no 2024 fixture entities: {body}");

    // Unknown preset → 400 (fixed server-side registry); bad ruleset → 400.
    let (status, _, _) = send(
        &app,
        "GET",
        "/rules/pick?q=x&ruleset=2014&field=dragons",
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = send(
        &app,
        "GET",
        "/rules/pick?q=x&ruleset=1999&field=spells",
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Empty query → empty list (the picker degrades to manual entry).
    let (status, _, body) = send(
        &app,
        "GET",
        "/rules/pick?q=&ruleset=2014&field=spells",
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.trim(), "[]");

    // Unauthenticated → login redirect.
    let (status, _, _) = send(
        &app,
        "GET",
        "/rules/pick?q=x&ruleset=2014&field=spells",
        &[],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

// --- The chat snippet command --------------------------------------------------------

/// `/save` saves the LAST ASSISTANT MESSAGE as a gated snippet proposal:
/// pending first, zero writes, approve → written. Deterministic (no LLM
/// in the command itself — the mock only produced the message).
#[tokio::test]
async fn snippet_command_saves_the_last_assistant_message_through_the_gate() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/\.fs/snippets%2F.*\.md$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&sb)
        .await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&sb)
        .await;
    let put_count = || async {
        sb.received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.method.as_str() == "PUT")
            .count()
    };

    let app = test_app(
        vec![vec![
            StreamEvent::Delta("The count house is guarded by two jesters.".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ]],
        &sb,
    )
    .await;
    let s = session(&app, "owner", "owner").await;

    // Create a conversation and one assistant turn through the chat route.
    let (status, _, body) = send_body(
        &app,
        "POST",
        "/chat/conversations",
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        "character_id=".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let conv: i64 = body
        .split("<option value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse::<i64>().ok())
        .expect("conversation id");
    let (status, _, body) = send_body(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/message"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/json"),
        ],
        serde_json::json!({"content": "summarize the heist target"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        body.contains("done"),
        "the SSE stream must complete: {body}"
    );

    // The snippet command: propose the last assistant message.
    let (status, _, body) = send_body(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/snippet"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/json"),
        ],
        serde_json::json!({"title": "heist target"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Chat snippet"), "{body}");
    assert!(body.contains("snippets/"), "server-generated path: {body}");
    let proposal_id = proposal_id_of(&body);
    assert_eq!(proposal_status(&app, proposal_id).await, "pending");

    // The proposal content carries the assistant's message text.
    let row = sqlx::query("SELECT path, new_content FROM note_proposals WHERE id = ?")
        .bind(proposal_id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let path: String = row.get("path");
    let content: String = row.get("new_content");
    assert!(path.starts_with("snippets/2"));
    assert!(content.contains("two jesters"));

    // Nothing written before approval.
    assert_eq!(put_count().await, 0, "no write before approval");
    assert_eq!(proposal_status(&app, proposal_id).await, "pending");

    // Approve → written.
    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{proposal_id}/approve"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("applied"));
    assert_eq!(proposal_status(&app, proposal_id).await, "applied");
    assert_eq!(put_count().await, 1, "exactly one write on approval");
}

/// A conversation without an assistant message has nothing to save: 422.
#[tokio::test]
async fn snippet_without_an_assistant_message_is_rejected() {
    let sb = MockServer::start().await;
    let app = test_app(vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;

    let (status, _, body) = send_body(
        &app,
        "POST",
        "/chat/conversations",
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        "character_id=".to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let conv: i64 = body
        .split("<option value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse::<i64>().ok())
        .expect("conversation id");

    let (status, _, body) = send_body(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/snippet"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/json"),
        ],
        serde_json::json!({"title": "x"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");

    // Another user's conversation → 404 (isolation).
    let other = session(&app, "mallory", "friend").await;
    let (status, _, _) = send_body(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/snippet"),
        &[
            ("cookie", other.cookie.as_str()),
            (CSRF_HEADER, other.csrf.as_str()),
            ("content-type", "application/json"),
        ],
        serde_json::json!({"title": "x"}).to_string(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
