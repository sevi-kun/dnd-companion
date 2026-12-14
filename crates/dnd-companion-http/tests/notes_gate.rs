//! M5 note-write gate route tests: the `write_note` chat tool produces a
//! pending proposal (never a write), the journal command and the sheet
//! mirror go through the same gate, approve performs the read-merge-write
//! against a wiremock SilverBullet (If-Match preconditions), conflicts are
//! surfaced, rejects write nothing, CSRF is enforced, and per-user
//! isolation holds.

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
    ToolCall,
};
use dnd_companion_ai::ports::{NoteExcerpt, NoteHit, NotesAccess, ToolError};
use dnd_companion_core::{Ruleset, Sheet};
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::characters;
use dnd_companion_http::state::{
    AiSettings, AiStatus, AppState, HttpSettings, IndexSettings, NotesSettings,
};
use dnd_companion_http::{CSRF_HEADER, router};
use dnd_companion_notes::rest::SilverBulletClient;
use tower::ServiceExt;
use url::Url;
use wiremock::matchers::{body_string, header, method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

const STRONG_PASSWORD: &str = "correct-horse-battery";
const BASE_CONTENT: &str = "# Journal — 2026-12-15\n\nold body";
const SB_TOKEN: &str = "test-sb-token";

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

/// A NotesAccess whose read_note answers with preset pages (the loop's
/// merge base); NotFound for anything else.
struct MockNotesAccess {
    pages: Vec<(&'static str, &'static str)>,
}

impl NotesAccess for MockNotesAccess {
    fn search_notes(&self, _q: &str, _l: u8) -> BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn read_note(&self, p: &str) -> BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
        let found = self
            .pages
            .iter()
            .find(|(page, _)| *page == p)
            .map(|(_, c)| NoteExcerpt {
                path: p.to_string(),
                content: c.to_string(),
            });
        Box::pin(async move {
            found.ok_or(ToolError::NotFound {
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

/// Wiremock-backed SilverBullet write seam.
fn sb_notes(server: &MockServer) -> NotesSettings {
    NotesSettings {
        client: Arc::new(
            SilverBulletClient::new(Url::parse(&server.uri()).unwrap(), Some(SB_TOKEN.into()))
                .unwrap(),
        ),
    }
}

async fn build_app(
    llm_scripts: Vec<Vec<StreamEvent>>,
    notes_pages: Vec<(&'static str, &'static str)>,
    notes: NotesSettings,
) -> TestApp {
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
    let ai = AiSettings::new(
        Arc::new(MockLlm {
            scripts: Mutex::new(llm_scripts),
        }),
        Arc::new(dnd_companion_ai::ports::NoRules),
        Arc::new(MockNotesAccess { pages: notes_pages }),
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
        notes,
    )
    .unwrap();
    TestApp {
        app: router(state),
        _dir: dir,
        pool,
    }
}

/// App with a wiremock SilverBullet behind the write seam.
async fn test_app(
    llm_scripts: Vec<Vec<StreamEvent>>,
    notes_pages: Vec<(&'static str, &'static str)>,
    sb: &MockServer,
) -> TestApp {
    build_app(llm_scripts, notes_pages, sb_notes(sb)).await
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

async fn login(app: &TestApp, username: &str, password: &str) -> String {
    // Login double-submit cookie + form token.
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
    // The body needs to go through the socket; the send helper is body-less,
    // so use a raw request with a body here.
    let mut builder = Request::builder()
        .method("POST")
        .uri("/login")
        .header("cookie", login_csrf_cookie.as_str())
        .header("content-type", "application/x-www-form-urlencoded");
    for (name, value) in [
        ("cookie", login_csrf_cookie.as_str()),
        ("content-type", "application/x-www-form-urlencoded"),
    ] {
        builder = builder.header(name, value);
    }
    let mut request = builder.body(Body::from(body)).unwrap();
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

async fn csrf_of(app: &TestApp, cookie: &str) -> String {
    let (_, _, body) = send(app, "GET", "/", &[("cookie", cookie)]).await;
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
    user_id: i64,
}

async fn session(app: &TestApp, username: &str, role: &str) -> Session {
    auth::create_user(&app.pool, username, STRONG_PASSWORD, role)
        .await
        .unwrap();
    let cookie = login(app, username, STRONG_PASSWORD).await;
    let csrf = csrf_of(app, &cookie).await;
    let user_id = auth::user_by_username(&app.pool, username)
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

async fn make_character(app: &TestApp, user_id: i64, name: &str) -> i64 {
    let sheet = Sheet::empty(Ruleset::V2024, name);
    characters::create_character(&app.pool, user_id, &sheet)
        .await
        .unwrap()
        .id
}

async fn new_conversation(app: &TestApp, s: &Session) -> i64 {
    let (status, _, body) = send(
        app,
        "POST",
        "/chat/conversations",
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body.split("<option value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse::<i64>().ok())
        .expect("conversation id")
}

async fn post_message(
    app: &TestApp,
    s: &Session,
    conv: i64,
    content: &str,
) -> (StatusCode, String) {
    let mut builder = Request::builder()
        .method("POST")
        .uri(format!("/chat/conversations/{conv}/message"))
        .header("cookie", s.cookie.as_str())
        .header(CSRF_HEADER, s.csrf.as_str())
        .header("content-type", "application/json");
    builder = builder.header("cookie", s.cookie.as_str());
    let mut request = builder
        .body(Body::from(
            serde_json::json!({ "content": content }).to_string(),
        ))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Extracts `data: {...}` payloads for one SSE event name.
fn sse_payloads(body: &str, event: &str) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in body.lines() {
        if let Some(name) = line.strip_prefix("event:") {
            current = Some(name.trim().to_string());
        } else if let Some(data) = line.strip_prefix("data:")
            && current.as_deref() == Some(event)
            && let Ok(value) = serde_json::from_str::<serde_json::Value>(data.trim())
        {
            out.push(value);
        }
    }
    out
}

async fn insert_pending_proposal(
    app: &TestApp,
    user_id: i64,
    path: &str,
    base: Option<&str>,
) -> i64 {
    sqlx::query(
        "INSERT INTO note_proposals (user_id, source, path, base_content, new_content, status, created_at) \
         VALUES (?, 'journal', ?, ?, 'proposed content', 'pending', '2026-12-15T12:00:00Z')",
    )
    .bind(user_id)
    .bind(path)
    .bind(base)
    .execute(&app.pool)
    .await
    .unwrap()
    .last_insert_rowid()
}

async fn proposal_status(app: &TestApp, id: i64) -> String {
    let row: (String,) = sqlx::query_as("SELECT status FROM note_proposals WHERE id = ?")
        .bind(id)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    row.0
}

// --- Tests -----------------------------------------------------------------------

/// The full chat write_note flow: the model's write_note becomes a pending
/// proposal (SSE event + card), the approve performs the read-merge-write
/// (If-Match against the re-read revision), CSRF is enforced, and a
/// re-approve is a 409.
#[tokio::test]
async fn chat_write_note_proposal_is_gated_end_to_end() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.fs/journal%2F2026-12-15.md"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-1")
                .set_body_string(BASE_CONTENT),
        )
        .mount(&sb)
        .await;
    Mock::given(method("PUT"))
        .and(path("/.fs/journal%2F2026-12-15.md"))
        .and(header("if-match", "rev-1"))
        .and(header(
            "authorization",
            format!("Bearer {SB_TOKEN}").as_str(),
        ))
        .and(body_string("# Journal — 2026-12-15\n\nnew body"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-2")
                .set_body_string("ok"),
        )
        .expect(1)
        .mount(&sb)
        .await;

    let app = test_app(
        vec![
            // consumed last: the final answer
            vec![
                StreamEvent::Delta("Noted.".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ],
            // consumed first: the write_note tool call
            vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "write_note".into(),
                    arguments: serde_json::json!({
                        "path": "journal/2026-12-15.md",
                        "content": "# Journal — 2026-12-15\n\nnew body"
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ],
        ],
        vec![("journal/2026-12-15.md", BASE_CONTENT)],
        &sb,
    )
    .await;
    let s = session(&app, "owner", "owner").await;
    let conv = new_conversation(&app, &s).await;

    let (status, body) = post_message(&app, &s, conv, "please journal the plan").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let events = sse_payloads(&body, "noteproposal");
    assert_eq!(events.len(), 1, "exactly one noteproposal event: {body}");
    assert_eq!(events[0]["path"], "journal/2026-12-15.md");
    assert_eq!(events[0]["status"], "pending");
    let proposal_id = events[0]["id"].as_i64().unwrap();

    // The messages partial renders the card with the path + source label.
    let (status, _, body) = send(
        &app,
        "GET",
        &format!("/chat/conversations/{conv}"),
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(&format!("note-proposal-{proposal_id}")));
    assert!(body.contains("journal/2026-12-15.md"));
    assert!(body.contains("AI note write"));

    // Approve without CSRF → 403, nothing reaches SilverBullet.
    let (status, _, _) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{proposal_id}/approve"),
        &[("cookie", s.cookie.as_str())],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(proposal_status(&app, proposal_id).await, "pending");

    // Approve with CSRF → read-merge-write (If-Match rev-1 on the PUT).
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

    // Re-approve → 409 (already decided).
    let (status, _, _) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{proposal_id}/approve"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
}

/// A rejected note proposal writes nothing (wiremock asserts zero PUTs).
#[tokio::test]
async fn reject_note_proposal_writes_nothing() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.fs/characters%2Fhero.md"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-1")
                .set_body_string("# Hero\nold"),
        )
        .mount(&sb)
        .await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&sb)
        .await;

    let app = test_app(
        vec![
            vec![
                StreamEvent::Delta("done".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ],
            vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "write_note".into(),
                    arguments: serde_json::json!({
                        "path": "characters/hero.md",
                        "content": "# Hero\nnew"
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ],
        ],
        vec![("characters/hero.md", "# Hero\nold")],
        &sb,
    )
    .await;
    let s = session(&app, "owner", "owner").await;
    let conv = new_conversation(&app, &s).await;
    let (status, body) = post_message(&app, &s, conv, "update the hero page").await;
    assert_eq!(status, StatusCode::OK);
    let id = sse_payloads(&body, "noteproposal")[0]["id"]
        .as_i64()
        .unwrap();

    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{id}/reject"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("rejected"));
    assert!(body.contains("nothing was written"));
    assert_eq!(proposal_status(&app, id).await, "rejected");
}

/// The "journal this session" command digests the conversation into a
/// dated journal page proposal; approving creates the page (If-None-Match).
#[tokio::test]
async fn journal_command_creates_gated_proposal() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path_regex(r"^/\.fs/journal%2F.*$"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&sb)
        .await;

    let app = test_app(
        vec![vec![
            StreamEvent::Delta("The dragon fled.".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ]],
        vec![],
        &sb,
    )
    .await;
    let s = session(&app, "owner", "owner").await;
    let _character = make_character(&app, s.user_id, "Aria").await;
    let conv = new_conversation(&app, &s).await;
    let (status, _) = post_message(&app, &s, conv, "we fought the dragon").await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/journal"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("Journal this session"));
    let note_path = body
        .split("class=\"code-chip\">")
        .nth(1)
        .and_then(|rest| rest.split('<').next())
        .unwrap()
        .to_string();
    assert!(note_path.starts_with("journal/"), "path was {note_path}");
    assert!(note_path.ends_with(".md"));
    // The digest contains the chat exchange as an addition.
    assert!(body.contains("+## Session"));
    assert!(body.contains("+- **user**: we fought the dragon"));
    let id: i64 = body
        .split("id=\"note-proposal-")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .and_then(|v| v.parse().ok())
        .unwrap();

    // Approve: a creation write (If-None-Match: *) reaches the space.
    Mock::given(method("PUT"))
        .and(path(format!("/.fs/{}", note_path.replace('/', "%2F"))))
        .and(header("if-none-match", "*"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-1")
                .set_body_string("ok"),
        )
        .expect(1)
        .mount(&sb)
        .await;
    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{id}/approve"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("applied"));
}

/// The sheet mirror proposes `characters/<slug>.md` for the character.
#[tokio::test]
async fn mirror_note_proposes_markdown_page() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.fs/characters%2Faria-of-dale.md"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&sb)
        .await;

    let app = test_app(vec![], vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;
    let character = make_character(&app, s.user_id, "Aria of Dale").await;

    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/characters/{character}/mirror-note"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("characters/aria-of-dale.md"), "{body}");
    assert!(body.contains("Sheet mirror"));
    assert_eq!(
        proposal_status(
            &app,
            body.split("id=\"note-proposal-")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .and_then(|v| v.parse().ok())
                .unwrap()
        )
        .await,
        "pending"
    );
}

/// A conflicting base (the page changed since the proposal) is surfaced —
/// 409, failed, and the wiremock asserts zero PUTs.
#[tokio::test]
async fn conflicting_note_write_is_surfaced_not_overwritten() {
    let sb = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.fs/journal%2F2026-12-15.md"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-9")
                .set_body_string("# Journal — 2026-12-15\n\nSOMEONE ELSE EDITED"),
        )
        .mount(&sb)
        .await;
    Mock::given(method("PUT"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&sb)
        .await;

    let app = test_app(vec![], vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;
    let id =
        insert_pending_proposal(&app, s.user_id, "journal/2026-12-15.md", Some(BASE_CONTENT)).await;
    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{id}/approve"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert!(body.contains("changed since this proposal"));
    assert_eq!(proposal_status(&app, id).await, "failed");
}

/// Cross-user isolation: another user's note proposal is a 404 for both
/// approve and reject.
#[tokio::test]
async fn note_proposals_are_user_scoped() {
    let sb = MockServer::start().await;
    let app = test_app(vec![], vec![], &sb).await;
    let owner = session(&app, "owner", "owner").await;
    let friend = session(&app, "friend", "friend").await;
    let id = insert_pending_proposal(&app, owner.user_id, "journal/x.md", None).await;
    for uri in [
        format!("/notes-proposals/{id}/approve"),
        format!("/notes-proposals/{id}/reject"),
    ] {
        let (status, _, _) = send(
            &app,
            "POST",
            &uri,
            &[
                ("cookie", friend.cookie.as_str()),
                (CSRF_HEADER, friend.csrf.as_str()),
            ],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri} must be a 404");
    }
    // The owner can still decide it.
    let (status, _, _) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{id}/reject"),
        &[
            ("cookie", owner.cookie.as_str()),
            (CSRF_HEADER, owner.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

/// Defense in depth (CWE-22): a stored path that fails the jail is never
/// sent upstream, even though rows are written by us.
#[tokio::test]
async fn stored_bad_path_is_never_sent_upstream() {
    let sb = MockServer::start().await;
    let app = test_app(vec![], vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;
    let id = insert_pending_proposal(&app, s.user_id, "../evil.md", None).await;
    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/notes-proposals/{id}/approve"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(proposal_status(&app, id).await, "failed");
}

/// An unreachable notes stack fails closed: the journal command answers
/// 503 and records no proposal row.
#[tokio::test]
async fn notes_unavailable_fails_closed() {
    // A guaranteed-closed endpoint: port 9 (discard) on loopback refuses
    // connections in this environment (the same convention as the other
    // tests' "unreachable" upstreams).
    let dead_uri = "http://127.0.0.1:9".to_string();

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
    let notes = NotesSettings {
        client: Arc::new(
            SilverBulletClient::new(Url::parse(&dead_uri).unwrap(), Some(SB_TOKEN.into())).unwrap(),
        ),
    };
    let app = build_app(vec![], vec![], notes).await;
    let s = session(&app, "owner", "owner").await;
    let conv = new_conversation(&app, &s).await;
    let (status, _, body) = send(
        &app,
        "POST",
        &format!("/chat/conversations/{conv}/journal"),
        &[
            ("cookie", s.cookie.as_str()),
            (CSRF_HEADER, s.csrf.as_str()),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM note_proposals")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count.0, 0);
}

/// A write_note tool call with a traversal path records no proposal and
/// reports a non-fatal tool error to the model.
#[tokio::test]
async fn bad_write_note_path_records_no_proposal() {
    let sb = MockServer::start().await;
    let app = test_app(
        vec![
            vec![
                StreamEvent::Delta("ok".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ],
            vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "write_note".into(),
                    arguments: serde_json::json!({
                        "path": "../outside.md",
                        "content": "nope"
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ],
        ],
        vec![],
        &sb,
    )
    .await;
    let s = session(&app, "owner", "owner").await;
    let conv = new_conversation(&app, &s).await;
    let (status, body) = post_message(&app, &s, conv, "write outside").await;
    assert_eq!(status, StatusCode::OK);
    assert!(sse_payloads(&body, "noteproposal").is_empty());
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM note_proposals")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count.0, 0);
}

/// The pending-writes area of the chat panel lists undecided proposals.
#[tokio::test]
async fn pending_note_proposals_render_in_chat_panel() {
    let sb = MockServer::start().await;
    let app = test_app(vec![], vec![], &sb).await;
    let s = session(&app, "owner", "owner").await;
    let id = insert_pending_proposal(&app, s.user_id, "journal/2026-12-15.md", Some("old")).await;
    let (status, _, body) = send(&app, "GET", "/chat", &[("cookie", s.cookie.as_str())]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Pending note writes"), "{body}");
    assert!(body.contains(&format!("note-proposal-{id}")));
    // A second user does not see them.
    let friend = session(&app, "friend", "friend").await;
    let (_, _, body) = send(&app, "GET", "/chat", &[("cookie", friend.cookie.as_str())]).await;
    assert!(!body.contains(&format!("note-proposal-{id}")));
}
