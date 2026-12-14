//! Integration tests for the notes stack against wiremock servers (spec §9):
//! the SilverBullet file-CRUD REST client (read/merge-write protocol,
//! preconditions, conflicts, path jail) and the silverbullet-mcp client
//! (JSON-RPC handshake, both response shapes, error mapping).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use dnd_companion_ai::ports::{NoteExcerpt, NotesAccess, ToolError};
use dnd_companion_notes::access::McpNotes;
use dnd_companion_notes::error::NotesError;
use dnd_companion_notes::mcp::{McpClient, SilverBulletMcp};
use dnd_companion_notes::rest::{NotesClient, SilverBulletClient, WritePrecondition};
use serde_json::{Value, json};
use url::Url;
use wiremock::matchers::{body_partial_json, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "test-sb-token";

fn sb_client(server: &MockServer) -> SilverBulletClient {
    SilverBulletClient::new(
        Url::parse(&format!("{}/notes", server.uri())).unwrap(),
        Some(TOKEN.into()),
    )
    .unwrap()
}

// --- REST client ---------------------------------------------------------------

#[tokio::test]
async fn read_page_returns_content_and_revision() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/notes/.fs/journal%2F2026-12-15.md"))
        .and(header("authorization", format!("Bearer {TOKEN}").as_str()))
        .and(header("x-sync-mode", "true"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-7")
                .set_body_string("# Journal"),
        )
        .mount(&server)
        .await;
    let client = sb_client(&server);
    let snapshot = client.read_page("journal/2026-12-15.md").await.unwrap();
    let snapshot = snapshot.expect("page exists");
    assert_eq!(snapshot.content, "# Journal");
    assert_eq!(snapshot.revision.as_deref(), Some("rev-7"));
}

#[tokio::test]
async fn read_page_missing_is_none() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/notes/.fs/characters%2Fnone.md"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    let client = sb_client(&server);
    assert!(
        client
            .read_page("characters/none.md")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn read_page_auth_failure_maps_to_auth() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/notes/.fs/a.md"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let client = sb_client(&server);
    assert!(matches!(
        client.read_page("a.md").await,
        Err(NotesError::Auth { status: 401 })
    ));
}

#[tokio::test]
async fn write_page_create_only_sends_if_none_match() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/notes/.fs/characters%2Fhero.md"))
        .and(header("if-none-match", "*"))
        .and(header("content-type", "text/markdown"))
        .and(header("x-sync-mode", "true"))
        .and(wiremock::matchers::body_string("# Hero"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("x-silverbullet-revision", "rev-1")
                .set_body_string("ok"),
        )
        .mount(&server)
        .await;
    let client = sb_client(&server);
    let rev = client
        .write_page(
            "characters/hero.md",
            "# Hero",
            WritePrecondition::CreateOnly,
        )
        .await
        .unwrap();
    assert_eq!(rev.as_deref(), Some("rev-1"));
}

#[tokio::test]
async fn write_page_match_revision_sends_if_match_and_maps_conflict() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/notes/.fs/journal%2Fday.md"))
        .and(header("if-match", "rev-7"))
        .respond_with(ResponseTemplate::new(412).set_body_string("conflict"))
        .mount(&server)
        .await;
    let client = sb_client(&server);
    let err = client
        .write_page(
            "journal/day.md",
            "new",
            WritePrecondition::MatchRevision("rev-7".into()),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, NotesError::Conflict { .. }));
}

#[tokio::test]
async fn write_page_rejects_oversized_content_without_request() {
    let server = MockServer::start().await;
    let client = sb_client(&server);
    let big = "x".repeat(dnd_companion_notes::rest::MAX_WRITE_BYTES + 1);
    assert!(matches!(
        client
            .write_page("a.md", &big, WritePrecondition::Unconditional)
            .await,
        Err(NotesError::TooLarge { .. })
    ));
    // No request was made.
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

#[tokio::test]
async fn invalid_paths_never_become_requests() {
    let server = MockServer::start().await;
    let client = sb_client(&server);
    for bad in ["../x.md", "/abs.md", "a//b.md", "no-ext"] {
        assert!(matches!(
            client.read_page(bad).await,
            Err(NotesError::InvalidPath(_))
        ));
        assert!(matches!(
            client
                .write_page(bad, "c", WritePrecondition::Unconditional)
                .await,
            Err(NotesError::InvalidPath(_))
        ));
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

#[tokio::test]
async fn missing_token_fails_closed() {
    let server = MockServer::start().await;
    let client = SilverBulletClient::new(Url::parse(&server.uri()).unwrap(), None).unwrap();
    assert!(matches!(
        client.read_page("a.md").await,
        Err(NotesError::Auth { .. })
    ));
    assert!(matches!(
        client
            .write_page("a.md", "c", WritePrecondition::Unconditional)
            .await,
        Err(NotesError::Auth { .. })
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

// --- MCP client ------------------------------------------------------------------

fn mcp_client(server: &MockServer) -> Arc<SilverBulletMcp> {
    Arc::new(
        SilverBulletMcp::new(
            Url::parse(&server.uri()).unwrap(),
            Some("test-mcp-token".into()),
        )
        .unwrap(),
    )
}

fn rpc_result(result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": 99, "result": result }).to_string()
}

#[tokio::test]
async fn mcp_call_initializes_then_calls_tool() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .and(header("authorization", "Bearer test-mcp-token"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("mcp-session-id", "sess-1")
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"silverbullet-mcp","version":"1.3.0"}}}).to_string(),
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .and(header("mcp-session-id", "sess-1"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(rpc_result(json!({
                    "content": [{"type":"text","text":"ok"}],
                    "structuredContent": {"content": "# Page"},
                    "isError": false
                }))),
        )
        .mount(&server)
        .await;
    // notifications/initialized: any 2xx is fine (the client ignores it).
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;

    let client = mcp_client(&server);
    let result = client
        .call_tool("read-note", json!({"filename": "a.md"}))
        .await
        .unwrap();
    assert!(!result.is_error);
    assert_eq!(result.text, "ok");
    assert_eq!(result.structured.as_ref().unwrap()["content"], "# Page");

    // Second call reuses the session (no second initialize).
    let _ = client
        .call_tool("read-note", json!({"filename": "b.md"}))
        .await;
    let requests = server.received_requests().await.unwrap();
    let initializes = requests
        .iter()
        .filter(|r| {
            let body = String::from_utf8_lossy(&r.body);
            body.contains("initialize") && !body.contains("notifications")
        })
        .count();
    assert_eq!(initializes, 1, "initialize must run exactly once");
}

#[tokio::test]
async fn mcp_parses_sse_response_shape() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"sb"}}}).to_string(),
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/event-stream")
                .set_body_string(concat!(
                    ": ping\n\n",
                    "event: message\n",
                    "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"found 2\"}],\"isError\":false}}\n\n"
                )),
        )
        .mount(&server)
        .await;
    let client = mcp_client(&server);
    let result = client
        .call_tool("search-notes", json!({"query": "x"}))
        .await
        .unwrap();
    assert_eq!(result.text, "found 2");
}

#[tokio::test]
async fn mcp_tool_error_result_is_not_a_transport_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(rpc_result(json!({
                    "content": [{"type":"text","text":"Failed to read note: 404 not found"}],
                    "isError": true
                }))),
        )
        .mount(&server)
        .await;
    // The initialize mock above also answers initialize (same generic mock).
    let client = mcp_client(&server);
    let result = client
        .call_tool("read-note", json!({"filename": "x.md"}))
        .await
        .unwrap();
    assert!(result.is_error);
    assert!(result.text.contains("404"));
}

#[tokio::test]
async fn mcp_auth_failure_and_jsonrpc_error_map_cleanly() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;
    let client = mcp_client(&server);
    assert!(matches!(
        client.call_tool("read-note", json!({})).await,
        Err(NotesError::Auth { .. })
    ));

    let server2 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}).to_string(),
                ),
        )
        .mount(&server2)
        .await;
    let client2 = mcp_client(&server2);
    assert!(matches!(
        client2.call_tool("read-note", json!({})).await,
        Err(NotesError::Upstream { .. })
    ));
}

// --- NotesAccess over MCP ---------------------------------------------------------

struct RecordedMcp {
    calls: std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>,
    respond_with: Value,
    is_error: bool,
    error_text: String,
}

impl McpClient for RecordedMcp {
    fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> dnd_companion_ai::BoxFuture<'_, Result<dnd_companion_notes::mcp::McpToolResult, NotesError>>
    {
        let name = name.to_string();
        if let Ok(mut calls) = self.calls.lock() {
            calls.push((name, arguments));
        }
        let structured = self.respond_with.clone();
        let is_error = self.is_error;
        let error_text = self.error_text.clone();
        Box::pin(async move {
            if is_error {
                return Ok(dnd_companion_notes::mcp::McpToolResult {
                    text: error_text,
                    structured: None,
                    is_error: true,
                });
            }
            let text = structured
                .get("content")
                .and_then(|c| c.as_str())
                .unwrap_or_default()
                .to_string();
            Ok(dnd_companion_notes::mcp::McpToolResult {
                text,
                structured: Some(structured),
                is_error: false,
            })
        })
    }
}

impl RecordedMcp {
    fn new(respond_with: Value) -> Self {
        RecordedMcp {
            calls: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            respond_with,
            is_error: false,
            error_text: String::new(),
        }
    }
    fn error(_respond_with: Value) -> Self {
        RecordedMcp {
            calls: std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
            respond_with: json!({}),
            is_error: true,
            error_text: "Failed to read note: 404 not found".into(),
        }
    }
}

#[tokio::test]
async fn search_notes_sends_literal_query_and_maps_hits() {
    let mcp = RecordedMcp::new(json!({
        "query": "dragon",
        "results": [
            { "filename": "journal/session.md", "score": 3.0,
              "matches": [ { "type": "content", "line": 4, "content": "the dragon attacked", "matchCount": 1, "context": "… the dragon attacked …" } ],
              "matchesTruncated": false }
        ],
        "totalResults": 1, "totalMatches": 1, "page": 1, "totalPages": 1, "nextPage": null, "errors": []
    }));
    let notes = McpNotes::new(&mcp);
    let hits = notes.search_notes("dragon", 5).await.unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "journal/session.md");
    assert!(hits[0].excerpt.contains("dragon"));
    let calls = mcp.calls.lock().unwrap();
    assert_eq!(calls[0].0, "search-notes");
    assert_eq!(calls[0].1["useRegex"], false, "model query must be literal");
    assert_eq!(calls[0].1["query"], "dragon");
    assert_eq!(calls[0].1["maxResults"], 5);
}

#[tokio::test]
async fn read_note_maps_content_and_not_found() {
    let mcp = RecordedMcp::new(json!({
        "filename": "a.md", "content": "# Page", "revision": "r1",
        "offset": 0, "totalCharacters": 6, "nextOffset": null
    }));
    let notes = McpNotes::new(&mcp);
    let exc: NoteExcerpt = notes.read_note("a.md").await.unwrap();
    assert_eq!(exc.content, "# Page");
    assert_eq!(exc.path, "a.md");

    // Not-found tool error → ToolError::NotFound (the write path's
    // merge-base signal).
    let missing = RecordedMcp::error(json!({}));
    let notes2 = McpNotes::new(&missing);
    let err = notes2.read_note("missing.md").await.unwrap_err();
    assert!(matches!(err, ToolError::NotFound { .. }));

    // A traversal path never reaches the MCP server.
    let strict = RecordedMcp::new(json!({"content": ""}));
    let notes3 = McpNotes::new(&strict);
    assert!(matches!(
        notes3.read_note("../x.md").await,
        Err(ToolError::InvalidArgs { .. })
    ));
    assert!(strict.calls.lock().unwrap().is_empty());
}

// Finding #67: the MCP server drops its in-memory sessions on restart
// (update.sh restarts silverbullet-mcp on every update) and then answers
// 404 "Session not found" for the cached id. The client must clear the
// cached session, re-initialize, and retry the call ONCE.
#[tokio::test]
async fn mcp_404_with_cached_session_reinitializes_and_recovers() {
    let server = MockServer::start().await;
    // Wiremock matches the first mounted mock that fits; a mock with
    // `up_to_n_times(n)` stops matching after n matches. So: the FIRST
    // initialize hands out the doomed session, every later one hands out
    // the fresh session.
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("mcp-session-id", "sess-old")
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"silverbullet-mcp","version":"1.3.0"}}}).to_string(),
                ),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("mcp-session-id", "sess-reborn")
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"silverbullet-mcp","version":"1.3.0"}}}).to_string(),
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    // The expired session's tools/call answers the server's 404 body.
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .and(header("mcp-session-id", "sess-old"))
        .respond_with(ResponseTemplate::new(404).set_body_string(
            json!({"jsonrpc":"2.0","error":{"code":-32000,"message":"Session not found. Initialize a new session without a session ID."}}).to_string(),
        ))
        .mount(&server)
        .await;
    // The retried tools/call (fresh session id) succeeds.
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .and(header("mcp-session-id", "sess-reborn"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(rpc_result(json!({
                    "content": [{"type":"text","text":"recovered"}],
                    "isError": false
                }))),
        )
        .mount(&server)
        .await;

    let client = mcp_client(&server);
    let result = client
        .call_tool("search-notes", json!({"query": "journal"}))
        .await
        .expect("must recover after the re-initialize");
    assert_eq!(result.text, "recovered");
    assert!(!result.is_error);

    // The recovery path ran: two initialize handshakes, the successful
    // call carried the fresh session, the expired one got exactly one 404.
    let requests = server.received_requests().await.unwrap();
    let initializes = requests
        .iter()
        .filter(|r| {
            let body = String::from_utf8_lossy(&r.body);
            body.contains("initialize") && !body.contains("notifications")
        })
        .count();
    assert_eq!(
        initializes, 2,
        "must re-initialize exactly once after the 404"
    );
    let calls_with_new_session = requests
        .iter()
        .filter(|r| {
            r.headers
                .get("mcp-session-id")
                .map(|v| v == "sess-reborn")
                .unwrap_or(false)
        })
        .count();
    assert!(
        calls_with_new_session >= 1,
        "retry must carry the fresh session"
    );
}

// Finding #67, second pin: a 404 with NO cached session must not loop —
// the failure surfaces without a second initialize.
#[tokio::test]
async fn mcp_404_without_cached_session_does_not_reinitialize() {
    let server = MockServer::start().await;
    // The handshake succeeds but hands out NO session id header — the
    // client's cache stays empty.
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"silverbullet-mcp","version":"1.3.0"}}}).to_string(),
                ),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(&server)
        .await;
    // Every tools/call 404s (and no session header was ever attached).
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .mount(&server)
        .await;

    let client = mcp_client(&server);
    let err = client
        .call_tool("search-notes", json!({"query": "x"}))
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, NotesError::Upstream { status: 404, .. }),
        "got: {err:?}"
    );

    let requests = server.received_requests().await.unwrap();
    let initializes = requests
        .iter()
        .filter(|r| {
            let body = String::from_utf8_lossy(&r.body);
            body.contains("initialize") && !body.contains("notifications")
        })
        .count();
    assert_eq!(initializes, 1, "no re-initialize without a cached session");
    let calls = requests
        .iter()
        .filter(|r| {
            let body = String::from_utf8_lossy(&r.body);
            body.contains("tools/call")
        })
        .count();
    assert_eq!(calls, 1, "exactly one tools/call — no retry loop");
}

// Finding #71: the MCP response body is capped (success path). An
// oversized body must surface as NotesError::TooLarge, not an unbounded
// buffer.
#[tokio::test]
async fn mcp_oversized_success_body_is_rejected() {
    use dnd_companion_notes::mcp::MAX_MCP_BODY_BYTES;

    let server = MockServer::start().await;
    mount_handshake(&server, "sess-big").await;
    let huge = "x".repeat(MAX_MCP_BODY_BYTES + 1);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(huge),
        )
        .mount(&server)
        .await;

    let client = mcp_client(&server);
    let err = client
        .call_tool("search-notes", json!({"query": "x"}))
        .await
        .expect_err("oversized body must be rejected");
    assert!(
        matches!(err, NotesError::TooLarge { size, max } if max == MAX_MCP_BODY_BYTES && size > max),
        "got: {err:?}"
    );
}

// Finding #71, error path: an upstream 500 with an oversized body must
// surface the STATUS (the cap must not mask it, and the body must not be
// carried into the error message).
#[tokio::test]
async fn mcp_oversized_error_body_surfaces_the_status() {
    use dnd_companion_notes::mcp::MAX_MCP_BODY_BYTES;

    let server = MockServer::start().await;
    mount_handshake(&server, "sess-big").await;
    let huge = "x".repeat(MAX_MCP_BODY_BYTES + 1);
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "tools/call"})))
        .respond_with(ResponseTemplate::new(500).set_body_string(huge))
        .mount(&server)
        .await;

    let client = mcp_client(&server);
    let err = client
        .call_tool("search-notes", json!({"query": "x"}))
        .await
        .expect_err("500 with oversized body must fail");
    assert!(
        matches!(err, NotesError::Upstream { status: 500, .. }),
        "got: {err:?}"
    );
    assert!(
        !format!("{err:?}").contains(&"x".repeat(40)),
        "the oversized body must not be carried into the error message"
    );
}

/// Mounts the initialize + notifications handshake mocks with one session.
async fn mount_handshake(server: &MockServer, session: &str) {
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(json!({"method": "initialize"})))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("mcp-session-id", session)
                .set_body_string(
                    json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-03-26","capabilities":{},"serverInfo":{"name":"silverbullet-mcp","version":"1.3.0"}}}).to_string(),
                ),
        )
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path("/mcp"))
        .and(body_partial_json(
            json!({"method": "notifications/initialized"}),
        ))
        .respond_with(ResponseTemplate::new(202))
        .mount(server)
        .await;
}
