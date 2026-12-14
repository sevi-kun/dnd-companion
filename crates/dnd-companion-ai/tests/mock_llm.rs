//! Tests for the Ollama `LlmClient` implementation against a **mock LLM
//! server** (wiremock) — spec §9: prompt assembly contents, patch-proposal
//! parsing, timeout and error paths. Also drives the full tool loop over
//! the wire once, end to end.
//!
//! clippy's `allow-unwrap-in-tests` only covers `#[cfg(test)]` code, not
//! integration-test crates; the spec's "no unwrap/expect outside tests"
//! rule covers this file, so the lints are allowed here explicitly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use dnd_companion_ai::client::{
    ChatMessage, ChatRequest, LlmClient, LlmError, StreamEvent, ToolCall,
};
use dnd_companion_ai::ollama::OllamaClient;
use dnd_companion_ai::ports::{NoRules, NotesAccess, RulesSearch, ToolError};
use dnd_companion_ai::tool_loop::{ChatContext, ChatOutcome, LoopEvent, ToolExecutors, run_chat};
use dnd_companion_core::Ruleset;
use futures::StreamExt;
use wiremock::matchers::{body_json, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn client_for(server: &MockServer, stream_timeout: Duration) -> OllamaClient {
    OllamaClient::new(
        url::Url::parse(&server.uri()).unwrap(),
        "test-model".to_string(),
        "test-embed-model".to_string(),
        Duration::from_secs(2),
        stream_timeout,
    )
    .unwrap()
}

fn ndjson(lines: &[&str]) -> String {
    let mut s = String::new();
    for l in lines {
        s.push_str(l);
        s.push('\n');
    }
    s
}

#[tokio::test]
async fn chat_stream_parses_ndjson_deltas_tool_calls_and_done() {
    let server = MockServer::start().await;
    let body = ndjson(&[
        r#"{"message":{"role":"assistant","content":"Fireball "},"done":false}"#,
        r#"{"message":{"role":"assistant","content":"is a spell"},"done":false}"#,
        r#"{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"search_rules","arguments":{"query":"fireball"}}}]},"done":false}"#,
        r#"{"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop"}"#,
    ]);
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let client = client_for(&server, Duration::from_secs(5));
    let req = ChatRequest {
        messages: vec![ChatMessage::user("hi")],
        tools: vec![],
    };
    let events: Vec<StreamEvent> = client.chat_stream(req).map(|r| r.unwrap()).collect().await;
    assert_eq!(
        events,
        vec![
            StreamEvent::Delta("Fireball ".into()),
            StreamEvent::Delta("is a spell".into()),
            StreamEvent::ToolCalls(vec![ToolCall {
                id: "call-0".into(),
                name: "search_rules".into(),
                arguments: serde_json::json!({"query": "fireball"}),
            }]),
            StreamEvent::Done {
                finish_reason: "stop".into()
            },
        ]
    );

    // Prompt assembly contents: the mock saw the exact message we sent.
    let requests = server.received_requests().await.unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    assert_eq!(sent["model"], "test-model");
    assert_eq!(sent["stream"], true);
    assert_eq!(sent["messages"][0]["role"], "user");
    assert_eq!(sent["messages"][0]["content"], "hi");
}

/// #53: tool calls split across two NDJSON chunks must get unique,
/// stream-wide ids (previously both chunks enumerated from 0 → "call-0"
/// twice, and the loop would feed duplicate tool_call_id values back).
#[tokio::test]
async fn tool_call_ids_are_unique_across_chunks() {
    let server = MockServer::start().await;
    let body = ndjson(&[
        r#"{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"search_rules","arguments":{"query":"a"}}}]},"done":false}"#,
        r#"{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"search_rules","arguments":{"query":"b"}}}]},"done":false}"#,
        r#"{"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop"}"#,
    ]);
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let client = client_for(&server, Duration::from_secs(5));
    let req = ChatRequest {
        messages: vec![ChatMessage::user("hi")],
        tools: vec![],
    };
    let events: Vec<StreamEvent> = client.chat_stream(req).map(|r| r.unwrap()).collect().await;
    let mut ids = Vec::new();
    for ev in &events {
        if let StreamEvent::ToolCalls(calls) = ev {
            ids.extend(calls.iter().map(|c| c.id.clone()));
        }
    }
    assert_eq!(ids, vec!["call-0".to_string(), "call-1".to_string()]);
    let unique: std::collections::HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "tool-call ids must be unique");
}

#[tokio::test]
async fn chat_stream_sends_tool_definitions_in_ollama_shape() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"{"message":{"role":"assistant","content":"ok"},"done":true,"done_reason":"stop"}"#,
        ))
        .mount(&server)
        .await;
    let client = client_for(&server, Duration::from_secs(5));
    let req = ChatRequest {
        messages: vec![ChatMessage::user("hi")],
        tools: dnd_companion_ai::tool_defs(),
    };
    let _: Vec<_> = client.chat_stream(req).map(|r| r.unwrap()).collect().await;
    let requests = server.received_requests().await.unwrap();
    let sent: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
    let tools = sent["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 5);
    assert_eq!(tools[0]["type"], "function");
    assert_eq!(tools[0]["function"]["name"], "search_rules");
    assert!(tools[0]["function"]["parameters"]["properties"]["query"].is_object());
}

#[tokio::test]
async fn capabilities_parses_show_response() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"capabilities":["completion","tools","vision"]}"#),
        )
        .mount(&server)
        .await;
    let client = client_for(&server, Duration::from_secs(5));
    let caps = client.capabilities().await.unwrap();
    assert!(caps.tools);

    // A model without the tools capability degrades to no-tools mode.
    let server2 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"capabilities":["completion"]}"#),
        )
        .mount(&server2)
        .await;
    let client2 = client_for(&server2, Duration::from_secs(5));
    assert!(!client2.capabilities().await.unwrap().tools);

    // Missing capabilities field (old server) → assume tools available.
    let server3 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"model_info":{}}"#))
        .mount(&server3)
        .await;
    let client3 = client_for(&server3, Duration::from_secs(5));
    assert!(client3.capabilities().await.unwrap().tools);

    // Unknown model → HTTP error status surfaces.
    let server4 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/show"))
        .respond_with(ResponseTemplate::new(404).set_body_string("model not found"))
        .mount(&server4)
        .await;
    let client4 = client_for(&server4, Duration::from_secs(5));
    assert!(matches!(
        client4.capabilities().await,
        Err(LlmError::Status { status: 404, .. })
    ));
}

#[tokio::test]
async fn embed_calls_api_embed_batch_and_validates_count() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .and(body_json(
            serde_json::json!({"model": "test-embed-model", "input": ["a", "b"]}),
        ))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"embeddings":[[0.1,0.2],[0.3,0.4]]}"#),
        )
        .mount(&server)
        .await;
    let client = client_for(&server, Duration::from_secs(5));
    let vecs = client
        .embed(&["a".to_string(), "b".to_string()])
        .await
        .unwrap();
    assert_eq!(vecs, vec![vec![0.1, 0.2], vec![0.3, 0.4]]);

    // Wrong vector count → InvalidResponse.
    let server2 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/embed"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"embeddings":[[0.1]]}"#))
        .mount(&server2)
        .await;
    let client2 = client_for(&server2, Duration::from_secs(5));
    assert!(matches!(
        client2.embed(&["a".to_string(), "b".to_string()]).await,
        Err(LlmError::InvalidResponse(_))
    ));
}

#[tokio::test]
async fn chat_stream_times_out_on_stalled_server() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(r#"{"message":{"role":"assistant","content":"late"},"done":true}"#)
                .set_delay(Duration::from_secs(10)),
        )
        .mount(&server)
        .await;
    let client = client_for(&server, Duration::from_millis(100));
    let req = ChatRequest {
        messages: vec![ChatMessage::user("hi")],
        tools: vec![],
    };
    let mut stream = client.chat_stream(req);
    let first = stream.next().await;
    assert!(matches!(first, Some(Err(LlmError::Timeout(_)))));
}

#[tokio::test]
async fn chat_stream_surfaces_http_error_status() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;
    let client = client_for(&server, Duration::from_secs(5));
    let req = ChatRequest {
        messages: vec![ChatMessage::user("hi")],
        tools: vec![],
    };
    let mut stream = client.chat_stream(req);
    assert!(matches!(
        stream.next().await,
        Some(Err(LlmError::Status { status: 500, .. }))
    ));
}

#[tokio::test]
async fn chat_stream_surfaces_malformed_line_as_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(ResponseTemplate::new(200).set_body_string("this is not json\n"))
        .mount(&server)
        .await;
    let client = client_for(&server, Duration::from_secs(5));
    let req = ChatRequest {
        messages: vec![ChatMessage::user("hi")],
        tools: vec![],
    };
    let mut stream = client.chat_stream(req);
    assert!(matches!(
        stream.next().await,
        Some(Err(LlmError::InvalidResponse(_)))
    ));
}

#[tokio::test]
async fn unreachable_endpoint_reports_unreachable() {
    // Port 9 (discard) is closed: connection refused → Unreachable.
    let client = OllamaClient::new(
        url::Url::parse("http://127.0.0.1:9").unwrap(),
        "m".into(),
        "m".into(),
        Duration::from_millis(200),
        Duration::from_secs(1),
    )
    .unwrap();
    let res = client.capabilities().await;
    assert!(matches!(
        res,
        Err(LlmError::Unreachable(_)) | Err(LlmError::Http(_))
    ));
}

/// A full tool-loop turn over the wire against the mock Ollama: the model
/// calls search_rules, the loop executes it through the port, feeds the
/// result back, and the final answer cites the hit.
struct StubNotes;
impl NotesAccess for StubNotes {
    fn search_notes(
        &self,
        _q: &str,
        _l: u8,
    ) -> dnd_companion_ai::BoxFuture<'_, Result<Vec<dnd_companion_ai::NoteHit>, ToolError>> {
        Box::pin(async {
            Err(ToolError::Unavailable {
                tool: "search_notes".into(),
                reason: "available from M5".into(),
            })
        })
    }
    fn read_note(
        &self,
        _p: &str,
    ) -> dnd_companion_ai::BoxFuture<'_, Result<dnd_companion_ai::NoteExcerpt, ToolError>> {
        Box::pin(async {
            Err(ToolError::Unavailable {
                tool: "read_note".into(),
                reason: "available from M5".into(),
            })
        })
    }
    fn write_note(
        &self,
        _p: &str,
        _c: &str,
    ) -> dnd_companion_ai::BoxFuture<'_, Result<(), ToolError>> {
        Box::pin(async {
            Err(ToolError::Unavailable {
                tool: "write_note".into(),
                reason: "available from M5".into(),
            })
        })
    }
}

struct StubRules;
impl RulesSearch for StubRules {
    fn search(
        &self,
        _ruleset: Ruleset,
        query: &str,
        _limit: u8,
    ) -> dnd_companion_ai::BoxFuture<'_, Result<Vec<dnd_companion_ai::RetrievedChunk>, ToolError>>
    {
        let q = query.to_string();
        Box::pin(async move {
            Ok(vec![dnd_companion_ai::RetrievedChunk {
                ruleset: Ruleset::V2024,
                entity_type: "spell".into(),
                name: "Fireball".into(),
                source: "PHB".into(),
                page_ref: "spells.html".into(),
                hash_path: "spells.html#fireball_phb".into(),
                excerpt: format!("excerpt matching {q}"),
            }])
        })
    }
    fn resolve(
        &self,
        _ruleset: Ruleset,
        name: &str,
        source: &str,
    ) -> dnd_companion_ai::BoxFuture<'_, Result<Option<dnd_companion_core::Citation>, ToolError>>
    {
        let (n, s) = (name.to_string(), source.to_string());
        Box::pin(async move {
            if n == "Fireball" && s == "PHB" {
                Ok(Some(dnd_companion_core::Citation {
                    name: n,
                    source: s,
                    ruleset: Ruleset::V2024,
                    hash_path: "spells.html#fireball_phb".into(),
                }))
            } else {
                Ok(None)
            }
        })
    }
}

/// Matches chat requests that already carry a tool-result message (i.e.
/// the second and later loop iterations).
struct HasToolMessage;
impl wiremock::Match for HasToolMessage {
    fn matches(&self, request: &wiremock::Request) -> bool {
        serde_json::from_slice::<serde_json::Value>(&request.body)
            .ok()
            .and_then(|v| v["messages"].as_array().cloned())
            .is_some_and(|msgs| msgs.iter().any(|m| m["role"] == "tool"))
    }
}

/// Matches chat requests without any tool-result message (first iteration).
struct NoToolMessage;
impl wiremock::Match for NoToolMessage {
    fn matches(&self, request: &wiremock::Request) -> bool {
        !HasToolMessage.matches(request)
    }
}

#[tokio::test]
async fn full_tool_loop_over_wire_cites_resolved_hit() {
    let server = MockServer::start().await;
    // First iteration: a search_rules tool call. Later iterations (which
    // carry a tool-result message): the final answer with a citation marker.
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(NoToolMessage)
        .respond_with(ResponseTemplate::new(200).set_body_string(ndjson(&[
            r#"{"message":{"role":"assistant","content":"","tool_calls":[{"function":{"name":"search_rules","arguments":{"query":"fireball damage","limit":3}}}]},"done":true,"done_reason":"tool_calls"}"#,
        ])))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .and(HasToolMessage)
        .respond_with(ResponseTemplate::new(200).set_body_string(ndjson(&[
            r#"{"message":{"role":"assistant","content":"It deals 8d6 fire damage. [Fireball|PHB]"},"done":true,"done_reason":"stop"}"#,
        ])))
        .mount(&server)
        .await;

    let client = client_for(&server, Duration::from_secs(5));
    let rules = StubRules;
    let notes = StubNotes;
    let exec = ToolExecutors {
        rules: &rules,
        notes: &notes,
    };
    let ctx = ChatContext {
        ruleset: Ruleset::V2024,
        sheet: None,
        character_id: None,
        sheet_revision: 0,
        history: Vec::new(),
        tools_enabled: true,
        call_timeout: Duration::from_secs(10),
        system_override: None,
    };
    let mut events: Vec<String> = Vec::new();
    let outcome: ChatOutcome =
        run_chat(&client, &exec, &ctx, "fireball damage?", &mut |e| match e {
            LoopEvent::Delta(d) => events.push(format!("delta:{d}")),
            LoopEvent::ToolStart { name } => events.push(format!("start:{name}")),
            LoopEvent::ToolEnd { name, ok, .. } => events.push(format!("end:{name}:{ok}")),
            LoopEvent::Proposal(_) => events.push("proposal".into()),
            LoopEvent::Done => events.push("done".into()),
        })
        .await
        .unwrap();

    assert_eq!(outcome.text, "It deals 8d6 fire damage. [Fireball|PHB]");
    assert_eq!(outcome.citations.len(), 1);
    assert_eq!(outcome.citations[0].hash_path, "spells.html#fireball_phb");
    assert_eq!(
        outcome.citations[0].docs_url(),
        "/docs/2024/spells.html#fireball_phb"
    );
    assert_eq!(outcome.tool_records.len(), 1);
    assert!(outcome.tool_records[0].ok);
    assert!(events.contains(&"start:search_rules".to_string()));
    assert!(events.contains(&"end:search_rules:true".to_string()));
    assert_eq!(events.last().unwrap(), "done");

    // The second request carried the tool result back to the model.
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    let second: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
    let roles: Vec<&str> = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["role"].as_str().unwrap())
        .collect();
    assert!(roles.contains(&"tool"));
    let tool_msg = second["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "tool")
        .unwrap();
    assert!(
        tool_msg["content"]
            .as_str()
            .unwrap()
            .contains("[Fireball|PHB]")
    );
    assert_eq!(tool_msg["name"], "search_rules");
}

#[tokio::test]
async fn no_tools_client_is_usable_for_status_only() {
    let client = dnd_companion_ai::client::UnreachableClient;
    let res = client.capabilities().await;
    assert!(matches!(res, Err(LlmError::Unreachable(_))));
    let _ = NoRules; // port stub compiles
}
