//! The v1 `LlmClient` implementation: Ollama's native API only
//! (`/api/chat`, `/api/show`, `/api/embed` — spec §5.5, ADR-006).
//! Note: the batch embeddings endpoint is `/api/embed` (plural
//! `embeddings` response); the legacy `/api/embeddings` takes a single
//! string and answers with a singular `embedding` — live-verified against
//! a real Ollama, which rejected the plural shape on `/api/embeddings`.
//!
//! **All Ollama-specific wire shapes live in this module.** Everything
//! outside sees only the backend-agnostic types from [`crate::client`].
//!
//! The endpoint comes from configuration only (never from the browser, so
//! the chat can never make the server fetch arbitrary URLs — CWE-918). The
//! client sets a connect timeout; per-call timeouts are applied by wrapping
//! the returned stream with a per-item deadline (stall detection) plus the
//! tool loop's overall per-iteration deadline.

use std::time::Duration;

use futures::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use url::Url;

use crate::client::{
    BoxFuture, BoxStream, ChatMessage, ChatRequest, LlmClient, LlmError, ModelCapabilities,
    StreamEvent, ToolCall, ToolDef,
};

/// The Ollama native client.
pub struct OllamaClient {
    endpoint: Url,
    model: String,
    embed_model: String,
    http: reqwest::Client,
    /// Per-item stream deadline for chat calls (stall detection).
    stream_timeout: Duration,
}

impl OllamaClient {
    /// Builds the client. `endpoint` is the configured Ollama base URL;
    /// `stream_timeout` is the per-chunk deadline on chat streams.
    pub fn new(
        endpoint: Url,
        model: String,
        embed_model: String,
        connect_timeout: Duration,
        stream_timeout: Duration,
    ) -> Result<Self, LlmError> {
        let http = reqwest::Client::builder()
            .connect_timeout(connect_timeout)
            // No total request timeout: chat streams are long-lived; stalls
            // are caught by the per-item `stream_timeout` instead.
            .build()
            .map_err(LlmError::Http)?;
        Ok(OllamaClient {
            endpoint,
            model,
            embed_model,
            http,
            stream_timeout,
        })
    }

    /// Builds `<endpoint>/api/<path>` by pushing path segments (never
    /// string-concatenates, so a configured base path is preserved).
    fn api_url(&self, path: &str) -> Result<Url, LlmError> {
        let mut url = self.endpoint.clone();
        {
            let mut segments = url
                .path_segments_mut()
                .map_err(|_| LlmError::InvalidResponse("endpoint URL cannot be a base".into()))?;
            for seg in path.split('/') {
                segments.push(seg);
            }
        }
        Ok(url)
    }
}

// --- Ollama wire shapes (private to this module) ---------------------------

// All wire structs are owned: the request payload is moved into the
// `'static` stream, so it cannot borrow the caller's request.

#[derive(Serialize)]
struct ChatPayload {
    model: String,
    messages: Vec<OllamaMessage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<OllamaTool>,
    stream: bool,
}

#[derive(Serialize)]
struct OllamaMessage {
    role: String,
    content: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<OllamaToolCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tool_call_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Serialize)]
struct OllamaToolCall {
    function: OllamaToolCallFn,
}

#[derive(Serialize)]
struct OllamaToolCallFn {
    name: String,
    arguments: Value,
}

#[derive(Serialize)]
struct OllamaTool {
    #[serde(rename = "type")]
    kind: &'static str,
    function: OllamaToolFn,
}

#[derive(Serialize)]
struct OllamaToolFn {
    name: String,
    description: String,
    parameters: Value,
}

impl From<&ChatMessage> for OllamaMessage {
    fn from(m: &ChatMessage) -> Self {
        OllamaMessage {
            role: m.role.as_str().to_string(),
            content: m.content.clone(),
            tool_calls: m
                .tool_calls
                .iter()
                .map(|tc| OllamaToolCall {
                    function: OllamaToolCallFn {
                        name: tc.name.clone(),
                        arguments: tc.arguments.clone(),
                    },
                })
                .collect(),
            tool_call_id: m.tool_call_id.clone(),
            name: m.name.clone(),
        }
    }
}

impl From<&ToolDef> for OllamaTool {
    fn from(t: &ToolDef) -> Self {
        OllamaTool {
            kind: "function",
            function: OllamaToolFn {
                name: t.name.clone(),
                description: t.description.clone(),
                parameters: t.parameters.clone(),
            },
        }
    }
}

/// One NDJSON line of a streaming `/api/chat` response.
#[derive(Deserialize)]
struct ChatChunk {
    #[serde(default)]
    message: Option<ChunkMessage>,
    #[serde(default)]
    done: bool,
    #[serde(default)]
    done_reason: Option<String>,
}

#[derive(Deserialize)]
struct ChunkMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<ChunkToolCall>>,
}

#[derive(Deserialize)]
struct ChunkToolCall {
    function: ChunkToolCallFn,
}

#[derive(Deserialize)]
struct ChunkToolCallFn {
    name: String,
    /// Ollama sends a JSON object; some versions stream it as a string.
    arguments: Value,
}

#[derive(Deserialize)]
struct ShowResponse {
    #[serde(default)]
    capabilities: Option<Vec<String>>,
}

#[derive(Serialize)]
struct ShowPayload {
    model: String,
}

#[derive(Serialize)]
struct EmbedPayload {
    model: String,
    input: Vec<String>,
}

#[derive(Deserialize)]
struct EmbedResponse {
    embeddings: Vec<Vec<f32>>,
}

/// Normalizes a tool call's `arguments` (object, or a JSON string that
/// some model versions stream) into a `Value`.
fn normalize_arguments(raw: Value) -> Value {
    match raw {
        Value::String(s) => serde_json::from_str(&s).unwrap_or(Value::String(s)),
        other => other,
    }
}

impl LlmClient for OllamaClient {
    fn capabilities(&self) -> BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
        let url = match self.api_url("api/show") {
            Ok(u) => u,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let payload = ShowPayload {
            model: self.model.clone(),
        };
        let http = self.http.clone();
        Box::pin(async move {
            let resp = http
                .post(url)
                .json(&payload)
                .send()
                .await
                .map_err(map_reqwest)?;
            let status = resp.status();
            let body = resp.text().await.map_err(map_reqwest)?;
            if !status.is_success() {
                return Err(LlmError::Status {
                    status: status.as_u16(),
                    body: truncate(&body, 500),
                });
            }
            let parsed: ShowResponse = serde_json::from_str(&body)
                .map_err(|e| LlmError::InvalidResponse(format!("/api/show: {e}")))?;
            // `capabilities` is present on current Ollama servers; when the
            // field is absent (older server) assume tool calling is available
            // — a model that never emits tool calls simply never triggers the
            // loop (recorded decision, docs/SESSIONS/M4.md).
            let tools = parsed
                .capabilities
                .map(|caps| caps.iter().any(|c| c == "tools"))
                .unwrap_or(true);
            Ok(ModelCapabilities { tools })
        })
    }

    fn chat_stream(&self, req: ChatRequest) -> BoxStream<'static, Result<StreamEvent, LlmError>> {
        let url = match self.api_url("api/chat") {
            Ok(u) => u,
            Err(e) => {
                return Box::pin(futures::stream::once(async move { Err(e) }));
            }
        };
        let payload = ChatPayload {
            model: self.model.clone(),
            messages: req.messages.iter().map(OllamaMessage::from).collect(),
            tools: req.tools.iter().map(OllamaTool::from).collect(),
            stream: true,
        };
        let http = self.http.clone();
        let stream_timeout = self.stream_timeout;
        // 1. Send the request; on a non-2xx answer, fail the stream with the
        //    status + body (bounded).
        let send = async move {
            let resp = http
                .post(url)
                .json(&payload)
                .send()
                .await
                .map_err(map_reqwest)?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(LlmError::Status {
                    status: status.as_u16(),
                    body: truncate(&body, 500),
                });
            }
            Ok(resp.bytes_stream())
        };
        // 2. Split the NDJSON body into parsed chunks, buffering partial
        //    lines across byte chunks.
        let lines = futures::stream::once(send).flat_map(|res| {
            let byte_stream = match res {
                Ok(bs) => bs,
                Err(e) => {
                    return futures::stream::once(async move { Err(e) })
                        .map(|r: Result<ChatChunk, LlmError>| r)
                        .boxed();
                }
            };
            futures::stream::unfold(
                (byte_stream, Vec::<u8>::new(), false),
                |(mut bs, mut buf, finished)| async move {
                    if finished {
                        return None;
                    }
                    loop {
                        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                            let line: Vec<u8> = buf.drain(..=pos).collect();
                            if line.iter().all(|b| b.is_ascii_whitespace()) {
                                continue;
                            }
                            let text = String::from_utf8_lossy(&line).into_owned();
                            let parsed = serde_json::from_str::<ChatChunk>(&text).map_err(|e| {
                                LlmError::InvalidResponse(format!(
                                    "/api/chat line: {e}: {}",
                                    truncate(&text, 200)
                                ))
                            });
                            return Some((parsed, (bs, buf, finished)));
                        }
                        match bs.next().await {
                            None => {
                                if buf.iter().all(|b| b.is_ascii_whitespace()) {
                                    return None;
                                }
                                let text = String::from_utf8_lossy(&buf).into_owned();
                                let parsed =
                                    serde_json::from_str::<ChatChunk>(&text).map_err(|e| {
                                        LlmError::InvalidResponse(format!(
                                            "/api/chat tail: {e}: {}",
                                            truncate(&text, 200)
                                        ))
                                    });
                                return Some((parsed, (bs, buf, true)));
                            }
                            Some(Err(e)) => {
                                return Some((Err(LlmError::Http(e)), (bs, buf, true)));
                            }
                            Some(Ok(bytes)) => buf.extend_from_slice(&bytes),
                        }
                    }
                },
            )
            .boxed()
        });
        // 3. Per-item deadline: a stalled stream fails instead of hanging
        //    the chat (spec §5.5: all AI calls have timeouts).
        let timeout_err = stream_timeout;
        let timed =
            tokio_stream::StreamExt::timeout(lines, stream_timeout).map(move |item| match item {
                Err(_elapsed) => Err(LlmError::Timeout(timeout_err)),
                Ok(res) => res,
            });
        // 4. Convert chunks into stream events (deltas, tool calls, done).
        // Tool-call ids come from a stream-wide counter, not a per-chunk
        // index: a model that splits tool_calls across NDJSON chunks must
        // not produce colliding ids (review #53).
        let mut next_call_id = 0usize;
        let events = timed.flat_map(move |res: Result<ChatChunk, LlmError>| {
            let events = match res {
                Err(e) => vec![Err(e)],
                Ok(chunk) => {
                    let mut events: Vec<Result<StreamEvent, LlmError>> = Vec::new();
                    if let Some(msg) = chunk.message {
                        if let Some(content) = msg.content
                            && !content.is_empty()
                        {
                            events.push(Ok(StreamEvent::Delta(content)));
                        }
                        if let Some(calls) = msg.tool_calls {
                            let converted: Vec<ToolCall> = calls
                                .into_iter()
                                .map(|c| {
                                    let id = format!("call-{next_call_id}");
                                    next_call_id += 1;
                                    ToolCall {
                                        id,
                                        name: c.function.name,
                                        arguments: normalize_arguments(c.function.arguments),
                                    }
                                })
                                .collect();
                            if !converted.is_empty() {
                                events.push(Ok(StreamEvent::ToolCalls(converted)));
                            }
                        }
                    }
                    if chunk.done {
                        events.push(Ok(StreamEvent::Done {
                            finish_reason: chunk.done_reason.unwrap_or_else(|| "stop".into()),
                        }));
                    }
                    events
                }
            };
            futures::stream::iter(events)
        });
        events.boxed()
    }

    fn embed(&self, input: &[String]) -> BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
        // `/api/embed` is the batch endpoint (array `input` → array
        // `embeddings`). The legacy `/api/embeddings` answers a singular
        // `embedding` for one string and does not batch — live-verified.
        let url = match self.api_url("api/embed") {
            Ok(u) => u,
            Err(e) => return Box::pin(async move { Err(e) }),
        };
        let payload = EmbedPayload {
            model: self.embed_model.clone(),
            input: input.to_vec(),
        };
        let http = self.http.clone();
        let expected = input.len();
        Box::pin(async move {
            let resp = http
                .post(url)
                .json(&payload)
                .send()
                .await
                .map_err(map_reqwest)?;
            let status = resp.status();
            let body = resp.text().await.map_err(map_reqwest)?;
            if !status.is_success() {
                return Err(LlmError::Status {
                    status: status.as_u16(),
                    body: truncate(&body, 500),
                });
            }
            let parsed: EmbedResponse = serde_json::from_str(&body)
                .map_err(|e| LlmError::InvalidResponse(format!("/api/embed: {e}")))?;
            if parsed.embeddings.len() != expected {
                return Err(LlmError::InvalidResponse(format!(
                    "/api/embed returned {} vectors for {expected} inputs",
                    parsed.embeddings.len()
                )));
            }
            Ok(parsed.embeddings)
        })
    }
}

/// Maps a reqwest error to the right `LlmError` variant (timeouts get
/// their own variant so the UI can say "timed out").
fn map_reqwest(e: reqwest::Error) -> LlmError {
    if e.is_timeout() {
        LlmError::Timeout(Duration::from_secs(0))
    } else if e.is_connect() {
        LlmError::Unreachable(e.to_string())
    } else {
        LlmError::Http(e)
    }
}

/// Bounds an error body so logs/UI stay small.
fn truncate(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn api_url_pushes_segments() {
        let c = OllamaClient::new(
            Url::parse("http://ollama.example:11434").unwrap(),
            "m".into(),
            "m".into(),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(
            c.api_url("api/chat").unwrap().as_str(),
            "http://ollama.example:11434/api/chat"
        );
        let c2 = OllamaClient::new(
            Url::parse("http://proxy.example/ollama").unwrap(),
            "m".into(),
            "m".into(),
            Duration::from_secs(1),
            Duration::from_secs(1),
        )
        .unwrap();
        assert_eq!(
            c2.api_url("api/show").unwrap().as_str(),
            "http://proxy.example/ollama/api/show"
        );
    }

    #[test]
    fn normalize_arguments_accepts_object_and_string() {
        assert_eq!(normalize_arguments(json!({"a": 1})), json!({"a": 1}));
        assert_eq!(
            normalize_arguments(Value::String("{\"a\": 1}".into())),
            json!({"a": 1})
        );
        // Unparseable string stays a string (the executor validates).
        assert_eq!(
            normalize_arguments(Value::String("not json".into())),
            Value::String("not json".into())
        );
    }
}
