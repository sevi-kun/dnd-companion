//! The `LlmClient` port (ADR-006) and the backend-agnostic DTOs.
//!
//! This trait is the **only seam to the LLM** in the whole app: chat
//! (streaming) + tool definitions + embeddings. An OpenAI-compatible
//! backend (Open WebUI, Mistral API — both out of scope for v1) is a new
//! implementation of this trait; prompt assembly and the tool loop do not
//! change. All Ollama-specific JSON shapes live in [`crate::ollama`].
//!
//! The trait uses boxed futures/streams (not `async fn` in trait) so it
//! stays dyn-compatible — the app holds `Arc<dyn LlmClient>`.
//!
//! Timeouts are enforced per call by the callers (`tokio::time::timeout`
//! around `capabilities`/`embed`, and the stream wrapper + loop deadline
//! for `chat_stream`), so every AI call has a timeout (spec §5.5).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// A boxed sendable future (object-safe replacement for async-trait).
pub type BoxFuture<'a, T> = futures::future::BoxFuture<'a, T>;
/// A boxed sendable stream.
pub type BoxStream<'a, T> = futures::stream::BoxStream<'a, T>;

/// Why an LLM call failed. All variants are non-fatal to the app: the
/// chat route turns them into an SSE error event / offline state.
#[derive(Debug, Error)]
pub enum LlmError {
    #[error("LLM endpoint request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("LLM endpoint returned HTTP {status}: {body}")]
    Status { status: u16, body: String },
    #[error("invalid response from the LLM endpoint: {0}")]
    InvalidResponse(String),
    #[error("LLM call timed out after {0:?}")]
    Timeout(Duration),
    #[error("LLM endpoint unreachable: {0}")]
    Unreachable(String),
}

/// One message in a chat conversation (backend-agnostic shape).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
    /// Assistant tool calls (empty for user/system/tool messages).
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    /// For `role == Tool`: the id of the tool call this answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// For `role == Tool`: the tool name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        ChatMessage {
            role: ChatRole::System,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }
    pub fn user(content: impl Into<String>) -> Self {
        ChatMessage {
            role: ChatRole::User,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        }
    }
    pub fn assistant(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        ChatMessage {
            role: ChatRole::Assistant,
            content: content.into(),
            tool_calls,
            tool_call_id: None,
            name: None,
        }
    }
    pub fn tool(tool_call_id: &str, name: &str, content: impl Into<String>) -> Self {
        ChatMessage {
            role: ChatRole::Tool,
            content: content.into(),
            tool_calls: Vec::new(),
            tool_call_id: Some(tool_call_id.to_string()),
            name: Some(name.to_string()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

impl ChatRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            ChatRole::System => "system",
            ChatRole::User => "user",
            ChatRole::Assistant => "assistant",
            ChatRole::Tool => "tool",
        }
    }
}

/// One tool call requested by the model. `arguments` is the raw JSON the
/// model produced — always untrusted, always validated by the executor
/// before use (CWE-94).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// A tool definition handed to the model (JSON Schema parameters).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDef {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// One chat request: messages + the tool definitions the model may call.
#[derive(Debug, Clone, Default)]
pub struct ChatRequest {
    pub messages: Vec<ChatMessage>,
    pub tools: Vec<ToolDef>,
}

/// One item of a streamed chat response.
#[derive(Debug, Clone, PartialEq)]
pub enum StreamEvent {
    /// A piece of assistant text.
    Delta(String),
    /// Complete tool calls carried by this chunk.
    ToolCalls(Vec<ToolCall>),
    /// The stream is finished.
    Done { finish_reason: String },
}

/// What the model supports (probed at startup; spec §5.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModelCapabilities {
    /// Whether the model advertises tool calling.
    pub tools: bool,
}

/// The LLM port. Implementations must keep every backend-specific wire
/// shape inside themselves; everything here is backend-agnostic.
pub trait LlmClient: Send + Sync {
    /// Probes the model's capabilities (e.g. Ollama `/api/show`).
    fn capabilities(&self) -> BoxFuture<'static, Result<ModelCapabilities, LlmError>>;

    /// One streaming chat call. The returned stream yields text deltas,
    /// complete tool calls, and a final `Done`. A mid-stream failure ends
    /// the stream with an `Err` item.
    fn chat_stream(&self, req: ChatRequest) -> BoxStream<'static, Result<StreamEvent, LlmError>>;

    /// Embeds texts (Ollama `/api/embed`, the batch endpoint). One vector per input, in
    /// order. Used by the M4 embeddings writer over the rules index.
    fn embed(&self, input: &[String]) -> BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>>;
}

/// A client that always fails with "unreachable" — used by tests and as
/// the wiring placeholder when no endpoint is configured. It is never
/// constructed from user input.
pub struct UnreachableClient;

impl LlmClient for UnreachableClient {
    fn capabilities(&self) -> BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
        Box::pin(async { Err(LlmError::Unreachable("no LLM endpoint configured".into())) })
    }

    fn chat_stream(&self, _req: ChatRequest) -> BoxStream<'static, Result<StreamEvent, LlmError>> {
        Box::pin(futures::stream::once(async {
            Err(LlmError::Unreachable("no LLM endpoint configured".into()))
        }))
    }

    fn embed(&self, _input: &[String]) -> BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
        Box::pin(async { Err(LlmError::Unreachable("no LLM endpoint configured".into())) })
    }
}
