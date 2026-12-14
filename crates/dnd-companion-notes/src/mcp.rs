//! The silverbullet-mcp client: JSON-RPC 2.0 over Streamable HTTP at the
//! configured endpoint's `/mcp` path, authenticated with the configured
//! MCP bearer token (CWE-918: endpoint and token from config only).
//!
//! The MCP seam is the [`McpClient`] trait so the native SilverBullet
//! `/.mcp` endpoint can replace silverbullet-mcp later as a new
//! implementation without touching callers.
//!
//! Protocol handling (MCP streamable-HTTP):
//! - lazily `initialize` once per process (capturing the server's
//!   `Mcp-Session-Id` response header, echoed on later calls), then send
//!   `notifications/initialized`;
//! - `tools/call` requests carry fixed numeric ids from a process-wide
//!   counter (correlation only — no security meaning);
//! - responses arrive either as `application/json` or as an SSE stream
//!   (`text/event-stream`) whose `data:` lines carry the JSON-RPC
//!   response — both shapes are parsed;
//! - a tool-level failure (`isError: true` in the result) is an
//!   [`McpToolResult::is_error`] with the server's explanation, not a
//!   transport error — the caller decides what it means.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dnd_companion_ai::BoxFuture;
use serde_json::{Value, json};
use url::Url;

use crate::error::NotesError;

/// The MCP protocol version this client speaks.
const PROTOCOL_VERSION: &str = "2025-03-26";

/// Maximum bytes read of one MCP response body — success AND error paths
/// (CWE-400, finding #71). Search results and full note contents travel
/// this path, so the cap deliberately exceeds the REST client's read cap
/// (256 KiB): a legitimate read-note payload must always fit, or the cap
/// would break valid reads. 1 MiB bounds memory against a misbehaving or
/// compromised MCP server while keeping 4× headroom over the largest
/// legitimate payload.
pub const MAX_MCP_BODY_BYTES: usize = 1024 * 1024;

/// One `tools/call` outcome.
#[derive(Debug, Clone)]
pub struct McpToolResult {
    /// The concatenated text content of the tool result.
    pub text: String,
    /// The tool's `structuredContent`, when present.
    pub structured: Option<Value>,
    /// The tool reported a failure (`isError: true`).
    pub is_error: bool,
}

/// The MCP port. Implemented by [`SilverBulletMcp`]; tests inject mocks.
pub trait McpClient: Send + Sync {
    fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> BoxFuture<'_, Result<McpToolResult, NotesError>>;
}

/// Blanket delegation so `&impl McpClient` (and `Arc` derefs) plug in
/// wherever the port is consumed.
impl<M: McpClient> McpClient for &M {
    fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> BoxFuture<'_, Result<McpToolResult, NotesError>> {
        (**self).call_tool(name, arguments)
    }
}

impl<M: McpClient> McpClient for std::sync::Arc<M> {
    fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> BoxFuture<'_, Result<McpToolResult, NotesError>> {
        (**self).call_tool(name, arguments)
    }
}

/// The real client against a configured silverbullet-mcp server.
pub struct SilverBulletMcp {
    /// Base URL, e.g. `http://silverbullet-mcp:4000` (the `/mcp` path is
    /// appended per call).
    endpoint: Url,
    token: Option<String>,
    client: reqwest::Client,
    /// The server-assigned session id from `initialize`, if any. A
    /// poisoned lock is recoverable: the session is plain data, and a
    /// re-initialize heals any inconsistency.
    session: Mutex<Option<String>>,
}

static JSONRPC_ID: AtomicU64 = AtomicU64::new(1);

fn lock_session(session: &Mutex<Option<String>>) -> std::sync::MutexGuard<'_, Option<String>> {
    match session.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

impl SilverBulletMcp {
    pub fn new(endpoint: Url, token: Option<String>) -> Result<Self, NotesError> {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| NotesError::Unreachable(e.to_string()))?;
        Ok(SilverBulletMcp {
            endpoint,
            token,
            client,
            session: Mutex::new(None),
        })
    }

    fn mcp_url(&self) -> Url {
        // Fixed path appended to the configured endpoint (never a
        // user-controlled segment).
        let raw = format!("{}/mcp", self.endpoint.as_str().trim_end_matches('/'));
        Url::parse(&raw).unwrap_or_else(|_| self.endpoint.clone())
    }

    async fn post(&self, body: &Value, expect_session: bool) -> Result<Value, NotesError> {
        let Some(token) = self.token.as_deref() else {
            return Err(NotesError::Auth { status: 401 });
        };
        let mut req = self
            .client
            .post(self.mcp_url())
            .bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .json(body);
        if expect_session {
            let session = lock_session(&self.session).clone();
            if let Some(session) = session {
                req = req.header("mcp-session-id", session);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| NotesError::Unreachable(e.to_string()))?;
        let status = resp.status().as_u16();
        if status == 401 || status == 403 {
            return Err(NotesError::Auth { status });
        }
        if !resp.status().is_success() {
            // Capped error-body read (finding #71): the upstream status is
            // the signal here, so an oversized or unreadable error body
            // must not mask it.
            let message = match read_capped(resp).await {
                Ok(text) => text.chars().take(300).collect(),
                Err(_) => "upstream error (body unreadable or too large)".to_string(),
            };
            return Err(NotesError::Upstream { status, message });
        }
        let headers = resp.headers().clone();
        let payload = parse_payload(resp).await?;
        // Capture the server-assigned session id on initialize.
        if let Some(session) = headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
        {
            *lock_session(&self.session) = Some(session);
        }
        Ok(payload)
    }

    /// One-shot initialize handshake (idempotent: skipped when a session
    /// is already established).
    async fn ensure_initialized(&self) -> Result<(), NotesError> {
        if lock_session(&self.session).is_some() {
            return Ok(());
        }
        let id = JSONRPC_ID.fetch_add(1, Ordering::Relaxed);
        let init = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "dnd-companion", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        let payload = self.post(&init, false).await?;
        if let Some(error) = payload.get("error") {
            return Err(NotesError::Upstream {
                status: 200,
                message: error.to_string().chars().take(300).collect(),
            });
        }
        // Notify initialized (a notification: no id, no meaningful reply).
        let notification = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        let _ = self.post(&notification, true).await;
        Ok(())
    }
}

impl McpClient for SilverBulletMcp {
    fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> BoxFuture<'_, Result<McpToolResult, NotesError>> {
        let name = name.to_string();
        Box::pin(async move {
            self.ensure_initialized().await?;
            // Finding #67: the server drops its in-memory sessions on
            // restart (update.sh restarts silverbullet-mcp on every
            // update) and then answers 404 "Session not found" for the
            // cached id — forever, if the client never re-initializes.
            // MCP Streamable-HTTP session-expiry semantics: on a 404
            // while a session id was attached, clear the cache and
            // retry the whole send ONCE (the retry re-runs
            // `ensure_initialized` → a fresh `initialize`). Never a
            // loop: a second expiry surfaces as the error.
            let payload = match self.send_tool_call(&name, &arguments).await {
                SendOutcome::Ok(payload) => payload,
                SendOutcome::SessionExpired => {
                    *lock_session(&self.session) = None;
                    self.ensure_initialized().await?;
                    match self.send_tool_call(&name, &arguments).await {
                        SendOutcome::Ok(payload) => payload,
                        SendOutcome::SessionExpired => {
                            return Err(NotesError::Upstream {
                                status: 404,
                                message: "MCP session expired again after re-initialize".into(),
                            });
                        }
                        SendOutcome::Err(err) => return Err(err),
                    }
                }
                SendOutcome::Err(err) => return Err(err),
            };
            if let Some(error) = payload.get("error") {
                return Err(NotesError::Upstream {
                    status: 200,
                    message: error.to_string().chars().take(500).collect(),
                });
            }
            let result = payload.get("result").cloned().unwrap_or(Value::Null);
            let is_error = result
                .get("isError")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mut text = String::new();
            if let Some(content) = result.get("content").and_then(|c| c.as_array()) {
                for part in content {
                    if let Some(t) = part.get("text").and_then(|t| t.as_str()) {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(t);
                    }
                }
            }
            Ok(McpToolResult {
                text,
                structured: result.get("structuredContent").cloned(),
                is_error,
            })
        })
    }
}

/// One `tools/call` send attempt.
enum SendOutcome {
    Ok(Value),
    Err(NotesError),
    /// 404 while a session id was attached: the server dropped the
    /// session (Streamable-HTTP session-expiry semantics — the server
    /// restart case of finding #67). Signal to clear + re-initialize.
    SessionExpired,
}

impl SilverBulletMcp {
    /// Sends one `tools/call` request and classifies the outcome.
    async fn send_tool_call(&self, name: &str, arguments: &Value) -> SendOutcome {
        let id = JSONRPC_ID.fetch_add(1, Ordering::Relaxed);
        let request = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": name, "arguments": arguments }
        });
        // Whether this attempt carries a session id: a 404 without one
        // is an upstream problem, not an expiry — it must not trigger
        // the retry (finding #67: no cached session → no loop).
        let had_session = lock_session(&self.session).is_some();
        match self.post(&request, true).await {
            Ok(payload) => SendOutcome::Ok(payload),
            Err(NotesError::Upstream { status: 404, .. }) if had_session => {
                SendOutcome::SessionExpired
            }
            Err(err) => SendOutcome::Err(err),
        }
    }
}

/// Reads a response body capped at [`MAX_MCP_BODY_BYTES`] (CWE-400,
/// finding #71): the content-length is checked first when the server
/// declares it, then the stream is consumed chunk-wise and abandoned the
/// moment the cap is crossed — a misbehaving server cannot make the app
/// buffer an unbounded response.
async fn read_capped(mut resp: reqwest::Response) -> Result<String, NotesError> {
    if let Some(len) = resp.content_length()
        && len as usize > MAX_MCP_BODY_BYTES
    {
        return Err(NotesError::TooLarge {
            size: len as usize,
            max: MAX_MCP_BODY_BYTES,
        });
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| NotesError::Upstream {
        status: 200,
        message: e.to_string(),
    })? {
        buf.extend_from_slice(&chunk);
        if buf.len() > MAX_MCP_BODY_BYTES {
            return Err(NotesError::TooLarge {
                size: buf.len(),
                max: MAX_MCP_BODY_BYTES,
            });
        }
    }
    String::from_utf8(buf).map_err(|_| NotesError::Upstream {
        status: 200,
        message: "non-UTF8 response body".into(),
    })
}

/// Reads a JSON-RPC response body. Streamable-HTTP servers answer either
/// with plain JSON or with an SSE stream whose `data:` lines carry the
/// JSON-RPC messages; detection is by body shape (some proxies normalize
/// the Content-Type away, so it is not authoritative): a direct JSON
/// parse is tried first, then the `data:` lines are scanned.
async fn parse_payload(resp: reqwest::Response) -> Result<Value, NotesError> {
    let body = read_capped(resp).await?;
    let direct = serde_json::from_str::<Value>(&body).ok().filter(|value| {
        value.get("id").is_some() || value.get("result").is_some() || value.get("error").is_some()
    });
    if let Some(value) = direct {
        return Ok(value);
    }
    for line in body.lines() {
        let Some(data) = line.strip_prefix("data:") else {
            continue;
        };
        let data = data.trim();
        if data.is_empty() {
            continue;
        }
        if let Ok(value) = serde_json::from_str::<Value>(data)
            && value.get("id").is_some()
        {
            return Ok(value);
        }
    }
    Err(NotesError::Upstream {
        status: 200,
        message: "response carried no JSON-RPC message".into(),
    })
}
