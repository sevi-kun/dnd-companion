//! The AI chat routes (M4): the panel, conversation list, message send
//! (SSE stream), history search, AI status, and the **patch-approval
//! gate** (spec §4.5, ARCHITECTURE §2/§7, ADR-006).
//!
//! Security posture (spec §8):
//! - every route is behind the central auth middleware; every POST carries
//!   the per-session CSRF header (enforced centrally — CWE-352);
//! - every query is scoped by `user_id` (ADR-004): another user's
//!   conversation/proposal is a 404;
//! - the SSE stream is just a response body on an authenticated,
//!   CSRF-checked POST — the browser cannot reach Ollama directly and the
//!   chat cannot make the server fetch arbitrary URLs (CWE-918: only the
//!   configured endpoint is ever called, inside `dnd-companion-ai`);
//! - LLM output is untrusted (CWE-94/79): SSE payloads are JSON-encoded
//!   (never raw HTML), citations are resolved against the index before they
//!   are rendered as links, and assistant text is rendered escaped by
//!   askama;
//! - the approval gate is server-side: `propose_sheet_patch` only creates a
//!   `pending` row; applying happens exclusively in `approve_proposal`,
//!   through the M2 `core::patch` grammar and the revision-checked atomic
//!   write — never auto-applied.

use std::convert::Infallible;
use std::time::Duration;

use askama::Template;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Json, Response};
use axum::{Extension, Form};
use dnd_companion_ai::tool_loop::{
    ChatContext, LoopEvent, MAX_ITERATIONS, ToolExecutors, ToolRecord, run_chat,
};
use dnd_companion_ai::{ChatMessage, ChatRole};
use dnd_companion_core::patch::{self, SheetPatch};
use dnd_companion_core::{Citation, Ruleset};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::UnboundedReceiverStream;

use crate::characters::{self, CharacterRow};
use crate::chat::{self, ChatSearchRow, ConversationRow, MessageRow, ProposalRow};
use crate::middleware::CurrentUser;
use crate::notes::{self, NoteProposalRow};
use crate::state::AppState;
use crate::templates;

/// Body limit for chat message posts (small JSON envelope).
const CHAT_MSG_LIMIT: usize = 16 * 1024;
/// Stored/sent user message cap (chars).
const MAX_STORED_MESSAGE_CHARS: usize = 4000;

// --- View models -----------------------------------------------------------

/// One rendered segment of a message: plain text, or a resolved citation
/// link (label + docs URL). Built server-side; only resolved citations
/// become links. Struct-with-accessors so askama templates can branch
/// without enum-path imports.
#[derive(Debug, Clone)]
pub struct Segment {
    pub text: String,
    pub link: Option<(String, String)>,
}

impl Segment {
    fn txt(t: impl Into<String>) -> Segment {
        Segment {
            text: t.into(),
            link: None,
        }
    }
    fn link(label: String, url: String) -> Segment {
        Segment {
            text: String::new(),
            link: Some((label, url)),
        }
    }
    pub fn is_link(&self) -> bool {
        self.link.is_some()
    }
    pub fn text(&self) -> &str {
        &self.text
    }
    pub fn label(&self) -> &str {
        self.link.as_ref().map(|(l, _)| l.as_str()).unwrap_or("")
    }
    pub fn url(&self) -> &str {
        self.link.as_ref().map(|(_, u)| u.as_str()).unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub struct ToolRecView {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct PatchView {
    pub path: String,
    pub op: String,
    /// JSON rendering of the value (askama-escaped), empty for `clear`.
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct ProposalView {
    pub id: i64,
    pub conversation_id: i64,
    pub summary: String,
    pub patches: Vec<PatchView>,
    pub status: String,
    pub pending: bool,
    pub character_id: i64,
    pub base_revision: i64,
    /// Optional note for decided/failed cards (e.g. conflict reason).
    pub note: Option<String>,
}

impl ProposalView {
    fn from_row(row: &ProposalRow) -> Self {
        let patch: SheetPatch = row.patch().unwrap_or_else(|_| SheetPatch {
            summary: row.summary.clone(),
            patches: Vec::new(),
        });
        ProposalView {
            id: row.id,
            conversation_id: row.conversation_id,
            summary: row.summary.clone(),
            patches: patch
                .patches
                .iter()
                .map(|p| PatchView {
                    path: p.path.clone(),
                    op: match p.op {
                        patch::PatchOp::Set => "set".into(),
                        patch::PatchOp::Clear => "clear".into(),
                    },
                    value: match &p.value {
                        Some(v) => v.to_string(),
                        None => String::new(),
                    },
                })
                .collect(),
            status: row.status.clone(),
            pending: row.status == "pending",
            character_id: row.character_id,
            base_revision: row.base_revision,
            note: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MessageView {
    pub id: i64,
    pub role: String,
    pub segments: Vec<Segment>,
    pub tools: Vec<ToolRecView>,
    pub proposals: Vec<ProposalView>,
    pub note_proposals: Vec<crate::routes::notes::NoteProposalView>,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct ConvItem {
    pub id: i64,
    pub title: String,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct StatusView {
    pub available: bool,
    pub tools: bool,
    pub model: String,
}

/// Splits message content into text/citation-link segments. A `[...]`
/// span becomes a link only when it parses as `name|source` AND matches a
/// resolved citation (case-insensitive) — otherwise it stays plain text
/// (ARCHITECTURE §7: only index-resolved citations become links).
fn build_segments(content: &str, citations: &[Citation]) -> Vec<Segment> {
    let mut out: Vec<Segment> = Vec::new();
    let mut pos = 0usize;
    while let Some(open_rel) = content[pos..].find('[') {
        let open = pos + open_rel;
        let Some(close_rel) = content[open + 1..].find(']') else {
            break;
        };
        let close = open + 1 + close_rel;
        let inner = &content[open + 1..close];
        let resolved = dnd_companion_core::RuleRef::parse(inner)
            .ok()
            .and_then(|r| {
                citations
                    .iter()
                    .find(|c| {
                        c.name.eq_ignore_ascii_case(&r.name)
                            && c.source.eq_ignore_ascii_case(&r.source)
                    })
                    .map(|c| (r.to_key(), c.docs_url()))
            });
        if let Some((label, url)) = resolved {
            if open > pos {
                out.push(Segment::txt(content[pos..open].to_string()));
            }
            out.push(Segment::link(label, url));
            pos = close + 1;
        } else {
            // Not a resolved citation: emit through the '[' and continue.
            out.push(Segment::txt(content[pos..open + 1].to_string()));
            pos = open + 1;
        }
    }
    if pos < content.len() {
        out.push(Segment::txt(content[pos..].to_string()));
    }
    // Merge adjacent text segments.
    let mut merged: Vec<Segment> = Vec::with_capacity(out.len());
    for seg in out {
        match (merged.last_mut(), &seg) {
            (Some(t), s) if t.link.is_none() && s.link.is_none() => t.text.push_str(&s.text),
            _ => merged.push(seg),
        }
    }
    merged
}

fn message_view(
    row: &MessageRow,
    proposals: &[ProposalRow],
    note_proposals: &[NoteProposalRow],
) -> MessageView {
    let citations = row.citations();
    let tools: Vec<ToolRecView> = row
        .tool_json
        .as_deref()
        .and_then(|j| serde_json::from_str::<Vec<ToolRecord>>(j).ok())
        .unwrap_or_default()
        .into_iter()
        .map(|t| ToolRecView {
            name: t.name,
            ok: t.ok,
            detail: t.detail,
        })
        .collect();
    MessageView {
        id: row.id,
        role: row.role.clone(),
        segments: build_segments(&row.content, &citations),
        tools,
        proposals: proposals
            .iter()
            .filter(|p| p.message_id == Some(row.id))
            .map(ProposalView::from_row)
            .collect(),
        note_proposals: note_proposals
            .iter()
            .filter(|p| p.message_id == Some(row.id))
            .map(crate::routes::notes::NoteProposalView::from_row)
            .collect(),
        created_at: row.created_at.clone(),
    }
}

// --- Templates ---------------------------------------------------------------

#[derive(Template)]
#[template(path = "chat_panel.html")]
struct ChatPanelTemplate {
    status: StatusView,
    conversations: Vec<ConvItem>,
    active_conversation_id: i64,
    messages: Vec<MessageView>,
    pending_notes: Vec<crate::routes::notes::NoteProposalView>,
}

#[derive(Template)]
#[template(path = "chat_messages.html")]
pub struct ChatMessagesTemplate {
    pub messages: Vec<MessageView>,
}

#[derive(Template)]
#[template(path = "proposal_card.html")]
pub struct ProposalCardTemplate {
    pub p: ProposalView,
}

fn status_view(state: &AppState) -> StatusView {
    let s = state.ai().status();
    StatusView {
        available: s.available,
        tools: s.tools,
        model: s.model,
    }
}

async fn panel_view(
    state: &AppState,
    user_id: i64,
    csrf_token: &str,
    active_id: Option<i64>,
) -> anyhow::Result<ChatPanelTemplate> {
    let pool = state.pool();
    let conversations = chat::list_conversations(pool, user_id).await?;
    let active_id = active_id
        .filter(|id| conversations.iter().any(|c| c.id == *id))
        .or_else(|| conversations.first().map(|c| c.id));
    let items: Vec<ConvItem> = conversations
        .iter()
        .map(|c| ConvItem {
            id: c.id,
            title: c.title.clone(),
            active: Some(c.id) == active_id,
        })
        .collect();
    let mut messages = Vec::new();
    if let Some(id) = active_id {
        let rows = chat::list_messages(pool, id).await?;
        let proposals = chat::list_proposals(pool, id).await?;
        let note_proposals = notes::list_note_proposals_for_conversation(pool, user_id, id).await?;
        messages = rows
            .iter()
            .map(|r| message_view(r, &proposals, &note_proposals))
            .collect();
    }
    // Pending note writes the user has not decided on yet (journal,
    // mirror, or chat proposals from earlier turns) stay visible.
    let pending = notes::list_pending_note_proposals(pool, user_id)
        .await
        .unwrap_or_default()
        .iter()
        .map(crate::routes::notes::NoteProposalView::from_row)
        .collect();
    let _ = csrf_token;
    Ok(ChatPanelTemplate {
        status: status_view(state),
        conversations: items,
        active_conversation_id: active_id.unwrap_or(0),
        messages,
        pending_notes: pending,
    })
}

// --- Handlers -----------------------------------------------------------------

/// `GET /chat` — the chat panel inner HTML (conversation list + active
/// conversation's messages). Loaded into `#chat-panel` by chat.js.
pub async fn panel(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
) -> Response {
    match panel_view(&state, user.user_id, &user.csrf_token, None).await {
        Ok(tpl) => templates::render(tpl),
        Err(err) => {
            tracing::error!(%err, "chat panel render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `GET /chat/conversations/{id}` — the messages partial (ownership
/// checked; 404 for other users' conversations).
pub async fn messages(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let pool = state.pool().clone();
    match chat::get_conversation(&pool, user.user_id, id).await {
        Ok(Some(_)) => {}
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            tracing::error!(%err, "conversation load failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    let rows = match chat::list_messages(&pool, id).await {
        Ok(r) => r,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let proposals = match chat::list_proposals(&pool, id).await {
        Ok(p) => p,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let note_proposals =
        match notes::list_note_proposals_for_conversation(&pool, user.user_id, id).await {
            Ok(p) => p,
            Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    let messages = rows
        .iter()
        .map(|r| message_view(r, &proposals, &note_proposals))
        .collect();
    templates::render(ChatMessagesTemplate { messages })
}

#[derive(Deserialize)]
pub struct NewConversationForm {
    character_id: Option<String>,
}

/// `POST /chat/conversations` — create a conversation (optionally bound
/// to a character the user owns). Responds with the re-rendered panel.
pub async fn create_conversation(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Form(form): Form<NewConversationForm>,
) -> Response {
    let character_id = match form.character_id.as_deref() {
        None | Some("") => None,
        Some(raw) => match raw.trim().parse::<i64>() {
            Ok(id) => match characters::get_character(state.pool(), user.user_id, id).await {
                Ok(Some(_)) => Some(id),
                _ => return (StatusCode::BAD_REQUEST, "unknown character").into_response(),
            },
            Err(_) => return (StatusCode::BAD_REQUEST, "bad character id").into_response(),
        },
    };
    match chat::create_conversation(state.pool(), user.user_id, character_id, "New chat").await {
        Ok(conv) => match panel_view(&state, user.user_id, &user.csrf_token, Some(conv.id)).await {
            Ok(tpl) => templates::render(tpl),
            Err(err) => {
                tracing::error!(%err, "chat panel render failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        },
        Err(err) => {
            tracing::error!(%err, "conversation create failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct SendMessage {
    content: String,
}

/// `POST /chat/conversations/{id}/message` — send a message; responds with
/// an SSE stream of `delta` / `tool` / `proposal` / `done` / `error` events.
/// The tool loop runs in a spawned task; messages and proposals are
/// persisted to SQLite scoped by the conversation's owner.
pub async fn send_message(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Json(req): Json<SendMessage>,
) -> Response {
    let pool = state.pool().clone();
    // Ownership check (404 semantics for other users' conversations).
    let conv: ConversationRow = match chat::get_conversation(&pool, user.user_id, id).await {
        Ok(Some(c)) => c,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            tracing::error!(%err, "conversation load failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };

    // Lazy recovery: if the endpoint was down at startup, probe again now.
    if !state.ai().status().available {
        state.ai().probe(Duration::from_secs(5)).await;
    }
    let (tx, rx) = mpsc::unbounded_channel::<Result<Event, Infallible>>();
    if !state.ai().status().available {
        let _ = tx.send(Ok(sse_event(
            "error",
            &json!({
                "code": "offline",
                "message": "The AI endpoint is offline — the rest of the app is unaffected. Retry when Ollama answers again."
            }),
        )));
        return sse_response(UnboundedReceiverStream::new(rx));
    }

    let content: String = req.content.chars().take(MAX_STORED_MESSAGE_CHARS).collect();
    if content.trim().is_empty() {
        let _ = tx.send(Ok(sse_event(
            "error",
            &json!({"code": "empty", "message": "empty message"}),
        )));
        return sse_response(UnboundedReceiverStream::new(rx));
    }
    let user_msg = match chat::append_message(&pool, id, "user", &content, None, None).await {
        Ok(m) => m,
        Err(err) => {
            tracing::error!(%err, "persist user message failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    // First user message becomes the conversation title.
    let title: String = content.chars().take(60).collect();
    let _ = chat::set_conversation_title(&pool, user.user_id, id, &title).await;

    // Build the loop context: history (excluding the message just
    // persisted — run_chat appends it as the new user turn) + the
    // conversation's character sheet.
    let history_rows = chat::list_messages(&pool, id).await.unwrap_or_default();
    let history: Vec<ChatMessage> = history_rows
        .iter()
        .filter(|m| m.id != user_msg.id && (m.role == "user" || m.role == "assistant"))
        .map(|m| ChatMessage {
            role: if m.role == "user" {
                ChatRole::User
            } else {
                ChatRole::Assistant
            },
            content: m.content.clone(),
            tool_calls: Vec::new(),
            tool_call_id: None,
            name: None,
        })
        .collect();
    let (sheet, character_id, revision, ruleset) = match conv.character_id {
        Some(cid) => match characters::get_character(&pool, user.user_id, cid).await {
            Ok(Some(row)) => {
                let rs = row.ruleset;
                let rev = row.revision;
                let sheet = row.sheet().ok();
                (sheet, Some(cid), rev, rs)
            }
            _ => (None, Some(cid), 0, Ruleset::V2024),
        },
        None => (None, None, 0, Ruleset::V2024),
    };
    let status = state.ai().status();
    let ctx = ChatContext {
        ruleset,
        sheet,
        character_id,
        sheet_revision: revision,
        history,
        tools_enabled: status.tools,
        call_timeout: state.ai().call_timeout,
        system_override: None,
    };

    let ai = state.ai().clone();
    let rules = state.ai().rules.clone();
    let notes = state.ai().notes.clone();
    let client = state.ai().client.clone();
    let pool2 = pool.clone();
    let conv_id = id;
    let user_id = user.user_id;
    let user_msg_id = user_msg.id;
    let task = tokio::spawn(async move {
        let exec = ToolExecutors {
            rules: &*rules,
            notes: &*notes,
        };
        let client: &dyn dnd_companion_ai::LlmClient = &*client;
        let tx2 = tx.clone();
        let mut sink = move |ev: LoopEvent| {
            // The loop's own Done/Proposal/NoteProposal echoes are not
            // forwarded: the route below emits the single authoritative
            // `done` (with messageId/citations), one `proposal` event per
            // persisted sheet-patch row, and one `noteproposal` event per
            // persisted note-write row (each with its id), so the client
            // never sees a proposal twice (review #52 pattern).
            if matches!(
                ev,
                LoopEvent::Done | LoopEvent::Proposal(_) | LoopEvent::NoteProposal(_)
            ) {
                return;
            }
            let event = match ev {
                LoopEvent::Done | LoopEvent::Proposal(_) | LoopEvent::NoteProposal(_) => {
                    unreachable!("handled above")
                }
                LoopEvent::Delta(d) => sse_event("delta", &json!({"text": d})),
                LoopEvent::ToolStart { name } => {
                    sse_event("tool", &json!({"name": name, "phase": "start"}))
                }
                LoopEvent::ToolEnd { name, ok, error } => sse_event(
                    "tool",
                    &json!({"name": name, "phase": "end", "ok": ok, "error": error}),
                ),
            };
            let _ = tx2.send(Ok(event));
        };
        let turn = run_chat(client, &exec, &ctx, &content, &mut sink);
        let outcome = match tokio::time::timeout(ai.turn_timeout, turn).await {
            Err(_) => {
                let _ = tx.send(Ok(sse_event(
                    "error",
                    &json!({"code": "timeout", "message": "the AI turn timed out"}),
                )));
                return;
            }
            Ok(Err(e)) => {
                tracing::warn!(%e, "chat turn failed");
                let offline = matches!(
                    e,
                    dnd_companion_ai::LlmError::Unreachable(_)
                        | dnd_companion_ai::LlmError::Timeout(_)
                );
                if offline {
                    ai.set_available(false);
                    // Hard LLM failure before any assistant message exists:
                    // roll back the just-persisted user row so the history
                    // holds no orphan question without an answer (#51).
                    match chat::delete_message(&pool2, conv_id, user_msg_id, user_id).await {
                        Ok(0) => tracing::warn!("user-message rollback matched 0 rows"),
                        Ok(_) => {}
                        Err(err) => tracing::error!(%err, "user-message rollback failed"),
                    }
                }
                let _ = tx.send(Ok(sse_event(
                    "error",
                    &json!({"code": if offline { "offline" } else { "llm" }, "message": e.to_string()}),
                )));
                return;
            }
            Ok(Ok(o)) => o,
        };
        // Persist the assistant message (citations already index-validated).
        let tool_json =
            serde_json::to_string(&outcome.tool_records).unwrap_or_else(|_| "[]".into());
        let assistant = match chat::append_message(
            &pool2,
            conv_id,
            "assistant",
            &outcome.text,
            Some(&outcome.citations),
            Some(&tool_json),
        )
        .await
        {
            Ok(m) => m,
            Err(err) => {
                tracing::error!(%err, "persist assistant message failed");
                let _ = tx.send(Ok(sse_event(
                    "error",
                    &json!({"code": "db", "message": "could not persist the answer"}),
                )));
                return;
            }
        };
        // Persist note-write proposals (pending — written only via the
        // note approval route; M5 gate).
        for note_proposal in &outcome.note_proposals {
            match notes::create_from_loop(&pool2, user_id, conv_id, assistant.id, note_proposal)
                .await
            {
                Ok(row) => {
                    let _ = tx.send(Ok(sse_event(
                        "noteproposal",
                        &json!({"id": row.id, "path": row.path, "status": "pending"}),
                    )));
                }
                Err(err) => tracing::warn!(%err, "persist note proposal failed"),
            }
        }
        // Persist proposals (pending — applied only via the approval route).
        for patch in &outcome.proposals {
            if let Some(cid) = character_id {
                match chat::create_proposal(
                    &pool2,
                    conv_id,
                    Some(assistant.id),
                    cid,
                    revision,
                    patch,
                )
                .await
                {
                    Ok(row) => {
                        let _ = tx.send(Ok(sse_event(
                            "proposal",
                            &json!({"id": row.id, "summary": patch.summary, "status": "pending"}),
                        )));
                    }
                    Err(err) => tracing::warn!(%err, "persist proposal failed"),
                }
            }
        }
        let _ = tx.send(Ok(sse_event(
            "done",
            &json!({
                "messageId": assistant.id,
                "conversationId": conv_id,
                "citations": outcome.citations,
            }),
        )));
    });

    // Abort the turn when the client disconnects (review #55): the SSE
    // response body owns the stream below; dropping it (connection closed)
    // drops the guard, which aborts the spawned task instead of letting
    // it run to turn_timeout. On normal completion abort() is a no-op and
    // persistence semantics are unchanged.
    struct AbortOnDrop(tokio::task::JoinHandle<()>);
    impl Drop for AbortOnDrop {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let guard = AbortOnDrop(task);
    let stream = UnboundedReceiverStream::new(rx).map(move |item| {
        let _guard = &guard;
        item
    });
    sse_response(stream)
}

fn sse_event(name: &str, data: &Value) -> Event {
    // JSON-encoded payload: no raw newlines, no HTML — CWE-79 at the SSE
    // boundary; the client renders via textContent/DOM APIs only.
    Event::default().event(name).data(data.to_string())
}

fn sse_response<S>(stream: S) -> Response
where
    S: tokio_stream::Stream<Item = Result<Event, Infallible>> + Send + 'static,
{
    Sse::new(stream)
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .text(":keep-alive"),
        )
        .into_response()
}

/// `GET /chat/status` — the AI runtime status. Always re-probes the endpoint
/// (bounded, 5 s) so a mid-session outage flips the answer to unavailable
/// instead of serving a stale "available" (review #51).
pub async fn status(
    State(state): State<AppState>,
    Extension(CurrentUser(_)): Extension<CurrentUser>,
) -> Response {
    state.ai().probe(Duration::from_secs(5)).await;
    let s = state.ai().status();
    Json(json!({
        "available": s.available,
        "tools": s.tools,
        "model": s.model,
        "iterationsMax": MAX_ITERATIONS,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub struct SearchQuery {
    q: String,
}

/// `GET /chat/search?q=` — searchable conversation history (user-scoped).
pub async fn search(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    axum::extract::Query(query): axum::extract::Query<SearchQuery>,
) -> Response {
    match chat::search_messages(state.pool(), user.user_id, &query.q, 20).await {
        Ok(rows) => {
            let out: Vec<Value> = rows
                .iter()
                .map(|r: &ChatSearchRow| {
                    json!({
                        "conversationId": r.conversation_id,
                        "conversationTitle": r.conversation_title,
                        "messageId": r.message_id,
                        "role": r.role,
                        "snippet": r.snippet,
                        "createdAt": r.created_at,
                    })
                })
                .collect();
            Json(out).into_response()
        }
        Err(err) => {
            tracing::error!(%err, "chat search failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// --- The approval gate --------------------------------------------------------

/// Loads a pending proposal scoped by user (404 semantics otherwise).
async fn load_proposal_or_resp(
    state: &AppState,
    user_id: i64,
    conversation_id: i64,
    proposal_id: i64,
) -> Result<ProposalRow, Response> {
    match chat::get_proposal(state.pool(), user_id, conversation_id, proposal_id).await {
        Ok(Some(p)) => Ok(p),
        Ok(None) => Err(StatusCode::NOT_FOUND.into_response()),
        Err(err) => {
            tracing::error!(%err, "proposal load failed");
            Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

fn proposal_card_response(
    proposal: &ProposalRow,
    view: ProposalView,
    status: StatusCode,
    hx_trigger: Option<String>,
) -> Response {
    let mut resp = templates::render(ProposalCardTemplate { p: view });
    *resp.status_mut() = status;
    if let Some(trigger) = hx_trigger
        && let Ok(v) = axum::http::HeaderValue::from_str(&trigger)
    {
        resp.headers_mut().insert("HX-Trigger", v);
    }
    let _ = proposal;
    resp
}

/// `POST /chat/conversations/{cid}/proposals/{pid}/approve` — the ONLY
/// place a proposed patch is applied. CSRF-protected (central middleware);
/// applies through the M2 `core::patch` grammar and the revision-checked
/// atomic write. Never auto-applies; a moved revision → 409 + `failed`.
pub async fn approve_proposal(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path((conversation_id, proposal_id)): Path<(i64, i64)>,
) -> Response {
    let proposal =
        match load_proposal_or_resp(&state, user.user_id, conversation_id, proposal_id).await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let mut view = ProposalView::from_row(&proposal);
    if proposal.status != "pending" {
        return proposal_card_response(&proposal, view, StatusCode::CONFLICT, None);
    }
    let row: CharacterRow =
        match characters::get_character(state.pool(), user.user_id, proposal.character_id).await {
            Ok(Some(r)) => r,
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(err) => {
                tracing::error!(%err, "character load failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    let mut sheet = match row.sheet() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(%err, "stored sheet invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let patch = match proposal.patch() {
        Ok(p) => p,
        Err(err) => {
            tracing::error!(%err, "stored proposal invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    for p in &patch.patches {
        if let Err(e) = patch::apply_patch(&mut sheet, p) {
            let _ = chat::set_proposal_status(
                state.pool(),
                user.user_id,
                conversation_id,
                proposal_id,
                "failed",
            )
            .await;
            view.note = Some(format!("patch rejected: {e}"));
            return proposal_card_response(&proposal, view, StatusCode::UNPROCESSABLE_ENTITY, None);
        }
    }
    match characters::update_character_sheet_at_revision(
        state.pool(),
        user.user_id,
        proposal.character_id,
        proposal.base_revision,
        &sheet,
    )
    .await
    {
        Ok(characters::UpdateOutcome::Updated) => {
            let _ = chat::set_proposal_status(
                state.pool(),
                user.user_id,
                conversation_id,
                proposal_id,
                "applied",
            )
            .await;
            let new_row =
                characters::get_character(state.pool(), user.user_id, proposal.character_id)
                    .await
                    .ok()
                    .flatten();
            let revision = new_row
                .as_ref()
                .map(|r| r.revision)
                .unwrap_or(proposal.base_revision + 1);
            view.status = "applied".into();
            view.pending = false;
            view.note = Some("applied".into());
            let trigger = format!(
                "{{\"sheetUpdated\": {{\"characterId\": {}, \"revision\": {}}}}}",
                proposal.character_id, revision
            );
            proposal_card_response(&proposal, view, StatusCode::OK, Some(trigger))
        }
        Ok(characters::UpdateOutcome::Conflict) => {
            let _ = chat::set_proposal_status(
                state.pool(),
                user.user_id,
                conversation_id,
                proposal_id,
                "failed",
            )
            .await;
            view.status = "failed".into();
            view.pending = false;
            view.note = Some(
                "the sheet changed since this proposal was made (revision moved) — not applied"
                    .into(),
            );
            proposal_card_response(&proposal, view, StatusCode::CONFLICT, None)
        }
        Ok(characters::UpdateOutcome::NotFound) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            tracing::error!(%err, "proposal apply failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /chat/conversations/{cid}/proposals/{pid}/reject` — reject a
/// pending proposal (nothing is applied).
pub async fn reject_proposal(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path((conversation_id, proposal_id)): Path<(i64, i64)>,
) -> Response {
    let proposal =
        match load_proposal_or_resp(&state, user.user_id, conversation_id, proposal_id).await {
            Ok(p) => p,
            Err(r) => return r,
        };
    let mut view = ProposalView::from_row(&proposal);
    if proposal.status != "pending" {
        return proposal_card_response(&proposal, view, StatusCode::CONFLICT, None);
    }
    match chat::set_proposal_status(
        state.pool(),
        user.user_id,
        conversation_id,
        proposal_id,
        "rejected",
    )
    .await
    {
        Ok(true) => {
            view.status = "rejected".into();
            view.pending = false;
            view.note = Some("rejected — nothing was applied".into());
            proposal_card_response(&proposal, view, StatusCode::OK, None)
        }
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(err) => {
            tracing::error!(%err, "proposal reject failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Re-export for the router's body limit.
pub const CHAT_BODY_LIMIT: usize = CHAT_MSG_LIMIT;
