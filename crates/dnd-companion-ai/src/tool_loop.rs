//! The tool-calling loop (ADR-006): lives here in `dnd-companion-ai`, not
//! in the HTTP crate. The loop drives the `LlmClient`, parses the model's
//! tool calls, executes them **through the injected ports only** (the app —
//! never the model — executes tools), and feeds results back.
//!
//! Discipline (spec §5.5 / ARCHITECTURE §7):
//! - fixed tool set ([`crate::tools::tool_defs`]); unknown names are
//!   non-fatal tool errors;
//! - size-capped inputs (args bytes) and results (chars, truncated with a
//!   marker);
//! - per-call timeout on the whole LLM stream and per tool call;
//! - failures are non-fatal: tool errors become tool-result messages, LLM
//!   errors end the turn with `Err` (the route turns that into an SSE
//!   error event; the rest of the app is unaffected);
//! - a hard cap on loop iterations, after which the model gets one final
//!   no-tools call to summarize;
//! - `propose_sheet_patch` only ever produces a validated proposal (see
//!   [`crate::propose`]); applying it is the approval route's job.

use std::time::Duration;

use futures::StreamExt;
use serde::Deserialize;

use dnd_companion_core::patch::SheetPatch;
use dnd_companion_core::{Citation, Ruleset, Sheet};

use crate::client::{ChatMessage, ChatRequest, LlmClient, LlmError, StreamEvent, ToolCall};
use crate::ports::{NoteExcerpt, NoteWriteProposal, NotesAccess, RulesSearch, ToolError};
use crate::prompt;
use crate::propose::parse_patch_proposal;
use crate::tools::{ToolNames, tool_defs};

/// Hard cap on tool-call iterations per turn.
pub const MAX_ITERATIONS: usize = 8;
/// Per-tool-call timeout.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(30);
/// Max serialized bytes of one tool call's arguments.
pub const MAX_TOOL_ARGS_BYTES: usize = 4 * 1024;
/// Max chars of one tool result fed back to the model (truncated).
pub const MAX_TOOL_RESULT_CHARS: usize = 4000;
/// Max chars of the accumulated assistant text streamed per turn.
pub const MAX_ANSWER_CHARS: usize = 16_000;
/// Max citations attached to one answer.
pub const MAX_CITATIONS: usize = 12;

/// Everything the loop needs to know about the turn.
pub struct ChatContext {
    pub ruleset: Ruleset,
    /// The active character's sheet snapshot (None → no sheet context,
    /// `propose_sheet_patch` is then rejected).
    pub sheet: Option<Sheet>,
    pub character_id: Option<i64>,
    pub sheet_revision: i64,
    /// Prior user/assistant messages (windowed by the caller or here).
    pub history: Vec<ChatMessage>,
    /// Whether the probed model supports tool calling.
    pub tools_enabled: bool,
    /// Per-LLM-call timeout (whole stream consumption).
    pub call_timeout: Duration,
    /// Replaces the standard system prompt (wizard assist per-step
    /// prompts).
    pub system_override: Option<String>,
}

/// The injected tool executors.
pub struct ToolExecutors<'a> {
    pub rules: &'a dyn RulesSearch,
    pub notes: &'a dyn NotesAccess,
}

/// Events streamed to the caller (the HTTP layer turns them into SSE).
pub enum LoopEvent {
    /// Assistant text chunk.
    Delta(String),
    /// A tool call started.
    ToolStart { name: String },
    /// A tool call finished (ok=false → error is set; non-fatal).
    ToolEnd {
        name: String,
        ok: bool,
        error: Option<String>,
    },
    /// A validated sheet-patch proposal (the HTTP layer persists it and
    /// renders the approval diff; nothing is applied).
    Proposal(SheetPatch),
    /// A validated note-write proposal (M5): the HTTP layer persists it
    /// and renders the approval card with the before/after preview;
    /// nothing is written to the space.
    NoteProposal(NoteWriteProposal),
    /// The turn finished normally.
    Done,
}

/// One persisted tool record (goes into `chat_messages.tool_json`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ToolRecord {
    pub name: String,
    pub ok: bool,
    /// Short bounded detail (result size or error), never raw payloads.
    pub detail: String,
}

/// The outcome of one finished turn.
pub struct ChatOutcome {
    pub text: String,
    pub citations: Vec<Citation>,
    pub proposals: Vec<SheetPatch>,
    pub note_proposals: Vec<NoteWriteProposal>,
    pub tool_records: Vec<ToolRecord>,
}

/// Runs one chat turn (user message → possibly several tool-call rounds →
/// final answer). Events go to `sink`; the returned outcome carries the
/// final text, validated citations, proposals, and tool records.
pub async fn run_chat(
    client: &dyn LlmClient,
    exec: &ToolExecutors<'_>,
    ctx: &ChatContext,
    user_msg: &str,
    sink: &mut (dyn FnMut(LoopEvent) + Send),
) -> Result<ChatOutcome, LlmError> {
    // No-tools degradation: retrieve rules context ourselves and inject it
    // into the system prompt (spec §5.5 — no tool calls for such models).
    let pre_retrieved = if ctx.tools_enabled {
        Vec::new()
    } else {
        match exec
            .rules
            .search(ctx.ruleset, user_msg, prompt::MAX_RULES_CHUNKS as u8)
            .await
        {
            Ok(chunks) => chunks,
            Err(e) => {
                tracing::warn!(%e, "no-tools retrieval failed; continuing without");
                Vec::new()
            }
        }
    };
    let sheet_view = ctx
        .sheet
        .as_ref()
        .map(|s| (s, dnd_companion_core::derive(s), ctx.sheet_revision));
    let mut messages = prompt::assemble(
        ctx.ruleset,
        ctx.tools_enabled,
        ctx.system_override.as_deref(),
        sheet_view.as_ref().map(|(s, d, r)| (*s, d, *r)),
        &ctx.history,
        &pre_retrieved,
        user_msg,
    );

    let mut proposals: Vec<SheetPatch> = Vec::new();
    let mut note_proposals: Vec<NoteWriteProposal> = Vec::new();
    let mut tool_records: Vec<ToolRecord> = Vec::new();
    let mut search_citations: Vec<Citation> = Vec::new();
    for c in &pre_retrieved {
        let cit = c.citation();
        if !search_citations.contains(&cit) {
            search_citations.push(cit);
        }
    }

    let mut iteration = 0usize;
    loop {
        iteration += 1;
        let allow_tools = ctx.tools_enabled && iteration <= MAX_ITERATIONS;
        let tools = if allow_tools { tool_defs() } else { Vec::new() };
        if iteration == MAX_ITERATIONS + 1 {
            messages.push(ChatMessage::user(
                "You have reached the tool-call limit for this turn. Answer now with what you \
                 have; do not call more tools.",
            ));
        }
        let req = ChatRequest {
            messages: messages.clone(),
            tools,
        };
        // Consume the stream under the per-call timeout.
        let mut text = String::new();
        let mut calls: Vec<ToolCall> = Vec::new();
        let consume = async {
            let mut stream = client.chat_stream(req);
            while let Some(item) = stream.next().await {
                match item? {
                    StreamEvent::Delta(d) => {
                        if text.chars().count() + d.chars().count() <= MAX_ANSWER_CHARS {
                            text.push_str(&d);
                            sink(LoopEvent::Delta(d));
                        }
                    }
                    StreamEvent::ToolCalls(tc) => calls.extend(tc),
                    StreamEvent::Done { .. } => break,
                }
            }
            Ok::<(), LlmError>(())
        };
        match tokio::time::timeout(ctx.call_timeout, consume).await {
            Err(_) => return Err(LlmError::Timeout(ctx.call_timeout)),
            Ok(Err(e)) => return Err(e),
            Ok(Ok(())) => {}
        }
        messages.push(ChatMessage::assistant(text.clone(), calls.clone()));

        // Finalize when there is nothing to execute — or when the
        // iteration cap removed the tools (a model that still emitted calls
        // gets its text answered, the calls are discarded: hard cap).
        if calls.is_empty() || !allow_tools {
            // Final answer: validate citations against the index.
            let candidates = prompt::extract_citation_refs(&text);
            let mut citations =
                prompt::resolve_citations(ctx.ruleset, &candidates, exec.rules).await;
            for c in search_citations {
                if citations.len() >= MAX_CITATIONS {
                    break;
                }
                if !citations.contains(&c) {
                    citations.push(c);
                }
            }
            sink(LoopEvent::Done);
            return Ok(ChatOutcome {
                text,
                citations,
                proposals,
                note_proposals,
                tool_records,
            });
        }

        for call in calls {
            sink(LoopEvent::ToolStart {
                name: call.name.clone(),
            });
            let executed = execute_tool(exec, ctx, &call, &mut search_citations).await;
            if let Some(p) = &executed.sheet_patch {
                sink(LoopEvent::Proposal(p.clone()));
                proposals.push(p.clone());
            }
            if let Some(n) = &executed.note_proposal {
                sink(LoopEvent::NoteProposal(n.clone()));
                note_proposals.push(n.clone());
            }
            sink(LoopEvent::ToolEnd {
                name: call.name.clone(),
                ok: executed.ok,
                error: if executed.ok {
                    None
                } else {
                    Some(executed.detail.clone())
                },
            });
            tool_records.push(ToolRecord {
                name: call.name.clone(),
                ok: executed.ok,
                detail: executed.detail,
            });
            messages.push(ChatMessage::tool(
                &call.id,
                &call.name,
                executed.result_text,
            ));
        }
    }
    // The loop only exits through the finalize-return above (the iteration
    // cap forces a no-tools final call), so this point is unreachable.
}

/// The result of executing one tool call.
struct ToolExecution {
    result_text: String,
    sheet_patch: Option<SheetPatch>,
    note_proposal: Option<NoteWriteProposal>,
    ok: bool,
    detail: String,
}

/// Executes one tool call through the ports. Returns the tool-result text
/// (bounded), optional validated proposals, ok, and a short detail string
/// for the persisted tool record.
async fn execute_tool(
    exec: &ToolExecutors<'_>,
    ctx: &ChatContext,
    call: &ToolCall,
    search_citations: &mut Vec<Citation>,
) -> ToolExecution {
    let tool = call.name.as_str();
    if !ToolNames::ALL.contains(&tool) {
        let e = ToolError::UnknownTool(tool.to_string());
        return ToolExecution {
            result_text: format!("error: {e}"),
            sheet_patch: None,
            note_proposal: None,
            ok: false,
            detail: e.to_string(),
        };
    }
    let args_raw = serde_json::to_string(&call.arguments).unwrap_or_default();
    if args_raw.len() > MAX_TOOL_ARGS_BYTES {
        let e = ToolError::TooLarge {
            tool: tool.into(),
            size: args_raw.len(),
            max: MAX_TOOL_ARGS_BYTES,
        };
        return ToolExecution {
            result_text: format!("error: {e}"),
            sheet_patch: None,
            note_proposal: None,
            ok: false,
            detail: e.to_string(),
        };
    }
    let result: Result<(String, Option<SheetPatch>, Option<NoteWriteProposal>), ToolError> =
        async {
            match tool {
                ToolNames::SEARCH_RULES => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Args {
                        query: String,
                        limit: Option<u8>,
                    }
                    let args: Args =
                        serde_json::from_value(call.arguments.clone()).map_err(|e| {
                            ToolError::InvalidArgs {
                                tool: tool.into(),
                                message: e.to_string(),
                            }
                        })?;
                    let query = prompt::truncate(args.query.trim(), 200);
                    if query.is_empty() {
                        return Err(ToolError::InvalidArgs {
                            tool: tool.into(),
                            message: "query must not be empty".into(),
                        });
                    }
                    let limit = args.limit.unwrap_or(5).clamp(1, 8);
                    let chunks = tokio::time::timeout(
                        TOOL_TIMEOUT,
                        exec.rules.search(ctx.ruleset, &query, limit),
                    )
                    .await
                    .map_err(|_| ToolError::TimedOut { tool: tool.into() })??;
                    for c in &chunks {
                        let cit = c.citation();
                        if !search_citations.contains(&cit) {
                            search_citations.push(cit);
                        }
                    }
                    let mut text = String::new();
                    for c in &chunks {
                        let line = format!(
                            "[{}] ({}) — {}\n",
                            c.ref_key(),
                            c.entity_type,
                            prompt::truncate(&c.excerpt, prompt::MAX_CHUNK_EXCERPT_CHARS)
                        );
                        text.push_str(&line);
                    }
                    if text.is_empty() {
                        text.push_str("no results");
                    }
                    Ok((prompt::truncate(&text, MAX_TOOL_RESULT_CHARS), None, None))
                }
                ToolNames::SEARCH_NOTES => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Args {
                        query: String,
                        limit: Option<u8>,
                    }
                    let args: Args =
                        serde_json::from_value(call.arguments.clone()).map_err(|e| {
                            ToolError::InvalidArgs {
                                tool: tool.into(),
                                message: e.to_string(),
                            }
                        })?;
                    let query = prompt::truncate(args.query.trim(), 200);
                    let limit = args.limit.unwrap_or(5).clamp(1, 8);
                    let hits =
                        tokio::time::timeout(TOOL_TIMEOUT, exec.notes.search_notes(&query, limit))
                            .await
                            .map_err(|_| ToolError::TimedOut { tool: tool.into() })??;
                    let text = if hits.is_empty() {
                        "no results".to_string()
                    } else {
                        let mut t = String::new();
                        for h in &hits {
                            t.push_str(&format!(
                                "{} — {}\n",
                                h.path,
                                prompt::truncate(&h.excerpt, 300)
                            ));
                        }
                        prompt::truncate(&t, MAX_TOOL_RESULT_CHARS)
                    };
                    Ok((text, None, None))
                }
                ToolNames::READ_NOTE => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Args {
                        path: String,
                    }
                    let args: Args =
                        serde_json::from_value(call.arguments.clone()).map_err(|e| {
                            ToolError::InvalidArgs {
                                tool: tool.into(),
                                message: e.to_string(),
                            }
                        })?;
                    let path = validate_note_path(&args.path).map_err(|message| {
                        ToolError::InvalidArgs {
                            tool: tool.into(),
                            message,
                        }
                    })?;
                    let exc: NoteExcerpt =
                        tokio::time::timeout(TOOL_TIMEOUT, exec.notes.read_note(&path))
                            .await
                            .map_err(|_| ToolError::TimedOut { tool: tool.into() })??;
                    Ok((
                        prompt::truncate(
                            &format!("# {}\n{}", exc.path, exc.content),
                            MAX_TOOL_RESULT_CHARS,
                        ),
                        None,
                        None,
                    ))
                }
                ToolNames::WRITE_NOTE => {
                    #[derive(Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct Args {
                        path: String,
                        content: String,
                    }
                    let args: Args =
                        serde_json::from_value(call.arguments.clone()).map_err(|e| {
                            ToolError::InvalidArgs {
                                tool: tool.into(),
                                message: e.to_string(),
                            }
                        })?;
                    let path = validate_note_path(&args.path).map_err(|message| {
                        ToolError::InvalidArgs {
                            tool: tool.into(),
                            message,
                        }
                    })?;
                    if args.content.chars().count() > 16 * 1024 {
                        return Err(ToolError::TooLarge {
                            tool: tool.into(),
                            size: args.content.len(),
                            max: 16 * 1024,
                        });
                    }
                    // Read the current page (the proposal's merge base and the
                    // before-side of the preview diff). A missing page is a
                    // `base_content: None` proposal, not an error; any other
                    // read failure (including unconfigured notes) fails the
                    // tool call non-fatally so no proposal is ever recorded
                    // against a stack we could not even read.
                    let base_content: Option<String> =
                        match tokio::time::timeout(TOOL_TIMEOUT, exec.notes.read_note(&path)).await
                        {
                            Err(_) => return Err(ToolError::TimedOut { tool: tool.into() }),
                            Ok(Err(ToolError::NotFound { .. })) => None,
                            Ok(Err(e)) => return Err(e),
                            Ok(Ok(exc)) => Some(exc.content),
                        };
                    let proposal = NoteWriteProposal {
                        path: path.to_string(),
                        base_content,
                        new_content: args.content,
                    };
                    let text = format!(
                        "note write proposal recorded for {} — shown to the user for approval; \
                     nothing is written to the space until the user approves it",
                        prompt::truncate(&path, 128)
                    );
                    Ok((text, None, Some(proposal)))
                }
                ToolNames::PROPOSE_SHEET_PATCH => {
                    let Some(sheet) = ctx.sheet.as_ref() else {
                        return Err(ToolError::InvalidArgs {
                            tool: tool.into(),
                            message: "no active character sheet in context".into(),
                        });
                    };
                    let patch = parse_patch_proposal(&call.arguments, sheet)?;
                    let text = format!(
                        "proposal recorded ({} patch(es)): {} — awaiting explicit user approval; \
                     nothing has been applied",
                        patch.patches.len(),
                        prompt::truncate(&patch.summary, 200)
                    );
                    Ok((text, Some(patch), None))
                }
                _ => unreachable!("checked against ToolNames::ALL above"),
            }
        }
        .await;

    match result {
        Ok((text, sheet_patch, note_proposal)) => {
            let detail = if let Some(p) = &sheet_patch {
                format!("proposal: {} patches", p.patches.len())
            } else if note_proposal.is_some() {
                "note write proposal".to_string()
            } else {
                format!("ok ({} chars)", text.chars().count())
            };
            ToolExecution {
                result_text: text,
                sheet_patch,
                note_proposal,
                ok: true,
                detail,
            }
        }
        Err(e) => {
            let msg = e.to_string();
            ToolExecution {
                result_text: format!("error: {}", prompt::truncate(&msg, 300)),
                sheet_patch: None,
                note_proposal: None,
                ok: false,
                detail: msg,
            }
        }
    }
}

/// Validates a note path the model sent: relative `*.md` path of
/// `[A-Za-z0-9._/-]` chars, no leading `/`, no empty segment, no `..`
/// segment (CWE-22 — note paths must stay inside the space; review #54).
fn validate_note_path(path: &str) -> Result<String, String> {
    // Relative path only: no leading '/', no empty segment ('//' or a
    // trailing '/'), no '..' segment — the M5 silverbullet-mcp client will
    // prefix the space root onto this, so it must stay inside the space
    // (CWE-22, review #54).
    let segments: Vec<&str> = path.split('/').collect();
    let ok = !path.is_empty()
        && path.len() <= 129
        && path.ends_with(".md")
        && !path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        && segments.iter().all(|seg| !seg.is_empty() && *seg != "..");
    if ok {
        Ok(path.to_string())
    } else {
        Err(format!(
            "path must be a relative .md path of [A-Za-z0-9._-] segments (1-128 chars, no leading '/', no empty segment, no '..') — got {path:?}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{ChatRole, ModelCapabilities, StreamEvent};
    use crate::ports::{NoteHit, RetrievedChunk};
    use crate::tools::tool_defs;
    use dnd_companion_core::Ruleset;
    use futures::stream;
    use std::sync::Mutex;

    // --- A scripted mock LLM -------------------------------------------------

    struct MockLlm {
        /// One scripted response per chat_stream call.
        scripts: Mutex<Vec<Result<Vec<StreamEvent>, LlmError>>>,
        calls: Mutex<Vec<ChatRequest>>,
    }

    impl MockLlm {
        fn new(scripts: Vec<Result<Vec<StreamEvent>, LlmError>>) -> Self {
            MockLlm {
                scripts: Mutex::new(scripts),
                calls: Mutex::new(Vec::new()),
            }
        }
    }

    impl LlmClient for MockLlm {
        fn capabilities(
            &self,
        ) -> crate::client::BoxFuture<'static, Result<ModelCapabilities, LlmError>> {
            Box::pin(async { Ok(ModelCapabilities { tools: true }) })
        }
        fn chat_stream(
            &self,
            req: ChatRequest,
        ) -> crate::client::BoxStream<'static, Result<StreamEvent, LlmError>> {
            self.calls.lock().unwrap().push(req);
            // Scripts are popped from the back: push them in reverse order.
            let script = self.scripts.lock().unwrap().pop().unwrap_or_else(|| {
                Ok(vec![StreamEvent::Done {
                    finish_reason: "stop".into(),
                }])
            });
            let items: Vec<Result<StreamEvent, LlmError>> = match script {
                Ok(evs) => evs.into_iter().map(Ok).collect(),
                Err(e) => vec![Err(e)],
            };
            stream::iter(items).boxed()
        }
        fn embed(
            &self,
            _input: &[String],
        ) -> crate::client::BoxFuture<'static, Result<Vec<Vec<f32>>, LlmError>> {
            Box::pin(async { Ok(vec![vec![0.1, 0.2]]) })
        }
    }

    // --- Mock ports ------------------------------------------------------------

    struct MockRules {
        chunks: Vec<RetrievedChunk>,
        resolved: Vec<Citation>,
    }

    impl RulesSearch for MockRules {
        fn search(
            &self,
            _ruleset: Ruleset,
            _query: &str,
            _limit: u8,
        ) -> crate::client::BoxFuture<'_, Result<Vec<RetrievedChunk>, ToolError>> {
            let chunks = self.chunks.clone();
            Box::pin(async move { Ok(chunks) })
        }
        fn resolve(
            &self,
            _ruleset: Ruleset,
            name: &str,
            source: &str,
        ) -> crate::client::BoxFuture<'_, Result<Option<Citation>, ToolError>> {
            let found = self
                .resolved
                .iter()
                .find(|c| c.name == name && c.source == source)
                .cloned();
            Box::pin(async move { Ok(found) })
        }
    }

    struct MockNotes;

    impl NotesAccess for MockNotes {
        fn search_notes(
            &self,
            _q: &str,
            _l: u8,
        ) -> crate::client::BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
            Box::pin(async {
                Err(ToolError::Unavailable {
                    tool: ToolNames::SEARCH_NOTES.into(),
                    reason: "available from M5".into(),
                })
            })
        }
        fn read_note(
            &self,
            _p: &str,
        ) -> crate::client::BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
            Box::pin(async {
                Err(ToolError::Unavailable {
                    tool: ToolNames::READ_NOTE.into(),
                    reason: "available from M5".into(),
                })
            })
        }
    }

    /// A notes port with a live `read_note` (the M5 write path needs the
    /// merge base): returns preset pages, `NotFound` for missing ones.
    struct MockNotesLive {
        pages: Vec<(&'static str, &'static str)>,
        reads: Mutex<Vec<String>>,
    }

    impl MockNotesLive {
        fn new(pages: Vec<(&'static str, &'static str)>) -> Self {
            MockNotesLive {
                pages,
                reads: Mutex::new(Vec::new()),
            }
        }
    }

    impl NotesAccess for MockNotesLive {
        fn search_notes(
            &self,
            _q: &str,
            _l: u8,
        ) -> crate::client::BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn read_note(
            &self,
            p: &str,
        ) -> crate::client::BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
            if let Ok(mut reads) = self.reads.lock() {
                reads.push(p.to_string());
            }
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
                    tool: ToolNames::READ_NOTE.into(),
                    message: "note not found".into(),
                })
            })
        }
    }

    fn chunk(name: &str, source: &str) -> RetrievedChunk {
        RetrievedChunk {
            ruleset: Ruleset::V2024,
            entity_type: "spell".into(),
            name: name.into(),
            source: source.into(),
            page_ref: "spells.html".into(),
            hash_path: format!("spells.html#{}_phb", name.to_lowercase()),
            excerpt: format!("excerpt of {name}"),
        }
    }

    fn ctx(sheet: Option<Sheet>, tools: bool) -> ChatContext {
        ChatContext {
            ruleset: Ruleset::V2024,
            sheet,
            character_id: Some(1),
            sheet_revision: 1,
            history: Vec::new(),
            tools_enabled: tools,
            call_timeout: Duration::from_secs(5),
            system_override: None,
        }
    }

    #[tokio::test]
    async fn simple_answer_streams_and_cites() {
        let client = MockLlm::new(vec![Ok(vec![
            StreamEvent::Delta("Fireball is ".into()),
            StreamEvent::Delta("[Fireball|PHB].".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ])]);
        let rules = MockRules {
            chunks: vec![chunk("Fireball", "PHB")],
            resolved: vec![Citation {
                name: "Fireball".into(),
                source: "PHB".into(),
                ruleset: Ruleset::V2024,
                hash_path: "spells.html#fireball_phb".into(),
            }],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let mut events = Vec::new();
        let outcome = run_chat(
            &client,
            &exec,
            &ctx(None, true),
            "what is fireball?",
            &mut |e| events.push(e),
        )
        .await
        .unwrap();
        assert_eq!(outcome.text, "Fireball is [Fireball|PHB].");
        assert_eq!(outcome.citations.len(), 1);
        assert_eq!(outcome.citations[0].hash_path, "spells.html#fireball_phb");
        assert!(outcome.proposals.is_empty());
        // the request carried the fixed tool set
        let calls = client.calls.lock().unwrap();
        assert_eq!(calls[0].tools.len(), tool_defs().len());
    }

    #[tokio::test]
    async fn tool_call_round_executes_and_feeds_back() {
        let client = MockLlm::new(vec![
            // second call: final answer (scripts are popped from the back)
            Ok(vec![
                StreamEvent::Delta("It deals 8d6 fire. [Fireball|PHB]".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            // first call: a search_rules tool call
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "search_rules".into(),
                    arguments: serde_json::json!({"query": "fireball", "limit": 3}),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![chunk("Fireball", "PHB")],
            resolved: vec![Citation {
                name: "Fireball".into(),
                source: "PHB".into(),
                ruleset: Ruleset::V2024,
                hash_path: "spells.html#fireball_phb".into(),
            }],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let mut events = Vec::new();
        let outcome = run_chat(
            &client,
            &exec,
            &ctx(None, true),
            "fireball damage?",
            &mut |e| events.push(e),
        )
        .await
        .unwrap();
        assert_eq!(outcome.text, "It deals 8d6 fire. [Fireball|PHB]");
        assert_eq!(outcome.tool_records.len(), 1);
        assert!(outcome.tool_records[0].ok);
        // events: ToolStart, ToolEnd, Delta, Done
        assert!(
            events
                .iter()
                .any(|e| matches!(e, LoopEvent::ToolStart { name } if name == "search_rules"))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, LoopEvent::ToolEnd { ok: true, .. }))
        );
        // second request carried a tool-result message
        let calls = client.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let tool_msg = calls[1]
            .messages
            .iter()
            .find(|m| m.role == crate::client::ChatRole::Tool)
            .unwrap();
        assert!(tool_msg.content.contains("[Fireball|PHB]"));
        assert_eq!(tool_msg.name.as_deref(), Some("search_rules"));
    }

    #[tokio::test]
    async fn propose_sheet_patch_emits_validated_proposal() {
        let sheet = Sheet::empty(Ruleset::V2024, "T");
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("I propose adding the spell.".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "propose_sheet_patch".into(),
                    arguments: serde_json::json!({
                        "summary": "add fireball",
                        "patches": [{"path": "spells.append", "op": "set", "value": "fireball|phb"}]
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let mut events = Vec::new();
        let outcome = run_chat(
            &client,
            &exec,
            &ctx(Some(sheet), true),
            "add fireball to my sheet",
            &mut |e| events.push(e),
        )
        .await
        .unwrap();
        assert_eq!(outcome.proposals.len(), 1);
        assert_eq!(outcome.proposals[0].patches[0].path, "spells.append");
        assert!(events.iter().any(|e| matches!(e, LoopEvent::Proposal(_))));
        // the tool result told the model nothing was applied
        let calls = client.calls.lock().unwrap();
        let tool_msg = calls[1]
            .messages
            .iter()
            .find(|m| m.role == crate::client::ChatRole::Tool)
            .unwrap();
        assert!(tool_msg.content.contains("nothing has been applied"));
    }

    /// M5: `write_note` never writes — it produces a proposal carrying the
    /// merge base (read through the port), and the tool result tells the
    /// model the user must approve.
    #[tokio::test]
    async fn write_note_records_proposal_and_never_writes() {
        let notes = MockNotesLive::new(vec![("journal/2026-12-15.md", "# Journal\n\nold")]);
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("Recorded.".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "write_note".into(),
                    arguments: serde_json::json!({
                        "path": "journal/2026-12-15.md",
                        "content": "# Journal\n\nnew section"
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &notes,
        };
        let mut events = Vec::new();
        let outcome = run_chat(&client, &exec, &ctx(None, true), "journal this", &mut |e| {
            events.push(e)
        })
        .await
        .unwrap();
        assert_eq!(outcome.note_proposals.len(), 1);
        let proposal = &outcome.note_proposals[0];
        assert_eq!(proposal.path, "journal/2026-12-15.md");
        assert_eq!(proposal.base_content.as_deref(), Some("# Journal\n\nold"));
        assert!(proposal.new_content.contains("new section"));
        // The merge base was read through the port (read-merge-write).
        assert_eq!(
            notes.reads.lock().unwrap().as_slice(),
            ["journal/2026-12-15.md"]
        );
        // The loop streamed the note-proposal event (the route persists it).
        assert!(
            events.iter().any(
                |e| matches!(e, LoopEvent::NoteProposal(p) if p.path == "journal/2026-12-15.md")
            )
        );
        // The model was told: approval required, nothing written.
        let calls = client.calls.lock().unwrap();
        let tool_msg = calls[1]
            .messages
            .iter()
            .find(|m| m.role == ChatRole::Tool)
            .unwrap();
        assert!(tool_msg.content.contains("approval"));
        assert!(tool_msg.content.contains("nothing is written"));
    }

    /// M5: a write to a page the space does not have yet records a
    /// `base_content: None` proposal (creation), not an error.
    #[tokio::test]
    async fn write_note_to_missing_page_proposes_creation() {
        let notes = MockNotesLive::new(vec![]);
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("ok".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "write_note".into(),
                    arguments: serde_json::json!({
                        "path": "characters/hero.md",
                        "content": "# Hero"
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &notes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, true), "hi", &mut |_| {})
            .await
            .unwrap();
        assert_eq!(outcome.note_proposals.len(), 1);
        assert!(outcome.note_proposals[0].base_content.is_none());
    }

    /// M5: a bad path is a non-fatal tool error and records no proposal.
    #[tokio::test]
    async fn write_note_rejects_bad_path_without_proposal() {
        let notes = MockNotesLive::new(vec![]);
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("ok".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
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
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &notes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, true), "hi", &mut |_| {})
            .await
            .unwrap();
        assert!(outcome.note_proposals.is_empty());
        assert!(!outcome.tool_records[0].ok);
    }

    #[tokio::test]
    async fn invalid_patch_is_a_nonfatal_tool_error() {
        let sheet = Sheet::empty(Ruleset::V2024, "T");
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("Cannot do that.".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "propose_sheet_patch".into(),
                    arguments: serde_json::json!({
                        "summary": "bad",
                        "patches": [{"path": "overrides", "op": "set", "value": {}}]
                    }),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let mut events = Vec::new();
        let outcome = run_chat(
            &client,
            &exec,
            &ctx(Some(sheet), true),
            "mess up my sheet",
            &mut |e| events.push(e),
        )
        .await
        .unwrap();
        assert!(outcome.proposals.is_empty());
        assert_eq!(outcome.tool_records.len(), 1);
        assert!(!outcome.tool_records[0].ok);
        assert!(
            events
                .iter()
                .any(|e| matches!(e, LoopEvent::ToolEnd { ok: false, .. }))
        );
    }

    #[tokio::test]
    async fn unknown_tool_and_note_stub_are_nonfatal() {
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("ok".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
                StreamEvent::ToolCalls(vec![
                    ToolCall {
                        id: "call-0".into(),
                        name: "rm_rf".into(),
                        arguments: serde_json::json!({"path": "/"}),
                    },
                    ToolCall {
                        id: "call-1".into(),
                        name: "search_notes".into(),
                        arguments: serde_json::json!({"query": "x"}),
                    },
                ]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, true), "hi", &mut |_| {})
            .await
            .unwrap();
        assert_eq!(outcome.tool_records.len(), 2);
        assert!(!outcome.tool_records[0].ok); // unknown tool
        assert!(!outcome.tool_records[1].ok); // M5 stub
        assert!(outcome.tool_records[1].detail.contains("M5"));
    }

    #[tokio::test]
    async fn iteration_cap_terminates_with_final_answer() {
        // The model always calls a tool: the loop must stop at the cap and
        // make one final no-tools call.
        // Scripts are popped from the back: the final answer goes first in
        // the vec so it is consumed last (after MAX_ITERATIONS tool calls).
        let mut scripts = vec![Ok(vec![
            StreamEvent::Delta("final".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ])];
        for _ in 0..MAX_ITERATIONS {
            scripts.push(Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "search_rules".into(),
                    arguments: serde_json::json!({"query": "x"}),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]));
        }
        let client = MockLlm::new(scripts);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, true), "loop", &mut |_| {})
            .await
            .unwrap();
        assert_eq!(outcome.text, "final");
        let calls = client.calls.lock().unwrap();
        // MAX_ITERATIONS tool iterations + one final no-tools call.
        assert_eq!(calls.len(), MAX_ITERATIONS + 1);
        // the final call had no tools
        assert!(calls.last().unwrap().tools.is_empty());
        assert!(calls[..MAX_ITERATIONS].iter().all(|c| !c.tools.is_empty()));
    }

    #[tokio::test]
    async fn no_tools_mode_injects_retrieved_rules_without_tool_calls() {
        let client = MockLlm::new(vec![Ok(vec![
            StreamEvent::Delta("From the excerpts: [Fireball|PHB]".into()),
            StreamEvent::Done {
                finish_reason: "stop".into(),
            },
        ])]);
        let rules = MockRules {
            chunks: vec![chunk("Fireball", "PHB")],
            resolved: vec![Citation {
                name: "Fireball".into(),
                source: "PHB".into(),
                ruleset: Ruleset::V2024,
                hash_path: "spells.html#fireball_phb".into(),
            }],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, false), "fireball?", &mut |_| {})
            .await
            .unwrap();
        assert_eq!(outcome.text, "From the excerpts: [Fireball|PHB]");
        let calls = client.calls.lock().unwrap();
        assert!(calls[0].tools.is_empty());
        // system prompt carried the retrieved chunk
        assert!(calls[0].messages[0].content.contains("[Fireball|PHB]"));
        assert!(
            calls[0].messages[0]
                .content
                .contains("no tool-calling capability")
        );
        // the pre-retrieved chunk became a citation even without a text marker
        assert!(outcome.citations.iter().any(|c| c.name == "Fireball"));
    }

    #[tokio::test]
    async fn llm_error_ends_turn_with_err() {
        let client = MockLlm::new(vec![Err(LlmError::Unreachable("down".into()))]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let res = run_chat(&client, &exec, &ctx(None, true), "hi", &mut |_| {}).await;
        assert!(matches!(res, Err(LlmError::Unreachable(_))));
    }

    /// #56: a tool result larger than MAX_TOOL_RESULT_CHARS is truncated
    /// before being fed back to the model (CWE-400 size cap pin).
    #[tokio::test]
    async fn tool_result_is_truncated_to_max_chars() {
        let client = MockLlm::new(vec![
            // consumed last: final answer
            Ok(vec![
                StreamEvent::Delta("done".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            // consumed first: a search_rules tool call
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "search_rules".into(),
                    arguments: serde_json::json!({"query": "fireball"}),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        // 4 chunks x ~1500-char excerpt (the per-chunk cap) exceed the 4000-char
        // result cap, so the outer MAX_TOOL_RESULT_CHARS truncation must fire.
        let chunks: Vec<RetrievedChunk> = (0..4)
            .map(|i| RetrievedChunk {
                ruleset: Ruleset::V2024,
                entity_type: "spell".into(),
                name: format!("Fireball{i}"),
                source: "PHB".into(),
                page_ref: "spells.html".into(),
                hash_path: format!("spells.html#fireball{i}_phb"),
                excerpt: "x".repeat(10_000),
            })
            .collect();
        let rules = MockRules {
            chunks,
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, true), "hi", &mut |_| {})
            .await
            .unwrap();
        assert!(outcome.tool_records[0].ok);
        // The second LLM request carries the tool-result message.
        let calls = client.calls.lock().unwrap();
        let tool_msgs: Vec<&String> = calls[1]
            .messages
            .iter()
            .filter(|m| m.role == ChatRole::Tool)
            .map(|m| &m.content)
            .collect();
        assert_eq!(tool_msgs.len(), 1, "one tool-result message");
        let content = tool_msgs[0];
        assert!(
            content.chars().count() <= MAX_TOOL_RESULT_CHARS + 1,
            "tool result capped at MAX_TOOL_RESULT_CHARS (+ ellipsis), got {}",
            content.chars().count()
        );
        assert!(content.ends_with('…'), "truncated with ellipsis");
        assert!(
            !content.contains(&"x".repeat(9_000)),
            "the raw 10k-char excerpt must not reach the model"
        );
    }

    #[tokio::test]
    async fn oversized_tool_args_are_rejected() {
        let client = MockLlm::new(vec![
            Ok(vec![
                StreamEvent::Delta("ok".into()),
                StreamEvent::Done {
                    finish_reason: "stop".into(),
                },
            ]),
            Ok(vec![
                StreamEvent::ToolCalls(vec![ToolCall {
                    id: "call-0".into(),
                    name: "search_rules".into(),
                    arguments: serde_json::json!({"query": "x".repeat(10_000)}),
                }]),
                StreamEvent::Done {
                    finish_reason: "tool_calls".into(),
                },
            ]),
        ]);
        let rules = MockRules {
            chunks: vec![],
            resolved: vec![],
        };
        let exec = ToolExecutors {
            rules: &rules,
            notes: &MockNotes,
        };
        let outcome = run_chat(&client, &exec, &ctx(None, true), "hi", &mut |_| {})
            .await
            .unwrap();
        assert!(!outcome.tool_records[0].ok);
        assert!(outcome.tool_records[0].detail.contains("too large"));
    }

    #[test]
    fn note_path_validation() {
        assert!(validate_note_path("journal/2026-12-14.md").is_ok());
        assert!(validate_note_path("../etc/passwd.md").is_err());
        assert!(validate_note_path("a/../../b.md").is_err());
        assert!(validate_note_path("no-ext").is_err());
        assert!(validate_note_path("evil<script>.md").is_err());
        assert!(validate_note_path(&format!("{}.md", "x".repeat(200))).is_err());
        // #54: absolute-looking paths and empty segments are rejected.
        assert!(validate_note_path("/etc/passwd.md").is_err());
        assert!(validate_note_path("//host/x.md").is_err());
        assert!(validate_note_path("a//b.md").is_err());
        assert!(validate_note_path("a.md/").is_err());
        assert!(validate_note_path("a/b.md").is_ok());
        assert!(validate_note_path("a-b_c.d/e.md").is_ok());
    }

    #[test]
    fn tool_defs_have_required_fields_in_schemas() {
        for d in tool_defs() {
            assert!(d.parameters["required"].is_array(), "{}", d.name);
        }
    }
}
