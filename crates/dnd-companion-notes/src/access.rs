//! `NotesAccess` (the AI tool-loop port) implemented over the MCP client:
//! the chat's `search_notes` and `read_note` tools execute live against
//! silverbullet-mcp. The loop's `write_note` is **not** here — the loop
//! only produces proposals; actual writes happen exclusively through the
//! approval route's `NotesClient` (read-merge-write). This module is
//! read-only by construction.

use dnd_companion_ai::BoxFuture;
use dnd_companion_ai::ports::{NoteExcerpt, NoteHit, NotesAccess, ToolError};
use serde_json::{Value, json};

use crate::error::NotesError;
use crate::mcp::McpClient;
use dnd_companion_core::note_path::validate_note_path as core_validate_note_path;

/// How much of one note `read_note` fetches (chars). The tool loop truncates
/// what reaches the model further (CWE-400).
const READ_LIMIT: u64 = 20_000;
/// Cap for one search-hit excerpt (chars).
const HIT_EXCERPT_CHARS: usize = 300;

/// `NotesAccess` over an [`McpClient`]. Injected by the app with the real
/// silverbullet-mcp client; tests inject a mock.
pub struct McpNotes<M> {
    mcp: M,
}

impl<M: McpClient> McpNotes<M> {
    pub fn new(mcp: M) -> Self {
        McpNotes { mcp }
    }
}

/// Maps a transport-level error to the tool-loop error (non-fatal there).
fn tool_error(tool: &str, err: NotesError) -> ToolError {
    match err {
        NotesError::TimedOut => ToolError::TimedOut {
            tool: tool.to_string(),
        },
        other => ToolError::Failed {
            tool: tool.to_string(),
            message: other.to_string().chars().take(300).collect(),
        },
    }
}

/// A tool-level failure from the MCP server (`isError: true`).
fn tool_failure(tool: &str, text: &str) -> ToolError {
    // silverbullet-mcp reports a missing note as an error whose text
    // mentions "not found" / "404". That is a *result* the write path
    // needs to distinguish (base = absent), so it gets its own variant.
    let lower = text.to_ascii_lowercase();
    if lower.contains("not found") || lower.contains("404") {
        ToolError::NotFound {
            tool: tool.to_string(),
            message: text.chars().take(300).collect(),
        }
    } else {
        ToolError::Failed {
            tool: tool.to_string(),
            message: text.chars().take(300).collect(),
        }
    }
}

impl<M: McpClient> NotesAccess for McpNotes<M> {
    fn search_notes(
        &self,
        query: &str,
        limit: u8,
    ) -> BoxFuture<'_, Result<Vec<NoteHit>, ToolError>> {
        let query = query.trim().chars().take(200).collect::<String>();
        let limit = limit.clamp(1, 8);
        let mcp = &self.mcp;
        Box::pin(async move {
            if query.is_empty() {
                return Err(ToolError::InvalidArgs {
                    tool: "search_notes".into(),
                    message: "query must not be empty".into(),
                });
            }
            // `useRegex: false`: the model's query is untrusted input —
            // never hand it to the server as a JavaScript regex (ReDoS /
            // injection). Literal, case-insensitive, title + content.
            let args = json!({
                "query": query,
                "useRegex": false,
                "searchType": "both",
                "concise": true,
                "maxResults": limit,
                "maxMatchesPerNote": 3,
                "contextLines": 1,
            });
            let result = mcp
                .call_tool("search-notes", args)
                .await
                .map_err(|e| tool_error("search_notes", e))?;
            if result.is_error {
                return Err(tool_failure("search_notes", &result.text));
            }
            let structured = result.structured.clone().unwrap_or(Value::Null);
            let Some(results) = structured.get("results").and_then(|r| r.as_array()) else {
                return Ok(Vec::new());
            };
            let mut hits = Vec::new();
            for entry in results.iter().take(limit as usize) {
                let Some(file) = entry.get("filename").and_then(|f| f.as_str()) else {
                    continue;
                };
                let mut excerpt = String::new();
                if let Some(matches) = entry.get("matches").and_then(|m| m.as_array()) {
                    for m in matches.iter().take(3) {
                        let line = m
                            .get("context")
                            .or_else(|| m.get("content"))
                            .and_then(|c| c.as_str())
                            .unwrap_or_default();
                        if !excerpt.is_empty() {
                            excerpt.push_str(" … ");
                        }
                        excerpt.push_str(line);
                        if excerpt.chars().count() > HIT_EXCERPT_CHARS {
                            break;
                        }
                    }
                }
                hits.push(NoteHit {
                    path: file.to_string(),
                    excerpt: excerpt.chars().take(HIT_EXCERPT_CHARS).collect(),
                });
            }
            Ok(hits)
        })
    }

    fn read_note(&self, note_path: &str) -> BoxFuture<'_, Result<NoteExcerpt, ToolError>> {
        let note_path = match core_validate_note_path(note_path) {
            Ok(p) => p.to_string(),
            Err(message) => {
                return Box::pin(async {
                    Err(ToolError::InvalidArgs {
                        tool: "read_note".into(),
                        message,
                    })
                });
            }
        };
        let mcp = &self.mcp;
        Box::pin(async move {
            let args = json!({
                "filename": note_path,
                "limit": READ_LIMIT,
                "suggestSimilar": false,
            });
            let result = mcp
                .call_tool("read-note", args)
                .await
                .map_err(|e| tool_error("read_note", e))?;
            if result.is_error {
                return Err(tool_failure("read_note", &result.text));
            }
            let content = result
                .structured
                .as_ref()
                .and_then(|s| s.get("content"))
                .and_then(|c| c.as_str())
                .unwrap_or(result.text.as_str())
                .to_string();
            Ok(NoteExcerpt {
                path: note_path,
                content,
            })
        })
    }
}
