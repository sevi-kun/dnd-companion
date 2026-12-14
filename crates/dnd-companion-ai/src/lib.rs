//! AI orchestration for dnd-companion: the `LlmClient` trait (the seam for
//! future OpenAI-compatible backends), the Ollama implementation, prompt
//! assembly, structured sheet-patch proposals, and the tool-calling loop.
//!
//! The loop lives here (ADR-006): `dnd-companion-ai` drives `LlmClient`
//! conversations, parses the model's tool calls, and executes them through
//! injected executor ports (rules search, notes access) — never the model;
//! approval gates and size caps are enforced inside the loop.
//! `dnd-companion-http` only exposes the chat routes and the approval UI.
//!
//! Trust boundary (ARCHITECTURE §7): LLM output is untrusted input.
//! Everything the model emits — text, tool calls, citations, patch
//! proposals — is validated here (schemas, size caps, dry-run against the
//! sheet) before it is used or rendered; nothing is executed and nothing is
//! applied without an explicit server-side approval gate.
//!
//! Module map (M4):
//! - [`client`]: the `LlmClient` port + backend-agnostic DTOs;
//! - [`ollama`]: the v1 Ollama implementation (all Ollama-specific shapes
//!   stay inside this module);
//! - [`prompt`]: backend-agnostic prompt assembly (system prompt, compact
//!   sheet block, retrieved rules chunks, history window);
//! - [`ports`]: the tool-executor ports (`RulesSearch`, `NotesAccess`) and
//!   their error type;
//! - [`tools`]: the fixed tool set + JSON schemas handed to the model;
//! - [`propose`]: parsing/validating `propose_sheet_patch` arguments;
//! - [`tool_loop`]: the tool-calling loop (caps, timeouts, non-fatal
//!   failures).

pub mod client;
pub mod ollama;
pub mod ports;
pub mod prompt;
pub mod propose;
pub mod tool_loop;
pub mod tools;

pub use client::{
    BoxFuture, BoxStream, ChatMessage, ChatRequest, ChatRole, LlmClient, LlmError,
    ModelCapabilities, StreamEvent, ToolCall, ToolDef, UnreachableClient,
};
pub use ports::{NoteExcerpt, NoteHit, NotesAccess, RetrievedChunk, RulesSearch, ToolError};
pub use propose::parse_patch_proposal;
pub use tool_loop::{ChatContext, ChatOutcome, LoopEvent, ToolExecutors, ToolRecord, run_chat};
pub use tools::{ToolNames, tool_defs};
