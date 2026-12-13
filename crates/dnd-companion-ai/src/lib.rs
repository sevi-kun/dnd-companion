//! AI orchestration for dnd-companion: the `LlmClient` trait (the seam for
//! future OpenAI-compatible backends), the Ollama implementation, prompt
//! assembly, structured sheet-patch proposals, and the tool-calling loop.
//!
//! The loop lives here (ADR-006): `dnd-companion-ai` drives `LlmClient`
//! conversations, parses the model's tool calls, and executes them through
//! injected executor traits (rules search, notes access) — never the model;
//! approval gates and size caps are enforced inside the loop.
//! `dnd-companion-http` only exposes the chat routes and the approval UI.
//! Implemented in M4 (see `docs/SPEC.md` §5.5 and `docs/ARCHITECTURE.md`
//! ADR-006).
