//! AI orchestration for dnd-companion: the `LlmClient` trait (the seam for
//! future OpenAI-compatible backends), the Ollama implementation, prompt
//! assembly, and structured sheet-patch proposals.
//!
//! The app — never the model — executes tool calls; approval gates and size
//! caps live at the call sites (see `docs/SPEC.md` §5.5 and
//! `docs/ARCHITECTURE.md` ADR-006). Implemented in M4.
