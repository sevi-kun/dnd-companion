//! Rules index for dnd-companion: 5e.tools JSON parsing, source providers,
//! entity-level extraction keyed by `name|source`, `{@…}` tag stripping,
//! deep-link generation, and FTS5 search with optional embeddings.
//!
//! Implemented in M3; homebrew providers extend it in M6
//! (see `docs/SPEC.md` §5.3 and `docs/ARCHITECTURE.md` ADR-003/ADR-007).
