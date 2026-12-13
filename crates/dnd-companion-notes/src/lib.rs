//! SilverBullet access for dnd-companion: the file-CRUD REST client and the
//! silverbullet-mcp client, each as a trait (port) plus implementation.
//!
//! The SilverBullet auth token lives only in the app's environment; the
//! browser never sees it. Note writes go through the AI tool loop's approval
//! gate (see `docs/SPEC.md` §3, §4.6 and `docs/ARCHITECTURE.md` ADR-006).
//! Implemented in M5.
