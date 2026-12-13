//! HTTP layer for dnd-companion: axum routes, askama templates, vendored
//! static assets (no CDN — everything under `static/`), auth middleware,
//! the service-worker assets, and the reverse-proxy routes that embed 5e.tools
//! and SilverBullet under the app's own origin.
//!
//! Built from M1 onward (see `docs/SPEC.md` §4.1, §5.1 and
//! `docs/ARCHITECTURE.md` ADR-001/ADR-002/ADR-005).
