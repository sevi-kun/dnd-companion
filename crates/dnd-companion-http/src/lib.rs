//! HTTP layer for dnd-companion: axum routes, askama templates, vendored
//! static assets (no CDN — everything under `static/`), auth middleware,
//! the service-worker assets, and the reverse-proxy routes that embed 5e.tools
//! and SilverBullet under the app's own origin (ADR-002).
//!
//! Auth model (ADR-004): every route requires an authenticated session except
//! an explicit allowlist (`/healthz`, `/static/*`, `/sw.js`, `/login`);
//! sessions are server-side rows with Argon2id password hashes, CSPRNG
//! tokens stored hashed, per-session CSRF tokens on every mutating request,
//! and login rate limiting with lockout. See `middleware` and `auth`.

pub mod auth;
pub mod characters;
pub mod chat;
pub mod cookies;
pub mod form;
pub mod middleware;
pub mod notes;
pub mod routes;
pub mod sheet_view;

pub mod state;
pub mod templates;
pub mod tokens;

use std::net::IpAddr;

use axum::Router;
use state::AppState;

/// The name of the session cookie.
pub const SESSION_COOKIE: &str = "dnd_session";

/// The name of the pre-session double-submit cookie protecting the login
/// form (per-session CSRF applies after authentication).
pub const LOGIN_CSRF_COOKIE: &str = "dnd_csrf_login";

/// Name of the HTTP header carrying the per-session CSRF token on every
/// mutating request. All mutating requests are HTMX calls (ADR-001), which
/// carry the token via the `hx-headers` configured on `<body>`.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Builds the full application router.
pub fn router(state: AppState) -> Router {
    routes::router(state)
}

/// Resolves the client IP for rate limiting. `X-Forwarded-For` is trusted
/// only when the app is explicitly configured behind the reverse proxy
/// (spec §8: trust `X-Forwarded-*` headers only as coming from the proxy);
/// with a single proxy hop, the **last** entry is the one our proxy appended
/// (earlier entries are client-controlled and would allow lockout evasion).
pub(crate) fn client_ip(
    headers: &axum::http::HeaderMap,
    trusted_proxy: bool,
    socket: IpAddr,
) -> IpAddr {
    if trusted_proxy
        && let Some(xff) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|xff| xff.split(',').next_back())
            .and_then(|last| last.trim().parse::<IpAddr>().ok())
    {
        return xff;
    }
    socket
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn client_ip_uses_last_xff_entry_when_trusted() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 192.0.2.10"),
        );
        let socket: IpAddr = "192.0.2.99".parse().unwrap();
        assert_eq!(
            client_ip(&headers, true, socket),
            "192.0.2.10".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn client_ip_ignores_xff_when_untrusted() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        let socket: IpAddr = "192.0.2.99".parse().unwrap();
        assert_eq!(client_ip(&headers, false, socket), socket);
    }
}
