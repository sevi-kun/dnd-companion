//! Axum middleware: the security-header layer and the central auth + CSRF
//! gate. Auth rules (spec §8 / ADR-004):
//!
//! - every route requires an authenticated session, except an explicit
//!   allowlist: `/healthz`, `/static/*`, `/sw.js`, and `/login` (whose POST
//!   carries its own double-submit CSRF check);
//! - every mutating request (`POST`/`PUT`/`PATCH`/`DELETE`) on an
//!   authenticated route must carry the per-session CSRF token in the
//!   `X-CSRF-Token` header — enforced here, in one place — **except** the
//!   neighbor proxy prefixes `/docs/*` and `/notes/*`: the embedded apps
//!   send their own requests and cannot know our per-session token; their
//!   CSRF defense is the `SameSite=Lax` session cookie plus the proxy's
//!   cookie stripping (see `require_auth`).

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::auth::SessionUser;
use crate::state::AppState;
use crate::{CSRF_HEADER, SESSION_COOKIE, cookies};

/// Routes reachable without a session. `/static/*` assets are the app's own
/// vendored, public-repo files (no user data); the service worker must be
/// fetchable by the browser on every load.
fn is_public(path: &str) -> bool {
    path == "/healthz"
        || path == "/sw.js"
        || path == "/login"
        || path == "/favicon.ico"
        || path.starts_with("/static/")
}

/// Whether the method mutates server state (and so requires the CSRF header).
fn is_mutating(method: &axum::http::Method) -> bool {
    matches!(
        *method,
        axum::http::Method::POST
            | axum::http::Method::PUT
            | axum::http::Method::PATCH
            | axum::http::Method::DELETE
    )
}

/// Content-Security-Policy for the app's own responses. Same-origin only:
/// all assets are vendored (spec §2), docs and notes are same-origin
/// proxied iframes (ADR-002).
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'self'; \
     frame-ancestors 'self'; base-uri 'none'; form-action 'self'; object-src 'none'";

/// Adds the security headers to the app's own responses. Skipped on the
/// reverse-proxy prefixes (`/docs/`, `/notes/`): those responses belong to
/// the upstream services, which control their own headers (§7.3: neighbors
/// are opaque).
pub async fn security_headers(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let mut response = next.run(req).await;
    if path.starts_with("/docs/") || path.starts_with("/notes/") {
        return response;
    }
    // All values below are compile-time constants that are valid header
    // values, so `from_static` cannot fail.
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        header::HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        header::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        header::HeaderValue::from_static("SAMEORIGIN"),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        header::HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    response
}

/// Extension data: the authenticated user for this request.
#[derive(Debug, Clone)]
pub struct CurrentUser(pub SessionUser);

/// The central auth + CSRF gate. See the module docs.
pub async fn require_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();

    if is_public(&path) {
        return next.run(req).await;
    }

    // Resolve the session (cookie → SHA-256 → row), fail closed on errors.
    let cookie_header = req
        .headers()
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let token = cookie_header
        .as_deref()
        .and_then(|c| cookies::get_cookie(c, SESSION_COOKIE));
    let user = if let Some(token) = token {
        let token_hash = crate::tokens::sha256_hex(token.as_bytes());
        match crate::auth::session_user(state.pool(), &token_hash).await {
            Ok(Some(user)) => Some(user),
            Ok(None) => None,
            Err(err) => {
                tracing::error!(%err, "session lookup failed");
                None // fail closed
            }
        }
    } else {
        None
    };

    let Some(user) = user else {
        return redirect_to_login(&method);
    };

    // CSRF on every mutating request (spec §8, CWE-352). Login POST is public
    // and validates its own double-submit token in the handler.
    //
    // The neighbor proxy prefixes (`/docs/`, `/notes/`) are exempt from the
    // *header* requirement — not from the session requirement: the embedded
    // apps (e.g. SilverBullet's `PUT /notes/<page>.md` save API) send their
    // own requests and cannot know our per-session token. CSRF is still
    // covered for them by the `SameSite=Lax` session cookie (cross-site
    // requests carry no session and fail auth) and by the proxy stripping
    // the app's cookies before forwarding, so a forged request either
    // arrives unauthenticated or is a same-site request from an already
    // authenticated, invited browser (finding #17).
    if is_mutating(&method)
        && !path.starts_with("/docs/")
        && !path.starts_with("/notes/")
        && !csrf_valid(req.headers(), &user.csrf_token)
    {
        tracing::warn!(path = %path, "CSRF token missing or invalid");
        return StatusCode::FORBIDDEN.into_response();
    }

    let mut req = req;
    req.extensions_mut().insert(CurrentUser(user));
    next.run(req).await
}

fn csrf_valid(headers: &HeaderMap, session_csrf: &str) -> bool {
    headers
        .get(CSRF_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|provided| crate::tokens::constant_time_eq(provided, session_csrf))
        .unwrap_or(false)
}

/// Unauthenticated: HTML flows go to the login page; anything else gets 401.
fn redirect_to_login(method: &axum::http::Method) -> Response {
    if method == axum::http::Method::GET || method == axum::http::Method::HEAD {
        Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, "/login")
            .body(axum::body::Body::empty())
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}
