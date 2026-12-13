//! All axum routes for the M1 skeleton.

pub mod dashboard;
pub mod health;
pub mod login;
pub mod proxy;
pub mod static_assets;

use axum::Router;
use axum::routing::{any, get, post};

use crate::middleware::{require_auth, security_headers};
use crate::state::AppState;

/// Body limit for the whole app: generous enough for SilverBullet page saves
/// and small uploads through the proxy, far below anything that could
/// pressure the host; per-field validation happens in the handlers.
const BODY_LIMIT: usize = 32 * 1024 * 1024;

pub fn router(state: AppState) -> Router {
    Router::new()
        // Public routes (see middleware::is_public).
        .route("/healthz", get(health::healthz))
        .route("/sw.js", get(static_assets::service_worker))
        .route("/static/{*path}", get(static_assets::asset))
        .route("/login", get(login::login_form).post(login::login_submit))
        // Authenticated routes.
        .route("/", get(dashboard::dashboard))
        .route("/logout", post(login::logout))
        // Same-origin reverse proxies (ADR-002). The explicit "/"-suffixed
        // routes are what the iframes load; axum's `{*path}` wildcard does
        // not match the bare trailing-slash form.
        .route("/docs/2014", any(proxy::proxy))
        .route("/docs/2014/", any(proxy::proxy))
        .route("/docs/2014/{*path}", any(proxy::proxy))
        .route("/docs/2024", any(proxy::proxy))
        .route("/docs/2024/", any(proxy::proxy))
        .route("/docs/2024/{*path}", any(proxy::proxy))
        .route("/notes", any(proxy::proxy))
        .route("/notes/", any(proxy::proxy))
        .route("/notes/{*path}", any(proxy::proxy))
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}
