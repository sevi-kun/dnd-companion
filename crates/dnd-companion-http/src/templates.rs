//! Askama template rendering. All templates auto-escape HTML by default
//! (CWE-79: every interpolated value is escaped at the boundary).

use askama::Template;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

/// Renders a template into an HTML response; a render failure is a 500
/// (logged) — never a panic and never raw bytes.
pub fn render(template: impl Template) -> Response {
    match template.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => {
            tracing::error!(%err, "template render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
