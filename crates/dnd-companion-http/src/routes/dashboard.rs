//! `GET /`: the dashboard shell (spec §4.1). The main pane is the active
//! character sheet (M2); the docs and notes panels are live same-origin
//! iframes. Panel behavior (toggle, sizes, last URL persistence) lives in
//! the vendored `app.js` + `sw.js` assets. The docs edition defaults to the
//! active character's ruleset (spec §4.3) via a `data-` attribute that
//! `app.js` reads (and updates on `sheetChanged` triggers).

use askama::Template;
use axum::extract::State;
use axum::response::{IntoResponse, Response};

use crate::middleware::CurrentUser;
use crate::routes::characters;
use crate::state::AppState;
use crate::templates;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    csrf_token: String,
    username: String,
    role: String,
    /// Ruleset of the active character (or the 2024 default): the docs panel's
    /// edition defaults to this while remaining manually switchable.
    docs_edition_default: String,
    /// Rendered sheet pane (character list + active sheet), inserted with
    /// `|safe` — it is this app's own askama output (auto-escaped inside).
    sheet_pane_html: String,
}

pub async fn dashboard(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
) -> Response {
    match characters::dashboard_pane(&state, user.user_id, &user.csrf_token).await {
        Ok((pane_html, edition)) => templates::render(DashboardTemplate {
            csrf_token: user.csrf_token,
            username: user.username,
            role: user.role,
            docs_edition_default: edition,
            sheet_pane_html: pane_html,
        }),
        Err(err) => {
            tracing::error!(%err, "dashboard render failed");
            axum::http::StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
