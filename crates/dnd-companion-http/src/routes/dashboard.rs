//! `GET /`: the dashboard shell (spec §4.1). The character sheet area and the
//! AI chat are M2/M4 placeholders; the docs and notes panels are live
//! same-origin iframes. Panel behavior (toggle, sizes, last URL persistence)
//! lives in the vendored `app.js` + `sw.js` assets.

use askama::Template;
use axum::extract::State;
use axum::response::Response;

use crate::middleware::CurrentUser;
use crate::state::AppState;
use crate::templates;

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate {
    csrf_token: String,
    username: String,
    role: String,
}

pub async fn dashboard(
    State(_state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
) -> Response {
    templates::render(DashboardTemplate {
        csrf_token: user.csrf_token,
        username: user.username,
        role: user.role,
    })
}
