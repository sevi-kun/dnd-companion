//! `GET /admin/index` and `POST /admin/index/rebuild`: the rules-index
//! admin view — counts and last build per ruleset — and the manual
//! re-index trigger (spec §5.3). **Owner-only** (authZ checked in the
//! handlers; authN + CSRF are the central middleware's, CWE-352/862).
//!
//! The rebuild runs as a background task with an in-memory
//! already-running guard (409 while one runs); the rebuild itself is
//! transactional in the index crate, so a failure leaves the previous
//! index fully intact and readable.

use askama::Template;
use axum::extract::{Form, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use dnd_companion_index::RulesetStatus;

use crate::middleware::CurrentUser;
use crate::state::AppState;
use crate::templates;
use dnd_companion_index::store;

/// Small row shape for the template.
pub struct StatusRow {
    pub ruleset: String,
    pub entity_count: i64,
    pub by_type: Vec<(String, i64)>,
    pub last_run_status: String,
    pub last_run_started: String,
    pub last_run_finished: String,
    pub last_run_fingerprint: String,
    pub last_run_entities: i64,
}

#[derive(Template)]
#[template(path = "index_status.html")]
struct IndexStatusTemplate {
    csrf_token: String,
    username: String,
    rows: Vec<StatusRow>,
    /// Provider list as `tag — ruleset — directory` strings.
    providers: Vec<String>,
    embeddings_enabled: bool,
    index_running: bool,
}

/// Owner-only gate: friends get 403 (authZ, CWE-862/863).
fn require_owner(user: &crate::auth::SessionUser) -> Option<Response> {
    if user.role != "owner" {
        Some(forbidden_page())
    } else {
        None
    }
}

fn forbidden_page() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"))],
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Forbidden — dnd-companion</title></head><body><h1>403 — owner only</h1><p>The rules-index admin view is restricted to the owner. <a href=\"/\">Back to the dashboard</a></p></body></html>",
    )
        .into_response()
}

pub async fn index_status(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
) -> Response {
    if let Some(denied) = require_owner(&user) {
        return denied;
    }
    let status: Vec<RulesetStatus> = match store::status(state.pool()).await {
        Ok(status) => status,
        Err(err) => {
            tracing::error!(%err, "index status failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let rows = status
        .into_iter()
        .map(|s| StatusRow {
            ruleset: s.ruleset.as_str().to_string(),
            entity_count: s.entity_count,
            by_type: s.by_type,
            last_run_status: s
                .last_run
                .as_ref()
                .map_or("never".to_string(), |r| r.status.clone()),
            last_run_started: s
                .last_run
                .as_ref()
                .map_or("—".to_string(), |r| r.started_at.clone()),
            last_run_finished: s
                .last_run
                .as_ref()
                .and_then(|r| r.finished_at.clone())
                .unwrap_or_else(|| "—".to_string()),
            last_run_fingerprint: s
                .last_run
                .as_ref()
                .map_or("—".to_string(), |r| r.fingerprint.clone()),
            last_run_entities: s.last_run.as_ref().map_or(0, |r| r.entity_count),
        })
        .collect();
    let providers = state
        .index()
        .providers
        .iter()
        .map(|p| format!("{} — {} — {}", p.tag, p.ruleset, p.dir.display()))
        .collect();
    templates::render(IndexStatusTemplate {
        csrf_token: user.csrf_token,
        username: user.username,
        rows,
        providers,
        embeddings_enabled: state.index().embeddings_enabled,
        index_running: state.index_running(),
    })
}

/// The admin form's optional force checkbox (`force=yes` when checked;
/// absent/empty means a normal, idempotent re-index).
#[derive(Debug, Default, serde::Deserialize)]
pub struct RebuildForm {
    #[serde(default)]
    pub force: Option<String>,
}

/// Triggers a background re-index (owner-only; CSRF is the central
/// middleware's — this is a POST). Answers 202 with `HX-Refresh` so
/// the status page reloads; 409 if a rebuild is already running. The
/// admin form posts urlencoded (an empty body is a normal, idempotent
/// re-index); a checked force box (`force=yes`) skips the fingerprint
/// no-op detection (review finding #41).
pub async fn rebuild(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
    Form(form): Form<RebuildForm>,
) -> Response {
    if let Some(denied) = require_owner(&user) {
        return denied;
    }
    if !state.begin_index_run() {
        return (StatusCode::CONFLICT, "a re-index is already running").into_response();
    }
    let force = form.force.as_deref().is_some_and(|v| !v.is_empty());
    let pool = state.pool().clone();
    let providers = state.index().providers.clone();
    let task_state = state.clone();
    tokio::spawn(async move {
        let result = dnd_companion_index::reindex(&pool, &providers, force).await;
        match result {
            Ok(report) => {
                for r in &report.rulesets {
                    if r.unchanged {
                        tracing::info!(
                            ruleset = %r.ruleset,
                            fingerprint = %r.fingerprint,
                            "re-index: unchanged, no-op"
                        );
                    } else {
                        tracing::info!(
                            ruleset = %r.ruleset,
                            entities = r.entity_count,
                            skipped = r.skipped_entities,
                            "re-index complete"
                        );
                    }
                }
                for ruleset in &report.purged {
                    tracing::info!(
                        ruleset = %ruleset,
                        "re-index: purged (no provider configured)"
                    );
                }
            }
            Err(err) => {
                tracing::error!(%err, "re-index failed (previous index left intact)");
            }
        }
        task_state.end_index_run();
    });
    (
        StatusCode::ACCEPTED,
        [(
            header::HeaderName::from_static("hx-refresh"),
            HeaderValue::from_static("true"),
        )],
        "re-index started",
    )
        .into_response()
}
