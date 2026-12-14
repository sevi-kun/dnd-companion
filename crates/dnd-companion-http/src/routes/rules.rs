//! `GET /rules/search`: the docs panel's quick search over the rules
//! index (spec §4.1/§5.3). Any authenticated user may search; results
//! carry the 5e.tools deep link (`hash_path`) the panel jumps to.
//!
//! Input handling (spec §8): `q` is length-capped and FTS-sanitized by
//! the index crate (never interpolated into SQL — bound parameters
//! only, CWE-94), `ruleset` is strictly parsed (2014/2024), and the
//! result limit is fixed server-side.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use crate::middleware::CurrentUser;
use crate::state::AppState;
use dnd_companion_core::Ruleset;
use dnd_companion_index::store;

/// Server-side result cap for one search (the UI shows the first few).
const RESULT_LIMIT: u64 = 20;

#[derive(Debug, Deserialize)]
pub struct SearchQuery {
    q: String,
    ruleset: String,
}

pub async fn search(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(_user)): axum::Extension<CurrentUser>,
    Query(query): Query<SearchQuery>,
) -> Response {
    let Some(ruleset) = Ruleset::parse(&query.ruleset) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "ruleset must be 2014 or 2024" })),
        )
            .into_response();
    };
    let q = query.q.trim();
    if q.is_empty() {
        return Json(json!([])).into_response();
    }
    match store::search(state.pool(), ruleset, q, RESULT_LIMIT).await {
        Ok(hits) => Json(json!(
            hits.iter()
                .map(|h| json!({
                    "ruleset": h.ruleset.as_str(),
                    "entityType": h.entity_type,
                    "name": h.name,
                    "source": h.source,
                    "pageRef": h.page_ref,
                    "hashPath": h.hash_path,
                }))
                .collect::<Vec<_>>()
        ))
        .into_response(),
        Err(err) => {
            tracing::error!(%err, "rules search failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
