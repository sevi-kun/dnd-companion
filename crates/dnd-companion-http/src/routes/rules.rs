//! `GET /rules/search`: the docs panel's quick search over the rules
//! index (spec §4.1/§5.3). Any authenticated user may search; results
//! carry the 5e.tools deep link (`hash_path`) the panel jumps to.
//!
//! `GET /rules/pick` (M6, #60): the index-backed pickers' query — the
//! same FTS5 search narrowed to one preset of entity types
//! (`store::search_typed`). Deterministic, no LLM: it is the
//! accelerator alongside the manual free-text path, never a gate (the
//! picker degrades to manual entry when the index is empty/offline).
//!
//! Input handling (spec §8): `q` is length-capped and FTS-sanitized by
//! the index crate (never interpolated into SQL — bound parameters
//! only, CWE-94), `ruleset` is strictly parsed (2014/2024), the preset
//! is a fixed server-side registry (never arbitrary types), and the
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

/// One picker preset → its entity types (the #60 field registry; the
/// client names a preset, the server owns the type list — a fixed
/// whitelist, never caller-controlled types).
fn preset_types(preset: &str) -> Option<&'static [&'static str]> {
    match preset {
        "species" => Some(&["race", "subrace"]),
        "class" => Some(&["class"]),
        "background" => Some(&["background"]),
        "spells" => Some(&["spell"]),
        "features" => Some(&["feat", "classFeature", "subclassFeature"]),
        "monsters" => Some(&["monster"]),
        "items" => Some(&["item", "baseitem", "itemGroup"]),
        _ => None,
    }
}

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

#[derive(Debug, Deserialize)]
pub struct PickQuery {
    q: String,
    ruleset: String,
    field: String,
}

/// `GET /rules/pick` — the picker search: ruleset-scoped, preset-filtered
/// results, each carrying the canonical `name|source` ref the sheet
/// model and the M4 patch grammar store. The ref is exactly what
/// `store::get_by_ref` resolves (the M4 exact/NOCASE split stays:
/// sheet refs resolve exact).
pub async fn pick(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(_user)): axum::Extension<CurrentUser>,
    Query(query): Query<PickQuery>,
) -> Response {
    let Some(ruleset) = Ruleset::parse(&query.ruleset) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "ruleset must be 2014 or 2024" })),
        )
            .into_response();
    };
    let Some(types) = preset_types(&query.field) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unknown picker field" })),
        )
            .into_response();
    };
    let q = query.q.trim();
    if q.is_empty() {
        return Json(json!([])).into_response();
    }
    match store::search_typed(state.pool(), ruleset, types, q, RESULT_LIMIT).await {
        Ok(hits) => Json(json!(
            hits.iter()
                .map(|h| json!({
                    "ref": format!("{}|{}", h.name, h.source),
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
            tracing::error!(%err, "picker search failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
