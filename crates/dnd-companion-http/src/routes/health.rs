//! `GET /healthz`: liveness + database check. Public (container healthcheck;
//! spec §5.4). Returns JSON, exposes nothing but ok/fail.

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::state::AppState;

pub async fn healthz(State(state): State<AppState>) -> Response {
    let db_ok = sqlx::query("SELECT 1").execute(state.pool()).await.is_ok();
    if db_ok {
        (StatusCode::OK, axum::Json(json!({ "status": "ok" }))).into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(json!({ "status": "degraded", "database": "unreachable" })),
        )
            .into_response()
    }
}
