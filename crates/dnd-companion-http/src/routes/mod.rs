//! All axum routes.

pub mod admin;
pub mod characters;
pub mod chat;
pub mod dashboard;
pub mod encounters;
pub mod health;
pub mod login;
pub mod notes;
pub mod proxy;
pub mod rules;
pub mod static_assets;
pub mod wizard;

use axum::Router;
use axum::routing::{any, get, post};

use crate::middleware::{require_auth, security_headers};
use crate::state::AppState;

/// Body limit for the whole app: generous enough for SilverBullet page saves
/// and small uploads through the proxy, far below anything that could
/// pressure the host; per-field validation happens in the handlers.
const BODY_LIMIT: usize = 32 * 1024 * 1024;

/// Body limit for character create/edit/override forms (M2): the forms are
/// small; 256 KiB is generous and caps abuse (CWE-400).
const FORM_LIMIT: usize = 256 * 1024;

/// Body limit for import preview/commit (the core enforces the same
/// `MAX_IMPORT_BYTES` cap on the payload itself; this caps the envelope).
const IMPORT_LIMIT: usize = dnd_companion_core::importexport::MAX_IMPORT_BYTES + 16;

/// Body limit for the offline sync endpoint (small field-level patch lists).
const SYNC_LIMIT: usize = 64 * 1024;

/// Body limit for the admin re-index trigger (a small form body: the
/// optional force checkbox) — CWE-400 discipline for the one route that
/// parses a body outside the character groups.
const ADMIN_LIMIT: usize = 4 * 1024;

/// Body limit for chat message posts and the wizard assist form (small JSON /
/// form envelopes; the loop caps content again server-side).
const CHAT_LIMIT: usize = 16 * 1024;

pub fn router(state: AppState) -> Router {
    // Character mutations with form bodies (tight limit).
    let character_forms = Router::new()
        .route("/characters", post(characters::create))
        .route("/characters/{id}", post(characters::update))
        .route("/characters/{id}/delete", post(characters::delete))
        .route("/characters/{id}/activate", post(characters::activate))
        .route("/characters/{id}/override", post(characters::override_))
        .route_layer(axum::extract::DefaultBodyLimit::max(FORM_LIMIT));

    // Character pages, exports, snapshot (reads; the import posts carry the
    // untrusted payload and get the import limit).
    let character_pages = Router::new()
        .route("/characters/new", get(characters::new_form))
        .route("/characters/{id}/edit", get(characters::edit_form))
        .route("/characters/{id}/export.json", get(characters::export_json))
        .route("/characters/{id}/export.md", get(characters::export_md))
        .route("/characters/{id}/sheet.json", get(characters::sheet_json))
        .route("/characters/{id}/print", get(characters::print))
        .route("/characters/import", get(characters::import_form))
        .route(
            "/characters/import/preview",
            post(characters::import_preview),
        )
        .route("/characters/import/commit", post(characters::import_commit))
        .route_layer(axum::extract::DefaultBodyLimit::max(IMPORT_LIMIT));

    // Offline sync queue flush (small JSON patch lists).
    let sync = Router::new()
        .route("/characters/{id}/sync", post(characters::sync))
        .route_layer(axum::extract::DefaultBodyLimit::max(SYNC_LIMIT));

    // Admin re-index trigger: a small form body (optional force flag).
    let admin_rebuild = Router::new()
        .route("/admin/index/rebuild", post(admin::rebuild))
        .route_layer(axum::extract::DefaultBodyLimit::max(ADMIN_LIMIT));

    // M4 AI chat: reads + the SSE send + the patch-approval gate (all
    // authenticated; all POSTs CSRF-checked by the central middleware).
    let chat_routes = Router::new()
        .route("/chat", get(chat::panel))
        .route("/chat/status", get(chat::status))
        .route("/chat/search", get(chat::search))
        .route("/chat/conversations", post(chat::create_conversation))
        .route("/chat/conversations/{id}", get(chat::messages))
        .route("/chat/conversations/{id}/message", post(chat::send_message))
        .route(
            "/chat/conversations/{cid}/proposals/{pid}/approve",
            post(chat::approve_proposal),
        )
        .route(
            "/chat/conversations/{cid}/proposals/{pid}/reject",
            post(chat::reject_proposal),
        )
        .route_layer(axum::extract::DefaultBodyLimit::max(CHAT_LIMIT));

    // M5 note-write approval gate + journal + sheet mirror. The mirror
    // posts a small form-less body (character id in the path), the journal
    // route has no body, and the approve/reject routes have no body: all
    // under the central CSRF header check. The M6 chat snippet command
    // posts a small JSON envelope ({title}).
    let notes_routes = Router::new()
        .route(
            "/notes-proposals/{id}/approve",
            post(notes::approve_note_proposal),
        )
        .route(
            "/notes-proposals/{id}/reject",
            post(notes::reject_note_proposal),
        )
        .route("/chat/conversations/{id}/journal", post(notes::journal))
        .route("/chat/conversations/{id}/snippet", post(notes::snippet))
        .route("/characters/{id}/mirror-note", post(notes::mirror_note))
        .route_layer(axum::extract::DefaultBodyLimit::max(CHAT_LIMIT));

    // M4 wizard AI assist on the creation form.
    let wizard_routes = Router::new()
        .route("/wizard/assist", post(wizard::assist))
        .route_layer(axum::extract::DefaultBodyLimit::max(wizard::WIZARD_LIMIT));

    // M6 encounter/prep view: the page (small read) and the proposal
    // form (title, note, ruleset, and a capped JSON refs array).
    let encounter_routes = Router::new()
        .route("/encounter", get(encounters::page))
        .route("/encounter/propose", post(encounters::propose))
        .route_layer(axum::extract::DefaultBodyLimit::max(FORM_LIMIT));

    Router::new()
        // Public routes (see middleware::is_public).
        .route("/healthz", get(health::healthz))
        .route("/sw.js", get(static_assets::service_worker))
        .route("/favicon.ico", get(static_assets::favicon))
        .route("/static/{*path}", get(static_assets::asset))
        .route("/login", get(login::login_form).post(login::login_submit))
        // Authenticated routes.
        .route("/", get(dashboard::dashboard))
        .route("/logout", post(login::logout))
        // Rules index (M3): quick search for the docs panel + the M6
        // picker query (any authenticated user); admin status +
        // re-index (owner-only).
        .route("/rules/search", get(rules::search))
        .route("/rules/pick", get(rules::pick))
        .route("/admin/index", get(admin::index_status))
        .merge(admin_rebuild)
        .merge(chat_routes)
        .merge(notes_routes)
        .merge(wizard_routes)
        .merge(encounter_routes)
        .merge(character_forms)
        .merge(character_pages)
        .merge(sync)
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
