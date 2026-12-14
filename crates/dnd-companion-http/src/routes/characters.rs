//! Character routes (M2, spec §4.2–4.4): manual creation, edit, activation,
//! per-field overrides of computed values, import (preview diff → commit),
//! export (canonical JSON + markdown), the offline-foundation endpoints
//! (`sheet.json` snapshot + revision-based `sync`, ADR-005), and print.
//!
//! Security posture:
//! - every query is scoped by `user_id` (ADR-004) — another user's character
//!   is a 404;
//! - every mutation is a POST carrying the per-session CSRF header
//!   (enforced centrally in the middleware — no per-route CSRF code);
//! - import payloads are untrusted (spec §8): size-capped by the route body
//!   limit *and* `MAX_IMPORT_BYTES`, strictly validated in core, unknown
//!   fields quarantined with warnings, and the commit re-validates the
//!   payload from scratch (the preview is not trusted);
//! - export filenames are built from the sheet name through
//!   `safe_filename_component` (CWE-22);
//! - all template output is auto-escaped (CWE-79); imported strings are
//!   never rendered as HTML.

use askama::Template;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::{Extension, Form};
use dnd_companion_core::importexport;
use dnd_companion_core::patch::{self, FieldPatch, PatchOp};
use dnd_companion_core::{Ruleset, Sheet};
use serde::Deserialize;
use serde_json::Value;

use crate::characters::{self, CharacterRow};
use crate::form;
use crate::middleware::CurrentUser;
use crate::sheet_view::{self, SheetView, StatCell};
use crate::state::AppState;
use crate::templates;

// --- View structs -----------------------------------------------------------

#[derive(Debug, Clone)]
pub struct CharListItem {
    pub id: i64,
    pub name: String,
    pub ruleset: String,
    pub active: bool,
}

#[derive(Template)]
#[template(path = "sheet_pane.html")]
pub struct SheetPaneTemplate {
    pub csrf_token: String,
    pub characters: Vec<CharListItem>,
    pub active: Option<SheetView>,
}

#[derive(Template)]
#[template(path = "field_row.html")]
pub struct FieldRowTemplate {
    pub character_id: i64,
    pub cell: StatCell,
}

/// Renders the sheet pane (character list + active sheet) to HTML. Used
/// embedded in the dashboard and as the activation response (outerHTML swap).
pub async fn render_pane(
    state: &AppState,
    user_id: i64,
    csrf_token: &str,
) -> anyhow::Result<String> {
    let list = characters::list_characters(state.pool(), user_id).await?;
    let active_row = characters::get_active_character(state.pool(), user_id).await?;
    let active_id = active_row.as_ref().map(|r| r.id);
    let items = list
        .iter()
        .map(|r| CharListItem {
            id: r.id,
            name: r.name.clone(),
            ruleset: r.ruleset.as_str().to_string(),
            active: Some(r.id) == active_id,
        })
        .collect();
    let active = match &active_row {
        Some(row) => Some(sheet_view::build_sheet_view(row)?),
        None => None,
    };
    let tpl = SheetPaneTemplate {
        csrf_token: csrf_token.to_string(),
        characters: items,
        active,
    };
    Ok(tpl.render()?)
}

/// 404 for a missing/foreign character (no existence leak).
fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "character not found").into_response()
}

/// Loads a character strictly scoped by user. Errors (e.g. a corrupt row)
/// propagate — they are data-integrity failures, not "not found" (review #34).
async fn load_owned(
    state: &AppState,
    user_id: i64,
    id: i64,
) -> anyhow::Result<Option<CharacterRow>> {
    characters::get_character(state.pool(), user_id, id).await
}

/// Maps a load to a response-or-row: missing → 404, error → logged 500.
async fn load_owned_or_resp(
    state: &AppState,
    user_id: i64,
    id: i64,
) -> Result<CharacterRow, Response> {
    match load_owned(state, user_id, id).await {
        Ok(Some(row)) => Ok(row),
        Ok(None) => Err(not_found()),
        Err(err) => {
            tracing::error!(%err, "character load failed (data integrity?)");
            Err(StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
    }
}

// --- Create / edit -----------------------------------------------------------

#[derive(Template)]
#[template(path = "character_form.html")]
pub struct CharacterFormTemplate {
    pub csrf_token: String,
    pub is_new: bool,
    pub action: String,
    pub errors: Vec<String>,
    pub ruleset: &'static str,
    pub ruleset_2024: bool,
    pub ruleset_locked: bool,
    pub name: String,
    pub scores: [String; 6],
    pub method_manual: bool,
    pub method_point_buy: bool,
    pub method_standard_array: bool,
    pub species: String,
    pub background: String,
    pub class_rows: Vec<ClassRowView>,
    pub skill_sels: Vec<SkillSelView>,
    pub spells: String,
    pub features: String,
    pub attack_rows: Vec<AttackRowView>,
    pub inv_rows: Vec<InvRowView>,
    pub cur: [String; 5],
    pub hp_max: String,
    pub hp_current: String,
    pub hp_temp: String,
    pub speed: String,
    pub inspiration: bool,
    pub death_successes: String,
    pub death_failures: String,
    pub notes: String,
}

#[derive(Debug, Clone)]
pub struct ClassRowView {
    pub class_ref: String,
    pub level: String,
    pub subclass: String,
}

#[derive(Debug, Clone)]
pub struct SkillSelView {
    pub name: &'static str,
    pub none: bool,
    pub proficient: bool,
    pub expertise: bool,
}

#[derive(Debug, Clone)]
pub struct AttackRowView {
    pub name: String,
    pub ability: &'static str,
    pub proficient: bool,
    pub damage: String,
}

impl AttackRowView {
    /// askama loop variables arrive as `&&str`; a method call auto-derefs.
    pub fn is_ability(&self, ab: &str) -> bool {
        self.ability == ab
    }
}

#[derive(Debug, Clone)]
pub struct InvRowView {
    pub item_ref: String,
    pub qty: String,
    pub notes: String,
    pub weight: String,
}

fn skill_sels(sheet: Option<&Sheet>) -> Vec<SkillSelView> {
    dnd_companion_core::sheet::Skill::ALL
        .iter()
        .map(|s| {
            let cur = sheet
                .and_then(|sh| sh.skills.get(s))
                .copied()
                .unwrap_or_default();
            SkillSelView {
                name: s.as_str(),
                none: cur == dnd_companion_core::sheet::Proficiency::None,
                proficient: cur == dnd_companion_core::sheet::Proficiency::Proficient,
                expertise: cur == dnd_companion_core::sheet::Proficiency::Expertise,
            }
        })
        .collect()
}

fn blank_class_rows(existing: &[dnd_companion_core::sheet::ClassEntry]) -> Vec<ClassRowView> {
    let mut rows: Vec<ClassRowView> = existing
        .iter()
        .map(|c| ClassRowView {
            class_ref: c.class.to_key(),
            level: c.level.to_string(),
            subclass: c.subclass.as_ref().map(|s| s.to_key()).unwrap_or_default(),
        })
        .collect();
    while rows.len() < 4 {
        rows.push(ClassRowView {
            class_ref: String::new(),
            level: String::new(),
            subclass: String::new(),
        });
    }
    rows
}

fn blank_attack_rows(existing: &[dnd_companion_core::sheet::AttackRow]) -> Vec<AttackRowView> {
    let mut rows: Vec<AttackRowView> = existing
        .iter()
        .map(|a| AttackRowView {
            name: a.name.clone(),
            ability: a.ability.as_str(),
            proficient: a.proficient,
            damage: a.damage.clone(),
        })
        .collect();
    while rows.len() < 6 {
        rows.push(AttackRowView {
            name: String::new(),
            ability: "str",
            proficient: false,
            damage: String::new(),
        });
    }
    rows
}

fn blank_inv_rows(existing: &[dnd_companion_core::sheet::InventoryItem]) -> Vec<InvRowView> {
    let mut rows: Vec<InvRowView> = existing
        .iter()
        .map(|i| InvRowView {
            item_ref: i.item.to_key(),
            qty: i.qty.to_string(),
            notes: i.notes.clone(),
            weight: i.weight_lb.map(|w| w.to_string()).unwrap_or_default(),
        })
        .collect();
    while rows.len() < 8 {
        rows.push(InvRowView {
            item_ref: String::new(),
            qty: String::new(),
            notes: String::new(),
            weight: String::new(),
        });
    }
    rows
}

fn scores_of(sheet: Option<&Sheet>) -> [String; 6] {
    let s = sheet
        .map(|sh| sh.abilities.scores_array())
        .unwrap_or([10; 6]);
    s.map(|v| v.to_string())
}

fn form_template(
    csrf_token: &str,
    is_new: bool,
    action: String,
    errors: Vec<String>,
    ruleset: Ruleset,
    sheet: Option<&Sheet>,
) -> CharacterFormTemplate {
    let spells = sheet
        .map(|s| {
            s.spells
                .iter()
                .map(|r| r.to_key())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let features = sheet
        .map(|s| {
            s.features
                .iter()
                .map(|r| r.to_key())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    CharacterFormTemplate {
        csrf_token: csrf_token.to_string(),
        is_new,
        action,
        errors,
        ruleset: ruleset.as_str(),
        ruleset_2024: ruleset == Ruleset::V2024,
        ruleset_locked: sheet.is_some(),
        name: sheet.map(|s| s.name.clone()).unwrap_or_default(),
        scores: scores_of(sheet),
        method_manual: true,
        method_point_buy: false,
        method_standard_array: false,
        species: sheet
            .and_then(|s| s.species.as_ref().map(|r| r.to_key()))
            .unwrap_or_default(),
        background: sheet
            .and_then(|s| s.background.as_ref().map(|r| r.to_key()))
            .unwrap_or_default(),
        class_rows: blank_class_rows(sheet.map(|s| s.classes.as_slice()).unwrap_or(&[])),
        skill_sels: skill_sels(sheet),
        spells,
        features,
        attack_rows: blank_attack_rows(sheet.map(|s| s.attacks.as_slice()).unwrap_or(&[])),
        inv_rows: blank_inv_rows(sheet.map(|s| s.inventory.as_slice()).unwrap_or(&[])),
        cur: sheet
            .map(|s| {
                [
                    s.currency.cp.to_string(),
                    s.currency.sp.to_string(),
                    s.currency.ep.to_string(),
                    s.currency.gp.to_string(),
                    s.currency.pp.to_string(),
                ]
            })
            .unwrap_or_else(|| {
                let z = "0".to_string();
                [z.clone(), z.clone(), z.clone(), z.clone(), z]
            }),
        hp_max: sheet
            .map(|s| s.hit_points.max.to_string())
            .unwrap_or_default(),
        hp_current: sheet
            .map(|s| s.hit_points.current.to_string())
            .unwrap_or_default(),
        hp_temp: sheet
            .map(|s| s.hit_points.temporary.to_string())
            .unwrap_or_default(),
        speed: sheet
            .and_then(|s| s.speed.map(|v| v.to_string()))
            .unwrap_or_default(),
        inspiration: sheet.map(|s| s.inspiration).unwrap_or(false),
        death_successes: sheet
            .map(|s| s.death_saves.successes.to_string())
            .unwrap_or_default(),
        death_failures: sheet
            .map(|s| s.death_saves.failures.to_string())
            .unwrap_or_default(),
        notes: sheet.map(|s| s.notes.clone()).unwrap_or_default(),
    }
}

/// `GET /characters/new` — the manual creation form.
pub async fn new_form(Extension(CurrentUser(user)): Extension<CurrentUser>) -> Response {
    let tpl = form_template(
        &user.csrf_token,
        true,
        "/characters".to_string(),
        Vec::new(),
        Ruleset::V2024,
        None,
    );
    templates::render(tpl)
}

/// `POST /characters` — create. The ruleset is chosen here and immutable
/// afterwards (the update path never rewrites it).
pub async fn create(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let ruleset = match form::parse_ruleset_choice(&fields) {
        Ok(r) => r,
        Err(e) => return form_error(&user.csrf_token, true, "/characters", vec![e], None),
    };
    let method = form::parse_ability_method(&fields);
    match form::parse_sheet_form(&fields, ruleset, None, Some(method)) {
        Ok(sheet) => match characters::create_character(state.pool(), user.user_id, &sheet).await {
            Ok(row) => {
                let _ =
                    characters::set_active_character_id(state.pool(), user.user_id, Some(row.id))
                        .await;
                hx_redirect("/")
            }
            Err(err) => {
                tracing::error!(%err, "character create failed");
                StatusCode::INTERNAL_SERVER_ERROR.into_response()
            }
        },
        Err(errors) => form_error(&user.csrf_token, true, "/characters", errors, None),
    }
}

fn form_error(
    csrf_token: &str,
    is_new: bool,
    action: &str,
    errors: Vec<String>,
    sheet: Option<&Sheet>,
) -> Response {
    let tpl = form_template(
        csrf_token,
        is_new,
        action.to_string(),
        errors,
        sheet.map(|s| s.ruleset).unwrap_or(Ruleset::V2024),
        sheet,
    );
    let mut resp = templates::render(tpl);
    *resp.status_mut() = StatusCode::BAD_REQUEST;
    // Let htmx swap the error page into <body> despite the 400 status.
    resp.headers_mut()
        .insert("HX-Reswap", header::HeaderValue::from_static("outerHTML"));
    resp
}

/// `GET /characters/{id}/edit`.
pub async fn edit_form(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let sheet = match row.sheet() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(%err, "stored sheet invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let tpl = form_template(
        &user.csrf_token,
        false,
        format!("/characters/{id}"),
        Vec::new(),
        row.ruleset,
        Some(&sheet),
    );
    templates::render(tpl)
}

/// `POST /characters/{id}` — update. The stored row's ruleset is used (the
/// form cannot change it — immutable after creation, spec §4.3).
pub async fn update(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Form(fields): Form<Vec<(String, String)>>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let current = match row.sheet() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(%err, "stored sheet invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    match form::parse_sheet_form(&fields, row.ruleset, Some(&current), None) {
        Ok(sheet) => {
            match characters::update_character_sheet(state.pool(), user.user_id, id, &sheet).await {
                Ok(Some(_)) => hx_redirect_with_trigger("/", row.id, row.revision + 1),
                Ok(None) => not_found(),
                Err(err) => {
                    tracing::error!(%err, "character update failed");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }
        Err(errors) => form_error(
            &user.csrf_token,
            false,
            &format!("/characters/{id}"),
            errors,
            Some(&current),
        ),
    }
}

/// `POST /characters/{id}/delete` — archive (soft delete).
pub async fn delete(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    match characters::archive_character(state.pool(), user.user_id, id).await {
        Ok(true) => {
            // Clear the active pointer if it pointed at the archived row.
            if characters::get_active_character_id(state.pool(), user.user_id)
                .await
                .ok()
                .flatten()
                == Some(id)
            {
                let _ = characters::set_active_character_id(state.pool(), user.user_id, None).await;
            }
            hx_redirect("/")
        }
        Ok(false) => not_found(),
        Err(err) => {
            tracing::error!(%err, "character archive failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// `POST /characters/{id}/activate` — set active and return the sheet pane
/// (outerHTML swap) plus an HX-Trigger carrying the ruleset so the docs
/// panel can default to it.
pub async fn activate(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    if load_owned_or_resp(&state, user.user_id, id).await.is_err() {
        // distinguish 404 from 500: re-run cheaply via the raw query
        match load_owned(&state, user.user_id, id).await {
            Ok(None) => return not_found(),
            Ok(Some(_)) => {}
            Err(err) => {
                tracing::error!(%err, "character load failed (data integrity?)");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    let _ = characters::set_active_character_id(state.pool(), user.user_id, Some(id)).await;
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    match render_pane(&state, user.user_id, &user.csrf_token).await {
        Ok(html) => {
            let mut resp = (
                StatusCode::OK,
                [(
                    "HX-Trigger",
                    trigger_json(row.id, row.revision, &row.ruleset),
                )],
                html,
            )
                .into_response();
            resp.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("text/html; charset=utf-8"),
            );
            resp
        }
        Err(err) => {
            tracing::error!(%err, "pane render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

fn trigger_json(character_id: i64, revision: i64, ruleset: &Ruleset) -> String {
    format!(
        "{{\"sheetChanged\": {{\"characterId\": {character_id}, \"revision\": {revision}, \"ruleset\": \"{}\"}}}}",
        ruleset.as_str()
    )
}

fn hx_redirect(location: &str) -> Response {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .header("HX-Redirect", location)
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn hx_redirect_with_trigger(location: &str, character_id: i64, revision: i64) -> Response {
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, location)
        .header("HX-Redirect", location)
        .header("HX-Trigger", format!("{{\"sheetUpdated\": {{\"characterId\": {character_id}, \"revision\": {revision}}}}}"))
        .body(Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

// --- Per-field override -------------------------------------------------------

#[derive(Deserialize)]
pub struct OverrideForm {
    path: String,
    op: String,
    value: Option<String>,
}

/// Parses a form string into a JSON scalar (integer, bool, else string).
fn scalar(s: &str) -> Value {
    if let Ok(i) = s.parse::<i64>() {
        return Value::from(i);
    }
    if let Ok(u) = s.parse::<u64>() {
        return Value::from(u);
    }
    match s {
        "true" => return Value::Bool(true),
        "false" => return Value::Bool(false),
        "null" => return Value::Null,
        _ => {}
    }
    Value::String(s.to_string())
}

/// `POST /characters/{id}/override` — set/clear one computed-field override.
/// Responds with the re-rendered field row (outerHTML swap); on a rejected
/// value, 422 + `HX-Reswap` + the row with the error shown.
pub async fn override_(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
    Form(form): Form<OverrideForm>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let mut sheet = match row.sheet() {
        Ok(s) => s,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let op = match form.op.as_str() {
        "set" => PatchOp::Set,
        "clear" => PatchOp::Clear,
        _ => return (StatusCode::BAD_REQUEST, "op must be set|clear").into_response(),
    };
    let patch = FieldPatch {
        path: form.path.clone(),
        op,
        value: match op {
            PatchOp::Set => Some(scalar(form.value.as_deref().unwrap_or(""))),
            PatchOp::Clear => None,
        },
    };
    if let Err(e) = patch::apply_patch(&mut sheet, &patch) {
        let cell = find_cell(&row, &form.path, Some(e.to_string()));
        let tpl = FieldRowTemplate {
            character_id: id,
            cell,
        };
        let mut resp = templates::render(tpl);
        *resp.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
        resp.headers_mut()
            .insert("HX-Reswap", header::HeaderValue::from_static("outerHTML"));
        return resp;
    }
    match characters::update_character_sheet_at_revision(
        state.pool(),
        user.user_id,
        id,
        row.revision,
        &sheet,
    )
    .await
    {
        Ok(characters::UpdateOutcome::Updated) => {
            let new_row = match load_owned_or_resp(&state, user.user_id, id).await {
                Ok(row) => row,
                Err(resp) => return resp,
            };
            let cell = find_cell(&new_row, &form.path, None);
            let tpl = FieldRowTemplate {
                character_id: id,
                cell,
            };
            let mut resp = templates::render(tpl);
            resp.headers_mut().insert(
                "HX-Trigger",
                header::HeaderValue::from_str(&format!(
                    "{{\"sheetUpdated\": {{\"characterId\": {id}, \"revision\": {}}}}}",
                    new_row.revision
                ))
                .unwrap_or_else(|_| header::HeaderValue::from_static("{}")),
            );
            resp
        }
        Ok(characters::UpdateOutcome::NotFound) => not_found(),
        Ok(characters::UpdateOutcome::Conflict) => {
            // The sheet moved since the form was rendered: re-render the
            // current cell so the user sees the fresh computed value.
            let fresh = match load_owned_or_resp(&state, user.user_id, id).await {
                Ok(row) => row,
                Err(resp) => return resp,
            };
            let cell = find_cell(
                &fresh,
                &form.path,
                Some("sheet changed since this page loaded — value not applied".to_string()),
            );
            let mut resp = templates::render(FieldRowTemplate {
                character_id: id,
                cell,
            });
            *resp.status_mut() = StatusCode::CONFLICT;
            resp.headers_mut()
                .insert("HX-Reswap", header::HeaderValue::from_static("outerHTML"));
            resp
        }
        Err(err) => {
            tracing::error!(%err, "override update failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Re-resolves one cell by canonical key after a change.
fn find_cell(row: &CharacterRow, key: &str, error: Option<String>) -> StatCell {
    let Ok(sheet) = row.sheet() else {
        return StatCell {
            key: key.to_string(),
            label: key.to_string(),
            value: "—".into(),
            computed: None,
            overridden: false,
            error,
        };
    };
    let Ok(view) = sheet_view::build_view(row.id, row.revision, &sheet) else {
        return StatCell {
            key: key.to_string(),
            label: key.to_string(),
            value: "—".into(),
            computed: None,
            overridden: false,
            error,
        };
    };
    let mut cell = view
        .stat_cells
        .iter()
        .find(|c| c.key == key)
        .cloned()
        .or_else(|| {
            view.ability_rows
                .iter()
                .find(|r| r.mod_cell.key == key)
                .map(|r| r.mod_cell.clone())
        })
        .or_else(|| {
            view.skill_rows
                .iter()
                .find(|r| r.mod_cell.key == key)
                .map(|r| r.mod_cell.clone())
        })
        .or_else(|| {
            view.attacks
                .iter()
                .find(|a| a.bonus_cell.key == key)
                .map(|a| a.bonus_cell.clone())
        })
        .unwrap_or(StatCell {
            key: key.to_string(),
            label: key.to_string(),
            value: "—".into(),
            computed: None,
            overridden: false,
            error: error.clone(),
        });
    cell.error = error;
    cell
}

// --- Export -------------------------------------------------------------------

/// `GET /characters/{id}/export.json` — canonical sheet JSON (byte-identical
/// round-trip base, spec §4.4). The stored `sheet_json` is canonical by
/// construction; it is re-validated on read and re-serialized defensively.
pub async fn export_json(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let sheet = match row.sheet() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(%err, "stored sheet invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let bytes = importexport::export_json(&sheet);
    let filename = format!(
        "dnd-{}-sheet.json",
        patch::safe_filename_component(&sheet.name)
    );
    disposition_attachment(&filename, "application/json; charset=utf-8", bytes)
}

/// `GET /characters/{id}/export.md` — human-readable markdown rendering.
pub async fn export_md(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let sheet = match row.sheet() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(%err, "stored sheet invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let derived = dnd_companion_core::derive(&sheet);
    let md = importexport::render_markdown(&sheet, &derived);
    let filename = format!(
        "dnd-{}-sheet.md",
        patch::safe_filename_component(&sheet.name)
    );
    disposition_attachment(&filename, "text/markdown; charset=utf-8", md.into_bytes())
}

fn disposition_attachment(filename: &str, content_type: &str, bytes: Vec<u8>) -> Response {
    // The filename is a sanitized ASCII component (safe_filename_component),
    // so it cannot break out of the quoted-string (CWE-22/CWE-116).
    let Ok(cd) = header::HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let Ok(ct) = header::HeaderValue::from_str(content_type) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_DISPOSITION, cd);
    headers.insert(header::CONTENT_TYPE, ct);
    (StatusCode::OK, headers, bytes).into_response()
}

// --- Import -------------------------------------------------------------------

#[derive(Template)]
#[template(path = "import_page.html")]
pub struct ImportPageTemplate {
    pub csrf_token: String,
    pub characters: Vec<CharListItem>,
    pub error: Option<String>,
}

#[derive(Template)]
#[template(path = "import_preview.html")]
pub struct ImportPreviewTemplate {
    pub csrf_token: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub diff: Vec<importexport::DiffEntry>,
    pub target: String,
    pub target_label: String,
    pub payload: String,
    pub name: String,
    pub ruleset: String,
}

#[derive(Deserialize)]
pub struct ImportForm {
    payload: String,
    #[serde(default)]
    target: String,
}

/// `GET /characters/import` — the import form.
pub async fn import_form(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
) -> Response {
    let list = characters::list_characters(state.pool(), user.user_id)
        .await
        .unwrap_or_default();
    let items = list
        .iter()
        .map(|r| CharListItem {
            id: r.id,
            name: r.name.clone(),
            ruleset: r.ruleset.as_str().to_string(),
            active: false,
        })
        .collect();
    templates::render(ImportPageTemplate {
        csrf_token: user.csrf_token,
        characters: items,
        error: None,
    })
}

/// Validates the payload + resolves the target; shared by preview and commit
/// (the commit re-validates from scratch — the preview is never trusted).
/// Why an import preview/commit was rejected.
enum ImportReject {
    /// Validation/schema errors — answered as 400 with the messages.
    Errors(Vec<String>),
    /// The target parses as an id but no owned row exists (foreign or
    /// nonexistent) — answered 404 like every other cross-user path (review
    /// #35; the message is identical for both, so no existence oracle).
    NotFound,
}

async fn resolve_import(
    state: &AppState,
    user_id: i64,
    payload: &str,
    target: &str,
) -> Result<(importexport::ImportOutcome, Option<CharacterRow>), ImportReject> {
    if payload.len() > importexport::MAX_IMPORT_BYTES {
        return Err(ImportReject::Errors(vec![format!(
            "payload exceeds the {}-byte limit",
            importexport::MAX_IMPORT_BYTES
        )]));
    }
    let outcome = importexport::validate_import(payload.as_bytes())
        .map_err(|e| ImportReject::Errors(vec![e.to_string()]))?;
    let target_row = if target.is_empty() {
        None
    } else {
        let id: i64 = target.parse().map_err(|_| {
            ImportReject::Errors(vec!["target must be a character id or empty".to_string()])
        })?;
        let row = characters::get_character(state.pool(), user_id, id)
            .await
            .map_err(|e| ImportReject::Errors(vec![e.to_string()]))?;
        let Some(row) = row else {
            return Err(ImportReject::NotFound);
        };
        // Ruleset immutability: importing over an existing character requires
        // the same ruleset (spec §4.3).
        if row.ruleset != outcome.sheet.ruleset {
            return Err(ImportReject::Errors(vec![format!(
                "ruleset mismatch: the target character is {} but the import is {} — a character's ruleset is immutable",
                row.ruleset.as_str(),
                outcome.sheet.ruleset.as_str()
            )]));
        }
        Some(row)
    };
    Ok((outcome, target_row))
}

/// `POST /characters/import/preview` — validate and render the preview diff.
pub async fn import_preview(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Form(form): Form<ImportForm>,
) -> Response {
    match resolve_import(&state, user.user_id, &form.payload, &form.target).await {
        Ok((outcome, target_row)) => {
            let old = match &target_row {
                Some(row) => match row.sheet() {
                    Ok(s) => importexport::sheet_value(&s),
                    Err(_) => Value::Null,
                },
                None => Value::Object(Default::default()),
            };
            let new = importexport::sheet_value(&outcome.sheet);
            let diff = importexport::diff_json(&old, &new);
            let (target_label, target_id) = match &target_row {
                Some(row) => (format!("replace '{}'", row.name), row.id.to_string()),
                None => ("create a new character".to_string(), String::new()),
            };
            templates::render(ImportPreviewTemplate {
                csrf_token: user.csrf_token,
                errors: Vec::new(),
                warnings: outcome.warnings.clone(),
                diff,
                target: target_id,
                target_label,
                payload: form.payload,
                name: outcome.sheet.name.clone(),
                ruleset: outcome.sheet.ruleset.as_str().to_string(),
            })
        }
        Err(ImportReject::NotFound) => not_found(),
        Err(ImportReject::Errors(errors)) => {
            let mut resp = templates::render(ImportPreviewTemplate {
                csrf_token: user.csrf_token,
                errors,
                warnings: Vec::new(),
                diff: Vec::new(),
                target: form.target.clone(),
                target_label: String::new(),
                payload: form.payload,
                name: String::new(),
                ruleset: String::new(),
            });
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            // Let htmx swap the error partial into #import-result despite 400.
            resp.headers_mut()
                .insert("HX-Reswap", header::HeaderValue::from_static("innerHTML"));
            resp
        }
    }
}

/// `POST /characters/import/commit` — validate again, then create or replace.
pub async fn import_commit(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Form(form): Form<ImportForm>,
) -> Response {
    match resolve_import(&state, user.user_id, &form.payload, &form.target).await {
        Ok((outcome, target_row)) => {
            let result = match target_row {
                Some(row) => characters::update_character_sheet(
                    state.pool(),
                    user.user_id,
                    row.id,
                    &outcome.sheet,
                )
                .await
                .map(|r| r.map(|nr| nr.id)),
                None => {
                    match characters::create_character(state.pool(), user.user_id, &outcome.sheet)
                        .await
                    {
                        Ok(r) => {
                            if let Err(err) = characters::set_active_character_id(
                                state.pool(),
                                user.user_id,
                                Some(r.id),
                            )
                            .await
                            {
                                tracing::warn!(%err, "could not set active character after import");
                            }
                            Ok(Some(r.id))
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            match result {
                Ok(Some(id)) => hx_redirect_with_trigger("/", id, 1),
                Ok(None) => not_found(),
                Err(err) => {
                    tracing::error!(%err, "import commit failed");
                    StatusCode::INTERNAL_SERVER_ERROR.into_response()
                }
            }
        }
        Err(ImportReject::NotFound) => not_found(),
        Err(ImportReject::Errors(errors)) => {
            let mut resp = templates::render(ImportPreviewTemplate {
                csrf_token: user.csrf_token,
                errors,
                warnings: Vec::new(),
                diff: Vec::new(),
                target: form.target,
                target_label: String::new(),
                payload: form.payload,
                name: String::new(),
                ruleset: String::new(),
            });
            *resp.status_mut() = StatusCode::BAD_REQUEST;
            resp.headers_mut()
                .insert("HX-Reswap", header::HeaderValue::from_static("innerHTML"));
            resp
        }
    }
}

// --- Offline foundation (ADR-005) ---------------------------------------------

/// `GET /characters/{id}/sheet.json` — the last-loaded-sheet snapshot the
/// browser keeps in IndexedDB (plus derived values for offline display).
pub async fn sheet_json(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    match sheet_view::build_sheet_json(&row) {
        Ok(payload) => Json(payload).into_response(),
        Err(err) => {
            tracing::error!(%err, "sheet.json build failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[derive(Deserialize)]
pub struct SyncRequest {
    pub base_revision: i64,
    pub patches: Vec<FieldPatch>,
}

#[derive(serde::Serialize)]
pub struct SyncOk {
    pub revision: i64,
}

#[derive(serde::Serialize)]
pub struct SyncConflict {
    pub revision: i64,
    pub sheet: Value,
}

/// `POST /characters/{id}/sync` — revision-based sync of the field-level edit
/// queue (ADR-005 foundation). Patches apply only when `base_revision`
/// matches the current revision; otherwise 409 returns the current sheet +
/// revision so the client can rebase (field-level last-write-wins; the full
/// conflict UI is M5). `form:update` patches replay a whole edit-form submit
/// through the same validation as `POST /characters/{id}`.
pub async fn sync(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
    axum::Json(req): axum::Json<SyncRequest>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    if req.base_revision != row.revision {
        let sheet = row
            .sheet()
            .ok()
            .as_ref()
            .map(importexport::sheet_value)
            .unwrap_or(Value::Null);
        return (
            StatusCode::CONFLICT,
            Json(SyncConflict {
                revision: row.revision,
                sheet,
            }),
        )
            .into_response();
    }
    if req.patches.len() > 256 {
        return (StatusCode::BAD_REQUEST, "too many patches").into_response();
    }
    let mut sheet = match row.sheet() {
        Ok(s) => s,
        Err(err) => {
            tracing::error!(%err, "stored sheet invalid");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    for patch in &req.patches {
        if patch.path == "form:update" {
            // Replay a whole edit form through the same parser/validator.
            let Some(obj) = patch.value.as_ref().and_then(|v| v.as_object()) else {
                return (
                    StatusCode::BAD_REQUEST,
                    "form:update value must be an object",
                )
                    .into_response();
            };
            let mut fields: Vec<(String, String)> = Vec::new();
            for (k, v) in obj {
                match v.as_array() {
                    Some(arr) => {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                fields.push((k.clone(), s.to_string()));
                            }
                        }
                    }
                    None => {
                        if let Some(s) = v.as_str() {
                            fields.push((k.clone(), s.to_string()));
                        }
                    }
                }
            }
            match form::parse_sheet_form(&fields, row.ruleset, Some(&sheet), None) {
                Ok(new_sheet) => sheet = new_sheet,
                Err(errors) => {
                    return (StatusCode::UNPROCESSABLE_ENTITY, errors.join("; ")).into_response();
                }
            }
        } else if let Err(e) = patch::apply_patch(&mut sheet, patch) {
            return (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()).into_response();
        }
    }
    match characters::update_character_sheet_at_revision(
        state.pool(),
        user.user_id,
        id,
        row.revision,
        &sheet,
    )
    .await
    {
        Ok(characters::UpdateOutcome::Updated) => {
            let new_row = match load_owned_or_resp(&state, user.user_id, id).await {
                Ok(row) => row,
                Err(resp) => return resp,
            };
            let mut resp = Json(SyncOk {
                revision: new_row.revision,
            })
            .into_response();
            if let Ok(v) = header::HeaderValue::from_str(&format!(
                "{{\"sheetUpdated\": {{\"characterId\": {id}, \"revision\": {}}}}}",
                new_row.revision
            )) {
                resp.headers_mut().insert("HX-Trigger", v);
            }
            resp
        }
        Ok(characters::UpdateOutcome::NotFound) => not_found(),
        Ok(characters::UpdateOutcome::Conflict) => {
            // Lost the race between our load and the atomic UPDATE: re-read
            // the row and answer with the FRESH revision + current sheet so
            // the client rebases against real data (mirrors override_).
            let fresh = match load_owned_or_resp(&state, user.user_id, id).await {
                Ok(row) => row,
                Err(resp) => return resp,
            };
            let sheet = fresh
                .sheet()
                .ok()
                .as_ref()
                .map(importexport::sheet_value)
                .unwrap_or(Value::Null);
            (
                StatusCode::CONFLICT,
                Json(SyncConflict {
                    revision: fresh.revision,
                    sheet,
                }),
            )
                .into_response()
        }
        Err(err) => {
            tracing::error!(%err, "sync update failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// --- Print ----------------------------------------------------------------------

#[derive(Template)]
#[template(path = "print.html")]
pub struct PrintTemplate {
    pub view: SheetView,
}

/// `GET /characters/{id}/print` — print-friendly one-shot layout (spec §6).
pub async fn print(
    State(state): State<AppState>,
    Extension(CurrentUser(user)): Extension<CurrentUser>,
    Path(id): Path<i64>,
) -> Response {
    let row = match load_owned_or_resp(&state, user.user_id, id).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    match sheet_view::build_sheet_view(&row) {
        Ok(view) => templates::render(PrintTemplate { view }),
        Err(err) => {
            tracing::error!(%err, "print view build failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

// --- Dashboard ------------------------------------------------------------------

/// Builds the dashboard's sheet pane HTML + docs edition default.
pub async fn dashboard_pane(
    state: &AppState,
    user_id: i64,
    csrf_token: &str,
) -> anyhow::Result<(String, String)> {
    // If nothing is active but the user has characters, activate the most
    // recently updated one.
    let active = characters::get_active_character(state.pool(), user_id).await?;
    let active = match active {
        Some(row) => Some(row),
        None => {
            let list = characters::list_characters(state.pool(), user_id).await?;
            if let Some(first) = list.first() {
                characters::set_active_character_id(state.pool(), user_id, Some(first.id)).await?;
                characters::get_character(state.pool(), user_id, first.id).await?
            } else {
                None
            }
        }
    };
    let html = render_pane(state, user_id, csrf_token).await?;
    let edition = active
        .map(|r| r.ruleset.as_str().to_string())
        .unwrap_or_else(|| "2024".to_string());
    Ok((html, edition))
}
