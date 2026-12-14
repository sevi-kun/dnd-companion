//! The encounter/prep view (M6, spec §12, issue #6): pick monsters and
//! items from the rules index into a per-session markdown page.
//!
//! Seam (ARCHITECTURE §6): this view lives in the HTTP crate and uses
//! ONLY the index's reusable typed query API (`store::search_typed` via
//! `GET /rules/pick`, `store::get_by_ref` for canonicalization) and the
//! notes client — ingestion is untouched.
//!
//! The composed page is a **note write**: it flows through the note
//! proposal → approval gate (`NoteProposalSource::Encounter`,
//! migration 0006) exactly like journal and mirror — nothing is ever
//! auto-applied. The page path is server-generated and passes the single
//! `core::note_path` jail; entity names on the page are canonicalized
//! from index rows (CWE-22: every ref is re-resolved via exact
//! `get_by_ref` — an unresolvable ref is a 422, never raw text on the
//! page). Rendering is askama-escaped (CWE-79).
//!
//! No dice (spec hard constraint): the page lists entity names and
//! sources only — no statblocks, no rolls, no plain-text dumps.

use askama::Template;
use axum::extract::{Form, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use dnd_companion_core::RuleRef;
use dnd_companion_core::Ruleset;
use dnd_companion_core::note_path::validate_note_path;
use serde::Deserialize;

use crate::middleware::CurrentUser;
use crate::notes::{self, NoteProposalSource};
use crate::routes::notes::{NoteProposalView, note_card_response};
use crate::state::AppState;
use crate::templates;
use dnd_companion_index::store::{self, IndexedEntity};

/// Title cap (chars).
const MAX_TITLE_CHARS: usize = 128;
/// Free-text prep-notes cap (chars).
const MAX_NOTE_CHARS: usize = 4000;
/// Maximum picked entities per page.
const MAX_REFS: usize = 50;
/// Maximum entities rendered per section on the page.
const MAX_PER_SECTION: usize = 64;

// --- The page -----------------------------------------------------------------

#[derive(Template)]
#[template(path = "encounter.html")]
struct EncounterTemplate {
    csrf_token: String,
    /// Ruleset select default: the active character's ruleset (or 2024).
    ruleset_default: String,
    /// Today's date (UTC), shown in the header.
    today: String,
}

fn today_utc() -> String {
    crate::auth::now_rfc3339()
        .ok()
        .and_then(|ts| ts.get(..10).map(str::to_string))
        .unwrap_or_else(|| "unknown-date".to_string())
}

/// `GET /encounter` — the prep view: pick monsters/items from the index,
/// give the session page a title (and optional notes), propose it as a
/// gated note write.
pub async fn page(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
) -> Response {
    let ruleset_default =
        match crate::characters::get_active_character(state.pool(), user.user_id).await {
            Ok(Some(row)) => row.ruleset.as_str().to_string(),
            Ok(None) => "2024".to_string(),
            Err(err) => {
                tracing::error!(%err, "encounter: active character load failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        };
    templates::render(EncounterTemplate {
        csrf_token: user.csrf_token,

        ruleset_default,
        today: today_utc(),
    })
}

// --- The proposal ------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EncounterForm {
    #[serde(default)]
    title: String,
    #[serde(default)]
    note: String,
    ruleset: String,
    /// JSON array of `name|source` refs (picker selections + manual
    /// additions); the server re-resolves every one against the index.
    #[serde(default)]
    refs: String,
}

/// One canonicalized page entry (name/source from the index row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageEntry {
    pub name: String,
    pub source: String,
    pub entity_type: String,
}

/// Extracts date (YYYY-MM-DD) and time (HH:MM) from an RFC 3339 UTC
/// timestamp (same shape as the journal command's helper).
fn date_time_of(rfc3339: &str) -> Option<(String, String)> {
    let date = rfc3339.get(..10)?.to_string();
    let time = rfc3339.get(11..16)?.to_string();
    Some((date, time))
}

/// Builds the encounter page path: `encounters/YYYY-MM-DD-<slug>.md`
/// (the `mirror_path` slug pattern; an empty slug keeps the bare date
/// page). Server-generated, then re-validated against the single
/// `core::note_path` jail (CWE-22).
pub fn encounter_path(date: &str, title: &str) -> String {
    let mut slug = String::new();
    for c in title.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_end_matches('-');
    if slug.is_empty() {
        format!("encounters/{date}.md")
    } else {
        format!("encounters/{date}-{slug}.md")
    }
}

/// Groups canonicalized entries for the page sections. Deterministic:
/// insertion order preserved within each section.
fn group(entries: &[PageEntry]) -> (Vec<&PageEntry>, Vec<&PageEntry>, Vec<&PageEntry>) {
    let mut monsters = Vec::new();
    let mut items = Vec::new();
    let mut others = Vec::new();
    for e in entries {
        match e.entity_type.as_str() {
            "monster" => monsters.push(e),
            "item" | "baseitem" | "itemGroup" | "itemMastery" => items.push(e),
            _ => others.push(e),
        }
    }
    (monsters, items, others)
}

/// Builds the page content (deterministic — no LLM). A new page starts
/// with a header; an existing page gains a new dated section appended
/// (the same page-level read-merge-write pattern as the journal).
/// Entity names are the canonicalized index names; the free-text note is
/// the user's own content for their own page. Nothing here computes or
/// prints rolls — names and sources only (the no-dice constraint).
pub fn build_encounter_page(
    date: &str,
    time: &str,
    title: &str,
    ruleset: Ruleset,
    entries: &[PageEntry],
    note: &str,
    existing: Option<&str>,
) -> String {
    let (monsters, items, others) = group(entries);
    let mut out = String::new();
    match existing {
        None => {
            out.push_str(&format!("# Encounter — {title}\n"));
            out.push_str(&format!(
                "\nSession prep page for {date} (ruleset {}).\n",
                ruleset.as_str()
            ));
        }
        Some(old) => {
            out.push_str(old.trim_end_matches('\n'));
            out.push_str("\n\n");
        }
    }
    if existing.is_none() {
        out.push('\n');
    } else {
        out.push_str(&format!("## {time} — {title}\n\n"));
    }
    let section = |out: &mut String, heading: &str, list: &[&PageEntry]| {
        if list.is_empty() {
            return;
        }
        out.push_str(&format!("### {heading}\n"));
        for e in list.iter().take(MAX_PER_SECTION) {
            out.push_str(&format!("- {} ({})\n", e.name, e.source));
        }
        if list.len() > MAX_PER_SECTION {
            out.push_str(&format!("- … ({} more)\n", list.len() - MAX_PER_SECTION));
        }
        out.push('\n');
    };
    section(&mut out, "Monsters", &monsters);
    section(&mut out, "Items", &items);
    section(&mut out, "Other indexed entries", &others);
    if monsters.is_empty() && items.is_empty() && others.is_empty() {
        out.push_str("No entities picked for this section.\n\n");
    }
    if note.trim().is_empty() {
        out.push_str("### Notes\n\n- none\n");
    } else {
        out.push_str("### Notes\n\n");
        out.push_str(note.trim_end());
        out.push('\n');
    }
    out
}

/// `POST /encounter/propose` — compose the page and record it as a
/// **pending note proposal** (the approval gate applies it; nothing is
/// written here). CSRF-protected by the central middleware; every ref is
/// re-resolved against the index before it appears anywhere.
pub async fn propose(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
    Form(form): Form<EncounterForm>,
) -> Response {
    let Some(ruleset) = Ruleset::parse(&form.ruleset) else {
        return (StatusCode::BAD_REQUEST, "ruleset must be 2014 or 2024").into_response();
    };
    let title: String = form.title.trim().chars().take(MAX_TITLE_CHARS).collect();
    let note: String = form.note.chars().take(MAX_NOTE_CHARS).collect();
    let refs: Vec<String> = match serde_json::from_str::<Vec<String>>(&form.refs) {
        Ok(list) => list,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "refs must be a JSON array of name|source strings",
            )
                .into_response();
        }
    };
    if refs.len() > MAX_REFS {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("at most {MAX_REFS} entities per page"),
        )
            .into_response();
    }

    // Canonicalize every ref against the index (exact get_by_ref —
    // CWE-22: the page carries index names, never raw form text).
    let mut unknown: Vec<String> = Vec::new();
    let mut entries: Vec<PageEntry> = Vec::new();
    for raw in &refs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = match RuleRef::parse(trimmed) {
            Ok(r) => r,
            Err(_) => {
                unknown.push(trimmed.to_string());
                continue;
            }
        };
        let resolved: Vec<IndexedEntity> =
            match store::get_by_ref(state.pool(), ruleset, &parsed.name, &parsed.source).await {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::error!(%err, "encounter: index resolve failed");
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
            };
        match resolved.first() {
            Some(entity) => entries.push(PageEntry {
                name: entity.name.clone(),
                source: entity.source.clone(),
                entity_type: entity.entity_type.clone(),
            }),
            None => unknown.push(trimmed.to_string()),
        }
    }
    if !unknown.is_empty() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!(
                "unknown entity ref(s) in this ruleset: {} — pick from the index search",
                unknown.join(", ")
            ),
        )
            .into_response();
    }

    let now = match crate::auth::now_rfc3339() {
        Ok(n) => n,
        Err(err) => {
            tracing::error!(%err, "encounter: clock failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let Some((date, time)) = date_time_of(&now) else {
        tracing::error!("encounter: malformed timestamp");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let path = encounter_path(&date, &title);
    if validate_note_path(&path).is_err() {
        tracing::error!(path = %path, "encounter: generated path failed the jail");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }

    // Read the current page (merge base + preview), like journal/mirror.
    let base = match state.notes().client.read_page(&path).await {
        Ok(Some(snapshot)) => Some(snapshot.content),
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(%err, "notes stack unavailable");
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "The notes backend is not reachable — check the SilverBullet configuration \
                 (see the README's development section).",
            )
                .into_response();
        }
    };
    let new_content = build_encounter_page(
        &date,
        &time,
        &title,
        ruleset,
        &entries,
        &note,
        base.as_deref(),
    );
    let row = match notes::create_note_proposal(
        state.pool(),
        user.user_id,
        None,
        None,
        None,
        NoteProposalSource::Encounter,
        &path,
        base.as_deref(),
        &new_content,
    )
    .await
    {
        Ok(row) => row,
        Err(err) => {
            tracing::error!(%err, "encounter: proposal persist failed");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    note_card_response(NoteProposalView::from_row(&row), StatusCode::OK, None)
}

// --- Unit tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, source: &str, ty: &str) -> PageEntry {
        PageEntry {
            name: name.into(),
            source: source.into(),
            entity_type: ty.into(),
        }
    }

    #[test]
    fn encounter_paths_follow_the_mirror_slug_pattern() {
        assert_eq!(
            encounter_path("2026-12-15", "The Count House Heist"),
            "encounters/2026-12-15-the-count-house-heist.md"
        );
        assert_eq!(
            encounter_path("2026-12-15", "  "),
            "encounters/2026-12-15.md"
        );
        assert_eq!(
            encounter_path("2026-12-15", "Zülž!?"),
            "encounters/2026-12-15-z-l.md"
        );
        // The generated paths pass the single note-path jail.
        for (d, t) in [
            ("2026-12-15", "The Count House Heist"),
            ("2026-12-15", "  "),
            ("2026-12-15", &"a".repeat(300)),
        ] {
            assert!(validate_note_path(&encounter_path(d, t)).is_ok());
        }
    }

    #[test]
    fn page_composition_lists_names_sources_only() {
        let entries = vec![
            entry("Aether Hound", "TEST", "monster"),
            entry("Rope of Climbing", "TEST", "item"),
            entry("Zephyr Bolt", "TEST", "spell"),
        ];
        let page = build_encounter_page(
            "2026-12-15",
            "20:31",
            "the heist",
            Ruleset::V2014,
            &entries,
            "Scout the yard first.",
            None,
        );
        assert!(page.starts_with("# Encounter — the heist"));
        assert!(page.contains("### Monsters\n- Aether Hound (TEST)\n"));
        assert!(page.contains("### Items\n- Rope of Climbing (TEST)\n"));
        assert!(page.contains("### Other indexed entries\n- Zephyr Bolt (TEST)\n"));
        assert!(page.contains("Scout the yard first."));
        // No dice anywhere: no roll text, no statblock dumps.
        assert!(!page.contains("d8"));
        assert!(!page.contains("{@"));
    }

    #[test]
    fn page_append_merges_into_existing_content() {
        let entries = vec![entry("Aether Hound", "TEST", "monster")];
        let first = build_encounter_page(
            "2026-12-15",
            "20:31",
            "first",
            Ruleset::V2014,
            &entries,
            "",
            None,
        );
        let second = build_encounter_page(
            "2026-12-15",
            "22:01",
            "second",
            Ruleset::V2014,
            &entries,
            "again",
            Some(&first),
        );
        assert!(second.contains("# Encounter — first"));
        assert!(second.contains("## 22:01 — second"));
        assert!(second.contains("again"));
        let first_pos = second.find("### Monsters").unwrap_or_default();
        let second_pos = second.rfind("### Monsters").unwrap_or_default();
        assert!(first_pos < second_pos, "append keeps the old section first");
    }

    #[test]
    fn empty_page_is_an_honest_blank_prep_page() {
        let page = build_encounter_page(
            "2026-12-15",
            "20:31",
            "quiet day",
            Ruleset::V2024,
            &[],
            "",
            None,
        );
        assert!(page.contains("No entities picked for this section."));
        assert!(page.contains("- none"));
    }
}
