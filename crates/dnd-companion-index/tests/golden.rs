//! Golden tests for the rules index (spec §9): entity extraction from a
//! small trimmed synthetic 5etools-style fixture (never real/full data),
//! `{@…}` tag stripping, deep-link generation, FTS5 search, re-index
//! idempotency (content fingerprint), and the admin status data.
//!
//! `#![allow(unwrap/expect)]`: integration tests are test code.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::str::FromStr;

use dnd_companion_core::Ruleset;
use dnd_companion_index::provider::SourceProvider;
use dnd_companion_index::store;
use dnd_companion_index::{entity, reindex};
use serde_json::Value;
use sqlx::Row;

const FIXTURE_2014: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rules-2014");
const FIXTURE_2024: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/rules-2024");

fn fixture_providers() -> Vec<SourceProvider> {
    vec![
        SourceProvider::new(FIXTURE_2014, Ruleset::V2014, "test-2014").unwrap(),
        SourceProvider::new(FIXTURE_2024, Ruleset::V2024, "test-2024").unwrap(),
    ]
}

async fn test_pool() -> (sqlx::SqlitePool, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .unwrap()
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .unwrap();
    (pool, dir)
}

fn read_fixture(rel: &str) -> Value {
    let base = env!("CARGO_MANIFEST_DIR");
    let path = format!("{base}/tests/fixtures/{rel}");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

// --- Entity extraction -------------------------------------------------

#[test]
fn extracts_entities_per_top_level_key() {
    let doc = read_fixture("rules-2014/data/spells/spells-test.json");
    let mut out = Vec::new();
    let stats = entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    // 4 spells in the array, 2 rejected (missing source, pipe in name).
    assert_eq!(stats.entities, 2);
    assert_eq!(stats.skipped, 2);
    let names: Vec<&str> = out.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Zephyr Bolt", "Mender's Soothing Circle"]);
    assert!(out.iter().all(|e| e.entity_type == "spell"));
    assert!(out.iter().all(|e| e.ruleset == Ruleset::V2014));
}

#[test]
fn skips_unknown_top_level_keys_and_fluff_files() {
    let fluff = read_fixture("rules-2014/data/fluff-spells-test.json");
    let mut out = Vec::new();
    let stats = entity::extract_entities(&fluff, Ruleset::V2014, &mut out);
    assert_eq!(stats.entities, 0);
    assert!(out.is_empty());

    // `unknownFutureType` inside races.json is ignored too.
    let races = read_fixture("rules-2014/data/races.json");
    let mut out = Vec::new();
    entity::extract_entities(&races, Ruleset::V2014, &mut out);
    let types: Vec<&str> = out.iter().map(|e| e.entity_type).collect();
    assert_eq!(types, ["race", "subrace"]);
}

#[test]
fn duplicate_keys_resolve_to_the_richest_content() {
    // Extraction collects duplicates (5etools ships copies across
    // files, e.g. Foundry VTT migration stubs); resolve_duplicates keeps
    // the richest plain text, so a contentless stub never shadows the
    // canonical entry regardless of file order.
    let doc = read_fixture("rules-2014/data/spells/spells-test.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    assert_eq!(out.len(), 2);
    // A contentless stub of the same key, arriving second (as its own
    // document, e.g. a Foundry VTT migration stub file):
    let stub = serde_json::json!({
        "spell": [
            { "name": "Zephyr Bolt", "source": "TEST", "level": 2, "entries": [] }
        ]
    });
    entity::extract_entities(&stub, Ruleset::V2014, &mut out);
    assert_eq!(out.len(), 3);
    let mut dropped: i64 = 0;
    let resolved = entity::resolve_duplicates(out, &mut dropped);
    assert_eq!(dropped, 1);
    assert_eq!(resolved.len(), 2);
    let zephyr = resolved.iter().find(|e| e.name == "Zephyr Bolt").unwrap();
    assert!(
        zephyr.plain_text.contains("3d8 force damage"),
        "the rich copy must win"
    );

    // And a stub arriving FIRST still loses to the rich copy.
    let mut out = Vec::new();
    entity::extract_entities(&stub, Ruleset::V2014, &mut out);
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    let mut dropped: i64 = 0;
    let resolved = entity::resolve_duplicates(out, &mut dropped);
    assert_eq!(dropped, 1);
    let zephyr = resolved.iter().find(|e| e.name == "Zephyr Bolt").unwrap();
    assert!(zephyr.plain_text.contains("3d8 force damage"));
}

// --- Tag stripping in extracted plain text ------------------------------

#[test]
fn plain_text_strips_tags_to_display_text() {
    let doc = read_fixture("rules-2014/data/spells/spells-test.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    let zephyr = out.iter().find(|e| e.name == "Zephyr Bolt").unwrap();

    assert!(zephyr.plain_text.contains("Blinded-proof line"));
    assert!(zephyr.plain_text.contains("a DC 13 Dexterity saving throw"));
    assert!(zephyr.plain_text.contains("3d8 force damage"));
    assert!(zephyr.plain_text.contains("an aerial rudder attuned"));
    assert!(zephyr.plain_text.contains("At Higher Levels"));
    assert!(zephyr.plain_text.contains("4d8 damage when cast"));
    // The invariant: no raw tag markup survives into the stored text.
    assert!(!zephyr.plain_text.contains("{@"));
}

#[test]
fn plain_text_covers_monster_statblocks_and_special_tags() {
    let doc = read_fixture("rules-2014/data/bestiary/bestiary-test.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    let hound = out.iter().find(|e| e.name == "Aether Hound").unwrap();

    assert!(hound.plain_text.contains("Windborn Step"));
    assert!(hound.plain_text.contains("Melee Weapon Attack"));
    assert!(hound.plain_text.contains("+5 to hit"));
    assert!(
        hound
            .plain_text
            .contains("Hit: 8 (1d6 + 5) piercing damage.")
    );
    assert!(!hound.plain_text.contains("{@"));
}

// --- Deep-link generation ----------------------------------------------

#[test]
fn deep_links_match_the_5etools_hash_format() {
    let doc = read_fixture("rules-2014/data/spells/spells-test.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    let zephyr = out.iter().find(|e| e.name == "Zephyr Bolt").unwrap();
    assert_eq!(zephyr.page_ref, "spells.html");
    // lowercased parts, percent-encoded, joined with `_`:
    assert_eq!(zephyr.hash_path, "spells.html#zephyr%20bolt_test");

    let healer = out
        .iter()
        .find(|e| e.name == "Mender's Soothing Circle")
        .unwrap();
    assert_eq!(
        healer.hash_path,
        "spells.html#mender's%20soothing%20circle_test"
    );
}

#[test]
fn class_features_carry_their_five_part_hash() {
    let doc = read_fixture("rules-2014/data/class/class-test.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);

    let feature = out
        .iter()
        .find(|e| e.entity_type == "classFeature")
        .unwrap();
    assert_eq!(
        feature.hash_path,
        "classes.html#sky-song%20aria_stormcaller_test_1_test"
    );
    // Two features with the same name but different sources coexist.
    assert_eq!(
        out.iter()
            .filter(|e| e.entity_type == "classFeature")
            .count(),
        2
    );

    let sc_feature = out
        .iter()
        .find(|e| e.entity_type == "subclassFeature")
        .unwrap();
    assert_eq!(
        sc_feature.hash_path,
        "classes.html#squall%20shield_stormcaller_test_squall_test_3_test"
    );

    // The class itself links by name|source …
    let class = out.iter().find(|e| e.entity_type == "class").unwrap();
    assert_eq!(class.hash_path, "classes.html#stormcaller_test");
    // … and a subclass links to its parent class (documented decision:
    // the site's subclass hash embeds a compressed page state we do not
    // reproduce; the class page is the working deep link).
    let subclass = out.iter().find(|e| e.entity_type == "subclass").unwrap();
    assert_eq!(subclass.hash_path, "classes.html#stormcaller_test");
}

// --- Re-index: fingerprint, idempotency, rebuild -------------------------

#[tokio::test]
async fn reindex_is_idempotent_and_records_fingerprints() {
    let (pool, _dir) = test_pool().await;
    let providers = fixture_providers();

    let report = reindex(&pool, &providers, false).await.unwrap();
    assert_eq!(report.rulesets.len(), 2);
    for r in &report.rulesets {
        assert!(!r.unchanged, "first run must build: {r:?}");
        assert!(!r.fingerprint.is_empty());
    }
    let r2014 = report
        .rulesets
        .iter()
        .find(|r| r.ruleset == Ruleset::V2014)
        .unwrap();
    // spells(2) + monster(1) + class(1) + subclass(1) + classFeature(2)
    // + subclassFeature(1) + race(1) + subrace(1) + background(1) = 11
    assert_eq!(r2014.entity_count, 11);
    assert_eq!(r2014.skipped_entities, 2);

    // Second run: unchanged fingerprints → no-op.
    let report2 = reindex(&pool, &providers, false).await.unwrap();
    for r in &report2.rulesets {
        assert!(r.unchanged, "second run must be a no-op: {r:?}");
        assert_eq!(r.entity_count, 0);
    }

    // Status shows one ok run per ruleset with the fingerprint recorded.
    let status = store::status(&pool).await.unwrap();
    assert_eq!(status.len(), 2);
    for s in &status {
        let run = s.last_run.as_ref().unwrap();
        assert_eq!(run.status, "ok");
        assert!(!run.fingerprint.is_empty());
        assert!(run.finished_at.is_some());
    }

    // Search works over the rebuilt index, ruleset-filtered. "Zephyr"
    // legitimately matches two entities: the spell (name) and the
    // Stormcaller class whose text mentions it — bm25's name weighting
    // ranks the spell first.
    let hits = store::search(&pool, Ruleset::V2014, "zephyr", 5)
        .await
        .unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].name, "Zephyr Bolt");
    assert_eq!(hits[0].entity_type, "spell");
    assert_eq!(hits[0].hash_path, "spells.html#zephyr%20bolt_test");

    let hits_2024 = store::search(&pool, Ruleset::V2024, "lumen", 5)
        .await
        .unwrap();
    assert_eq!(hits_2024.len(), 1);
    assert_eq!(hits_2024[0].name, "Lumen Step");
    // … and the 2014 ruleset does not leak 2024 entities:
    let none = store::search(&pool, Ruleset::V2014, "lumen", 5)
        .await
        .unwrap();
    assert!(none.is_empty());
}

#[tokio::test]
async fn changing_a_source_file_changes_the_fingerprint_and_rebuilds() {
    let (pool, dir) = test_pool().await;
    // Copy the fixture tree so the test can mutate it.
    let root = dir.path().join("src");
    copy_dir(std::path::Path::new(FIXTURE_2014), &root).unwrap();
    let providers = vec![SourceProvider::new(&root, Ruleset::V2014, "test-2014").unwrap()];

    let first = reindex(&pool, &providers, false).await.unwrap();
    assert!(!first.rulesets[0].unchanged);
    assert_eq!(first.rulesets[0].entity_count, 11);

    // Add a new spell to the fixture copy → new fingerprint, rebuild.
    let spells_path = root.join("data/spells/spells-test.json");
    let mut doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&spells_path).unwrap()).unwrap();
    doc["spell"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "name": "Fresh Cantrip",
            "source": "TEST",
            "level": 0,
            "entries": ["A brand-new invented cantrip for the fingerprint test."]
        }));
    std::fs::write(&spells_path, serde_json::to_string(&doc).unwrap()).unwrap();

    let second = reindex(&pool, &providers, false).await.unwrap();
    assert!(!second.rulesets[0].unchanged);
    assert_eq!(second.rulesets[0].entity_count, 12);
    assert_ne!(
        first.rulesets[0].fingerprint,
        second.rulesets[0].fingerprint
    );

    // Unchanged again → no-op.
    let third = reindex(&pool, &providers, false).await.unwrap();
    assert!(third.rulesets[0].unchanged);

    // The new entity is searchable.
    let hits = store::search(&pool, Ruleset::V2014, "cantrip", 5)
        .await
        .unwrap();
    assert!(hits.iter().any(|h| h.name == "Fresh Cantrip"));
}

fn copy_dir(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

// --- Query API -----------------------------------------------------------

#[tokio::test]
async fn search_typed_filters_entity_types() {
    // The M6 typed query (pickers, encounter view): same FTS baseline,
    // narrowed to a whitelist of entity types (#60, spec §12).
    let (pool, _dir) = test_pool().await;
    reindex(&pool, &fixture_providers(), false).await.unwrap();

    // A query matching the fixture monster, narrowed to monsters.
    let monster_only = store::search_typed(&pool, Ruleset::V2014, &["monster"], "aether", 20)
        .await
        .unwrap();
    assert!(
        monster_only.iter().all(|h| h.entity_type == "monster"),
        "typed search must only return the requested types: {monster_only:?}"
    );
    assert!(!monster_only.is_empty(), "fixture monster must be findable");

    // The same query across spell+monster still returns the monster…
    let both = store::search_typed(&pool, Ruleset::V2014, &["spell", "monster"], "aether", 20)
        .await
        .unwrap();
    assert!(both.iter().any(|h| h.entity_type == "monster"));
    // …but narrowing it to spells excludes the monster (the filter is
    // the point of the typed query).
    let spells_only = store::search_typed(&pool, Ruleset::V2014, &["spell"], "aether", 20)
        .await
        .unwrap();
    assert!(
        spells_only.is_empty(),
        "the monster must not leak through the spell filter: {spells_only:?}"
    );
    // And a spell query through the spell filter does find the spell.
    let spell = store::search_typed(&pool, Ruleset::V2014, &["spell"], "zephyr", 20)
        .await
        .unwrap();
    assert!(spell.iter().all(|h| h.entity_type == "spell") && !spell.is_empty());

    // Ruleset scoping still applies (spec §4.3: a character is strictly
    // one ruleset; the pickers are ruleset-scoped).
    let wrong_ruleset = store::search_typed(&pool, Ruleset::V2024, &["monster"], "aether", 20)
        .await
        .unwrap();
    assert!(
        wrong_ruleset.is_empty(),
        "2014-only fixture must not leak into 2024: {wrong_ruleset:?}"
    );

    // Sanitized-away queries (FTS5 operators) return empty, not an error.
    let op_query = store::search_typed(&pool, Ruleset::V2014, &["spell"], "NOT NEAR", 20)
        .await
        .unwrap();
    assert!(op_query.is_empty());
}

#[tokio::test]
async fn search_typed_rejects_unknown_or_empty_types() {
    let (pool, _dir) = test_pool().await;
    reindex(&pool, &fixture_providers(), false).await.unwrap();

    // Unknown type: a loud error, never a silent empty result.
    let err = store::search_typed(&pool, Ruleset::V2014, &["drop table"], "x", 5).await;
    assert!(err.is_err());
    // Empty and over-long type lists are rejected too.
    assert!(
        store::search_typed(&pool, Ruleset::V2014, &[], "x", 5)
            .await
            .is_err()
    );
    let many: Vec<&str> = entity::known_entity_types();
    assert!(
        many.len() > 16,
        "the known-type list itself is fine, but a filter of >16 entries must be rejected"
    );
    // Build a >16 list of known types (validation happens after the
    // length check, so this fails on length first).
    let over: Vec<&str> = (0..17).map(|_| "spell").collect();
    assert!(
        store::search_typed(&pool, Ruleset::V2014, &over, "x", 5)
            .await
            .is_err()
    );
    // Sanity: every known type is accepted by the whitelist.
    for t in entity::known_entity_types() {
        let res = store::search_typed(&pool, Ruleset::V2014, &[t], "aether", 5).await;
        assert!(res.is_ok(), "known type {t} must be accepted");
    }
}

#[tokio::test]
async fn get_by_ref_resolves_the_ruleref_identity() {
    let (pool, _dir) = test_pool().await;
    let providers = fixture_providers();
    reindex(&pool, &providers, false).await.unwrap();

    let found = store::get_by_ref(&pool, Ruleset::V2014, "Zephyr Bolt", "TEST")
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].entity_type, "spell");
    assert!(found[0].plain_text.contains("3d8 force damage"));

    let missing = store::get_by_ref(&pool, Ruleset::V2014, "Nope", "TEST")
        .await
        .unwrap();
    assert!(missing.is_empty());
}

#[tokio::test]
async fn search_sanitizes_fts_syntax_safely() {
    // FTS5 operators and quotes in the user query must never reach the
    // MATCH expression as syntax (CWE-94): the sanitizer tokenizes to
    // alphanumeric runs and quotes each term.
    assert_eq!(
        store::sanitize_fts_query("fireball"),
        Some("\"fireball\"*".to_string())
    );
    assert_eq!(
        store::sanitize_fts_query("zephyr bolt"),
        Some("\"zephyr\"* \"bolt\"*".to_string())
    );
    assert_eq!(
        store::sanitize_fts_query("\"\"\" OR NEAR(a b)\""),
        Some("\"OR\"* \"NEAR\"*".to_string()),
        "single-character tokens are dropped"
    );
    assert_eq!(
        store::sanitize_fts_query("a-b:c"),
        None,
        "nothing survives once 1-char tokens are dropped"
    );
    assert_eq!(
        store::sanitize_fts_query("dc 17"),
        Some("\"dc\"* \"17\"*".to_string()),
        "2-char tokens are kept"
    );
    assert_eq!(store::sanitize_fts_query("|||"), None);
    assert_eq!(store::sanitize_fts_query(""), None);
    assert_eq!(
        store::sanitize_fts_query("a a a a a a a a a a a"),
        None,
        "a padded worst-case query of single letters sanitizes to no terms"
    );

    let (pool, _dir) = test_pool().await;
    reindex(&pool, &fixture_providers(), false).await.unwrap();
    // Hostile input queries return results or empty — never an error.
    for q in [
        "\"\"\" OR NEAR(a b) AND *",
        "NOT zephyr",
        "^fireball: -spell",
        "\u{0}",
        "a b c d e f g h i j k",
    ] {
        let _ = store::search(&pool, Ruleset::V2014, q, 5).await.unwrap();
    }
}

#[tokio::test]
async fn prefix_search_matches_partial_words() {
    let (pool, _dir) = test_pool().await;
    reindex(&pool, &fixture_providers(), false).await.unwrap();
    // "zeph" (prefix) finds "Zephyr Bolt" — the quick-search UX. The
    // class mentioning it matches too; the spell ranks first (name
    // weighting).
    let hits = store::search(&pool, Ruleset::V2014, "zeph", 5)
        .await
        .unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].name, "Zephyr Bolt");
    // Porter stemming: "steers" finds "steered" body text.
    let hits = store::search(&pool, Ruleset::V2014, "steer", 5)
        .await
        .unwrap();
    assert!(hits.iter().any(|h| h.name == "Zephyr Bolt"));
}

#[tokio::test]
async fn provider_validation_rejects_bad_configs() {
    assert!(SourceProvider::new("/x", Ruleset::V2014, "Bad Tag!").is_err());
    assert!(SourceProvider::new("/x", Ruleset::V2014, "").is_err());

    // Duplicate provider tags (ADR-007) are rejected before any I/O.
    let providers = vec![
        SourceProvider::new("/a", Ruleset::V2014, "dup").unwrap(),
        SourceProvider::new("/b", Ruleset::V2024, "dup").unwrap(),
    ];
    let (pool, _dir) = test_pool().await;
    assert!(reindex(&pool, &providers, false).await.is_err());
}

#[tokio::test]
async fn missing_provider_directory_is_a_reported_error() {
    let (pool, _dir) = test_pool().await;
    let providers =
        vec![SourceProvider::new("/nonexistent-provider-dir", Ruleset::V2014, "ghost").unwrap()];
    let err = reindex(&pool, &providers, false).await;
    assert!(err.is_err());
    // The index tables are untouched (transactional rebuild; nothing ran).
    let status = store::status(&pool).await.unwrap();
    assert!(status.is_empty());
}

// --- Self-review regression: malformed class features are rejected ------

#[test]
fn class_feature_without_level_is_rejected() {
    let doc = serde_json::json!({
        "classFeature": [
            { "name": "Broken Feature", "source": "TEST",
              "className": "Stormcaller", "classSource": "TEST" },
            { "name": "Good Feature", "source": "TEST",
              "className": "Stormcaller", "classSource": "TEST", "level": 2 }
        ]
    });
    let mut out = Vec::new();
    let stats = entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    // The level-less feature must not be indexed with a wrong deep link.
    assert_eq!(stats.entities, 1);
    assert_eq!(stats.skipped, 1);
    assert_eq!(out[0].name, "Good Feature");
    assert_eq!(
        out[0].hash_path,
        "classes.html#good%20feature_stormcaller_test_2_test"
    );
}

// --- Fix pass #38: nested pipe-bearing tags never leak raw markup -------

#[test]
fn nested_pipe_bearing_tags_survive_extraction_unmangled() {
    // Real-data shape (2014 Custom Background|PHB): the outer {@note}
    // contains {@book …|…} tags whose pipes must not split the note's
    // display segment. Pre-fix, the naive pipe split stored a garbled
    // "…on {@book Customizing a Background" and leaked raw markup.
    let doc = read_fixture("rules-2014/data/backgrounds.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    let bg = out.iter().find(|e| e.name == "Fixture Background").unwrap();
    assert!(bg.plain_text.contains(
        "See the section on Customizing a Background in the Player's Handbook for more information."
    ), "got: {}", bg.plain_text);
    assert!(!bg.plain_text.contains("{@"));
}

// --- Fix pass #39: entry-name headings are stripped, not stored raw -----

#[test]
fn tagged_entry_names_render_to_their_display_form() {
    // Real-data shape: 5e.tools action names carry {@recharge …}; the
    // heading must be stripped like the prose (review finding #39 —
    // pre-fix stored "Fire Breath {@recharge 5}" verbatim). The site's
    // stripped form is "(Recharge 5–6)" with an en dash.
    let doc = read_fixture("rules-2014/data/bestiary/bestiary-test.json");
    let mut out = Vec::new();
    entity::extract_entities(&doc, Ruleset::V2014, &mut out);
    let hound = out.iter().find(|e| e.name == "Aether Hound").unwrap();
    assert!(
        hound
            .plain_text
            .contains("Howling Gust (Recharge 5\u{2013}6)"),
        "got: {}",
        hound.plain_text
    );
    assert!(!hound.plain_text.contains("{@"));
}

// --- Fix pass #41: extraction-version salt + force ------------------------

#[tokio::test]
async fn fingerprint_is_salted_with_the_extraction_version_and_force_rebuilds() {
    let (pool, _dir) = test_pool().await;
    let providers = fixture_providers();

    let report = reindex(&pool, &providers, false).await.unwrap();
    assert!(report.rulesets.iter().all(|r| !r.unchanged));
    // Unchanged sources + unchanged extraction → no-op.
    let report = reindex(&pool, &providers, false).await.unwrap();
    assert!(report.rulesets.iter().all(|r| r.unchanged));

    // A DB built by an OLDER extraction version (different fingerprint
    // salt) must rebuild, not report unchanged: simulate by storing the
    // previous run's fingerprints as pre-salt values.
    sqlx::query("UPDATE index_runs SET fingerprint = 'pre-salt-fingerprint'")
        .execute(&pool)
        .await
        .unwrap();
    let report = reindex(&pool, &providers, false).await.unwrap();
    assert!(report.rulesets.iter().all(|r| !r.unchanged));
    assert!(report.rulesets.iter().all(|r| r.entity_count > 0));

    // Back to no-op, then --force rebuilds despite the matching fingerprint.
    let report = reindex(&pool, &providers, false).await.unwrap();
    assert!(report.rulesets.iter().all(|r| r.unchanged));
    let forced = reindex(&pool, &providers, true).await.unwrap();
    assert!(forced.rulesets.iter().all(|r| !r.unchanged));
    assert!(forced.rulesets.iter().all(|r| r.entity_count > 0));
    // …and the forced run's rows carry the fresh fingerprint, so the
    // next normal run is a no-op again.
    let report = reindex(&pool, &providers, false).await.unwrap();
    assert!(report.rulesets.iter().all(|r| r.unchanged));
}

// --- Fix pass #42: removing a provider purges its ruleset rows ---------

#[tokio::test]
async fn removing_a_provider_purges_its_ruleset_rows() {
    let (pool, _dir) = test_pool().await;
    let both = fixture_providers();
    reindex(&pool, &both, false).await.unwrap();
    assert!(
        !store::search(&pool, Ruleset::V2024, "lumen", 5)
            .await
            .unwrap()
            .is_empty()
    );

    // Remove the 2024 provider → the next re-index must purge its rows
    // (ADR-007), even though the remaining ruleset's fingerprint is
    // unchanged.
    let only_2014: Vec<_> = both
        .iter()
        .filter(|p| p.ruleset == Ruleset::V2014)
        .cloned()
        .collect();
    let report = reindex(&pool, &only_2014, false).await.unwrap();
    assert_eq!(report.purged, vec![Ruleset::V2024]);
    assert!(
        report.rulesets.iter().all(|r| r.unchanged),
        "the 2014 provider is untouched"
    );
    assert!(
        store::search(&pool, Ruleset::V2024, "lumen", 5)
            .await
            .unwrap()
            .is_empty()
    );
    let count: i64 = sqlx::query("SELECT COUNT(*) AS n FROM rules_entities WHERE ruleset = '2024'")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(count, 0);

    // The purge is recorded as the ruleset's latest run (0 entities);
    // re-adding the provider rebuilds (any real fingerprint differs
    // from the empty purge marker).
    let runs: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM index_runs WHERE ruleset = '2024' AND entity_count = 0 AND fingerprint = ''",
    )
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("n");
    assert_eq!(runs, 1);
    let report = reindex(&pool, &both, false).await.unwrap();
    assert!(
        !report
            .rulesets
            .iter()
            .find(|r| r.ruleset == Ruleset::V2024)
            .unwrap()
            .unchanged
    );
    assert!(
        !store::search(&pool, Ruleset::V2024, "lumen", 5)
            .await
            .unwrap()
            .is_empty()
    );
}

// --- Fix pass #44: failed rebuilds roll back and stay visible -----------

#[tokio::test]
async fn failed_rebuild_rolls_back_and_records_failed_runs() {
    let (pool, _dir) = test_pool().await;
    let providers = fixture_providers();
    let first = reindex(&pool, &providers, false).await.unwrap();
    let indexed: i64 = first.rulesets.iter().map(|r| r.entity_count).sum();
    assert!(indexed > 0);

    // Break the store mid-flight: with the FTS shadow table gone, the
    // write phase of a forced rebuild fails for every ruleset.
    sqlx::query("DROP TABLE rules_entities_fts")
        .execute(&pool)
        .await
        .unwrap();
    let err = reindex(&pool, &providers, true).await;
    assert!(err.is_err(), "the rebuild must fail, not silently pass");

    // The write transaction rolled back: the previous index is intact.
    let surviving: i64 = sqlx::query("SELECT COUNT(*) AS n FROM rules_entities")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(surviving, indexed);

    // Each attempted ruleset has a persisted `failed` run row (written
    // outside the rolled-back transaction) so the admin view can show it.
    let failed: i64 = sqlx::query("SELECT COUNT(*) AS n FROM index_runs WHERE status = 'failed'")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(failed, providers.len() as i64);
    let unfinished: i64 = sqlx::query(
        "SELECT COUNT(*) AS n FROM index_runs WHERE status = 'failed' AND finished_at IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("n");
    assert_eq!(unfinished, 0, "failed runs carry a finished_at timestamp");

    // The run history keeps both the failed rebuild and the last success,
    // so the admin view can show what happened.
    let ok: i64 = sqlx::query("SELECT COUNT(*) AS n FROM index_runs WHERE status = 'ok'")
        .fetch_one(&pool)
        .await
        .unwrap()
        .get("n");
    assert_eq!(ok, providers.len() as i64, "the first build's runs remain");
}

#[tokio::test]
async fn status_lists_rulesets_with_runs_but_no_entities() {
    let (pool, _dir) = test_pool().await;
    let providers = fixture_providers();
    reindex(&pool, &providers, false).await.unwrap();

    // A ruleset whose rows were purged (or whose build produced zero
    // entities) has no rules_entities rows; its run history is the only
    // record. status() must still surface it with an empty breakdown.
    sqlx::query("DELETE FROM rules_entities WHERE ruleset = '2024'")
        .execute(&pool)
        .await
        .unwrap();

    let statuses = store::status(&pool).await.unwrap();
    let s2024 = statuses
        .iter()
        .find(|s| s.ruleset == Ruleset::V2024)
        .expect("2024 must stay visible after its rows are gone");
    assert_eq!(s2024.entity_count, 0);
    assert!(s2024.by_type.is_empty());
    assert!(
        s2024.last_run.as_ref().is_some_and(|r| r.status == "ok"),
        "the last successful run is still reported"
    );

    let s2014 = statuses
        .iter()
        .find(|s| s.ruleset == Ruleset::V2014)
        .expect("2014 stays visible with its entities");
    assert!(s2014.entity_count > 0);
    assert!(!s2014.by_type.is_empty());
}

// --- M6: homebrew drop-folder ingestion through the provider seam ---------
//
// Spec §12 / ADR-007: a homebrew folder ingests by adding it to the
// configured provider list — zero ingestion-code changes. The drop-folder
// layout (JSON directly in the folder, no `data/` subdir) goes through
// the same strict parsing and size caps as the 5e.tools clones
// (CWE-94), and removing the provider from the list purges its entities
// on the next re-index (the rebuild re-ingests only the configured
// providers; re-adding rebuilds).

#[tokio::test]
async fn homebrew_drop_folder_ingests_and_purges_with_config_alone() {
    let (pool, _dir) = test_pool().await;

    // A homebrew drop folder: flat layout (no data/), one JSON file with
    // a homebrew monster (5etools-format, untrusted input — the same
    // strict entity extraction applies).
    let homebrew = tempfile::tempdir().unwrap();
    let monster_json = serde_json::json!({
        "monster": [{
            "name": "Lantern Wisp",
            "source": "HOMEBREW",
            "size": "T",
            "type": "undead",
            "ac": 11,
            "hp": {"average": 9, "formula": "2d8"},
            "speed": {"fly": 30},
            "trait": [{
                "name": "Illumination",
                "entries": ["The wisp sheds bright light in a 10-foot radius."]
            }]
        }]
    });
    std::fs::write(
        homebrew.path().join("lantern-wisp.json"),
        serde_json::to_string(&monster_json).unwrap(),
    )
    .unwrap();

    let homebrew_provider =
        SourceProvider::new(homebrew.path(), Ruleset::V2014, "homebrew-test").unwrap();
    let mut providers = fixture_providers();
    providers.push(homebrew_provider);

    // 1. Ingest: the homebrew entity is queryable and source-tagged.
    reindex(&pool, &providers, false).await.unwrap();
    let found = store::get_by_ref(&pool, Ruleset::V2014, "Lantern Wisp", "HOMEBREW")
        .await
        .unwrap();
    assert_eq!(found.len(), 1, "homebrew entity must be indexed");
    assert_eq!(found[0].entity_type, "monster");
    let hit = store::search(&pool, Ruleset::V2014, "lantern wisp", 5)
        .await
        .unwrap();
    assert!(hit.iter().any(|h| h.source == "HOMEBREW"));
    // The canonical fixture entity of the same ruleset survives.
    let canonical = store::get_by_ref(&pool, Ruleset::V2014, "Aether Hound", "TEST")
        .await
        .unwrap();
    assert_eq!(canonical.len(), 1);

    // 2. Idempotency still holds with the extra provider configured.
    let again = reindex(&pool, &providers, false).await.unwrap();
    assert!(
        again.rulesets.iter().all(|r| r.unchanged),
        "unchanged providers incl. homebrew must be a no-op: {again:?}"
    );

    // 3. Remove the homebrew provider from the list → the next re-index
    //    purges its entities (the rebuild re-ingests only configured
    //    providers of the ruleset).
    let mut without_homebrew = fixture_providers();
    let report = reindex(&pool, &without_homebrew, false).await.unwrap();
    assert!(!report.rulesets.iter().all(|r| r.unchanged));
    let gone = store::get_by_ref(&pool, Ruleset::V2014, "Lantern Wisp", "HOMEBREW")
        .await
        .unwrap();
    assert!(
        gone.is_empty(),
        "removed provider's entities must be purged"
    );
    // The canonical entity survives the purge.
    let canonical_still = store::get_by_ref(&pool, Ruleset::V2014, "Aether Hound", "TEST")
        .await
        .unwrap();
    assert_eq!(canonical_still.len(), 1);

    // 4. Re-add the provider → the entity rebuilds.
    without_homebrew
        .push(SourceProvider::new(homebrew.path(), Ruleset::V2014, "homebrew-test").unwrap());
    reindex(&pool, &without_homebrew, false).await.unwrap();
    let back = store::get_by_ref(&pool, Ruleset::V2014, "Lantern Wisp", "HOMEBREW")
        .await
        .unwrap();
    assert_eq!(back.len(), 1, "a re-added provider rebuilds");
}

#[tokio::test]
async fn homebrew_json_is_untrusted_input() {
    // CWE-94 discipline through the provider path: malformed files are
    // skipped with a warning (not a crash), hostile entities are dropped
    // by the same strict validation as core ingestion, and nothing from
    // the folder ever reaches anything but the index tables.
    let (pool, _dir) = test_pool().await;
    let homebrew = tempfile::tempdir().unwrap();
    std::fs::write(homebrew.path().join("not-json.json"), "{not json").unwrap();
    std::fs::write(
        homebrew.path().join("hostile.json"),
        serde_json::json!({
            "monster": [
                {"name": "Evil<script>alert(1)</script>", "source": "HOMEBREW"},
                {"name": "Duplicate|Pipe", "source": "HOMEBREW"},
                {"name": "Good Homebrew Beast", "source": "HOMEBREW",
                 "trait": [{"name": "Harmless", "entries": ["A plain trait."]}]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let providers = vec![
        SourceProvider::new(FIXTURE_2014, Ruleset::V2014, "test-2014").unwrap(),
        SourceProvider::new(homebrew.path(), Ruleset::V2014, "homebrew-test").unwrap(),
    ];
    let report = reindex(&pool, &providers, false).await.unwrap();
    let r2014 = report
        .rulesets
        .iter()
        .find(|r| r.ruleset == Ruleset::V2014)
        .unwrap();
    assert!(
        r2014.skipped_entities >= 2,
        "the hostile entities must be skipped by strict validation: {report:?}"
    );
    let good = store::get_by_ref(&pool, Ruleset::V2014, "Good Homebrew Beast", "HOMEBREW")
        .await
        .unwrap();
    assert_eq!(good.len(), 1, "the one valid entity indexes normally");
    let evil = store::search(&pool, Ruleset::V2014, "alert script", 10)
        .await
        .unwrap();
    assert!(
        evil.is_empty(),
        "no markup entity may be queryable: {evil:?}"
    );
}
