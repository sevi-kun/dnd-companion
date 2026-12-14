//! Import and export of character sheets (spec §4.4, §8).
//!
//! - **Export** is the canonical JSON serialization of the typed `Sheet`
//!   model (pretty-printed, deterministic key order), plus a markdown
//!   rendering for archiving in SilverBullet.
//! - **Import is untrusted input** (CWE-94): size-capped, parsed strictly,
//!   unknown fields are quarantined (removed from the applied document and
//!   reported as warnings — never executed, never rendered as HTML), every
//!   field is range/charset-validated, and the result is re-serialized
//!   canonically. Because export bytes are produced by the same canonical
//!   serializer, **export → import → export is byte-identical**.
//! - The preview diff (`diff_json`) compares an imported document against
//!   the current sheet field by field.

use serde_json::Value;
use thiserror::Error;

use crate::derive::Derived;
use crate::sheet::{Ability, SCHEMA_VERSION, Sheet};

/// Maximum accepted import size (CWE-400). The HTTP layer enforces the same
/// cap on the request body before this is called.
pub const MAX_IMPORT_BYTES: usize = 1024 * 1024;

/// Why an import was rejected.
#[derive(Debug, Error)]
pub enum ImportError {
    #[error("import exceeds the {MAX_IMPORT_BYTES}-byte size limit")]
    TooLarge,
    #[error("not valid JSON: {0}")]
    Malformed(String),
    #[error("schema check failed: {0}")]
    Schema(String),
}

/// A successful import: the validated sheet, the warnings (quarantined
/// unknown fields), and the canonical export bytes of the imported sheet.
#[derive(Debug)]
pub struct ImportOutcome {
    pub sheet: Sheet,
    pub warnings: Vec<String>,
    pub canonical: Vec<u8>,
}

/// Canonical serialization of a sheet (deterministic: struct field order +
/// sorted map keys; pretty-printed for human-readable exports).
pub fn canonical_json(sheet: &Sheet) -> Result<Vec<u8>, ImportError> {
    serde_json::to_vec_pretty(sheet).map_err(|e| ImportError::Schema(e.to_string()))
}

/// The export document for a sheet: canonical JSON bytes.
pub fn export_json(sheet: &Sheet) -> Vec<u8> {
    // A validated sheet always serializes; on the impossible error path we
    // return an empty document rather than panicking (no unwrap outside tests).
    canonical_json(sheet).unwrap_or_else(|_| b"{}".to_vec())
}

// --- Unknown-field quarantine ------------------------------------------------

/// Which object type a JSON object at a path is expected to be.
#[derive(Clone, Copy)]
enum ObjSpec {
    Sheet,
    Abilities,
    AbilityScore,
    ClassEntry,
    AttackRow,
    InventoryItem,
    Currency,
    HitPoints,
    DeathSaves,
}

impl ObjSpec {
    fn allowed_keys(self) -> &'static [&'static str] {
        match self {
            ObjSpec::Sheet => &[
                "schemaVersion",
                "ruleset",
                "name",
                "abilities",
                "species",
                "background",
                "classes",
                "skills",
                "spells",
                "features",
                "attacks",
                "inventory",
                "currency",
                "hit_points",
                "speed",
                "inspiration",
                "death_saves",
                "overrides",
                "notes",
            ],
            ObjSpec::Abilities => &["str", "dex", "con", "int", "wis", "cha"],
            ObjSpec::AbilityScore => &["score"],
            ObjSpec::ClassEntry => &["ref", "level", "subclass"],
            // Mirrors the AttackRow struct exactly (bonus overrides live in
            // `overrides["attacks.<i>.bonus"]`, not on the row — review #32).
            ObjSpec::AttackRow => &["name", "ability", "proficient", "damage"],
            ObjSpec::InventoryItem => &["ref", "qty", "notes", "weight_lb"],
            ObjSpec::Currency => &["cp", "sp", "ep", "gp", "pp"],
            ObjSpec::HitPoints => &["max", "current", "temporary"],
            ObjSpec::DeathSaves => &["successes", "failures"],
        }
    }
}

/// Recursively removes unknown object fields, returning the quarantined
/// dotted paths (for warnings). Maps whose keys are open by design
/// (`skills`, `overrides`) are passed through; their contents are validated
/// by typed deserialization / the override grammar afterwards.
fn quarantine_unknown(value: &mut Value, path: &str, spec: ObjSpec, out: &mut Vec<String>) {
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    let allowed = spec.allowed_keys();
    let unknown: Vec<String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .cloned()
        .collect();
    for key in unknown {
        let child_path = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        obj.remove(&key);
        out.push(child_path);
    }
    // Recurse into known children with their specs.
    for (key, child) in obj.iter_mut() {
        let child_path = if path.is_empty() {
            key.clone()
        } else {
            format!("{path}.{key}")
        };
        match (spec, key.as_str()) {
            (ObjSpec::Sheet, "abilities") => {
                quarantine_unknown(child, &child_path, ObjSpec::Abilities, out)
            }
            (ObjSpec::Abilities, _) => {
                quarantine_unknown(child, &child_path, ObjSpec::AbilityScore, out)
            }
            (ObjSpec::Sheet, "classes") => {
                quarantine_list(child, &child_path, ObjSpec::ClassEntry, out)
            }
            (ObjSpec::Sheet, "attacks") => {
                quarantine_list(child, &child_path, ObjSpec::AttackRow, out)
            }
            (ObjSpec::Sheet, "inventory") => {
                quarantine_list(child, &child_path, ObjSpec::InventoryItem, out)
            }
            (ObjSpec::Sheet, "currency") => {
                quarantine_unknown(child, &child_path, ObjSpec::Currency, out)
            }
            (ObjSpec::Sheet, "hit_points") => {
                quarantine_unknown(child, &child_path, ObjSpec::HitPoints, out)
            }
            (ObjSpec::Sheet, "death_saves") => {
                quarantine_unknown(child, &child_path, ObjSpec::DeathSaves, out)
            }
            _ => {} // strings, refs, arrays of refs, open maps: leaf for this walk
        }
    }
}

fn quarantine_list(value: &mut Value, path: &str, item: ObjSpec, out: &mut Vec<String>) {
    if let Some(arr) = value.as_array_mut() {
        for (i, el) in arr.iter_mut().enumerate() {
            quarantine_unknown(el, &format!("{path}[{i}]"), item, out);
        }
    }
}

/// Validates an untrusted import document. On success returns the sheet,
/// quarantine warnings, and the canonical bytes (what export would emit).
pub fn validate_import(bytes: &[u8]) -> Result<ImportOutcome, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge);
    }
    let mut root: Value =
        serde_json::from_slice(bytes).map_err(|e| ImportError::Malformed(e.to_string()))?;
    let mut quarantined = Vec::new();
    quarantine_unknown(&mut root, "", ObjSpec::Sheet, &mut quarantined);
    let sheet: Sheet =
        serde_json::from_value(root).map_err(|e| ImportError::Schema(e.to_string()))?;
    if sheet.schema_version != SCHEMA_VERSION {
        return Err(ImportError::Schema(format!(
            "schemaVersion {} is not supported (this build reads {SCHEMA_VERSION})",
            sheet.schema_version
        )));
    }
    sheet
        .validate()
        .map_err(|e| ImportError::Schema(e.to_string()))?;
    let warnings = quarantined
        .iter()
        .map(|p| format!("unknown field '{p}' quarantined (not applied)"))
        .collect();
    let canonical = canonical_json(&sheet)?;
    Ok(ImportOutcome {
        sheet,
        warnings,
        canonical,
    })
}

// --- Preview diff -------------------------------------------------------------

/// One changed field in a preview diff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

const DIFF_TEXT_CAP: usize = 200;

fn render_leaf(v: &Value) -> String {
    let s = match v {
        Value::String(s) => format!("\"{s}\""),
        other => other.to_string(),
    };
    let mut s = s.chars().take(DIFF_TEXT_CAP).collect::<String>();
    if s.chars().count() == DIFF_TEXT_CAP {
        s.push('…');
    }
    s
}

/// Recursive structural diff of two JSON documents (old = current sheet or
/// empty, new = imported sheet). Only differing leaves are reported.
pub fn diff_json(old: &Value, new: &Value) -> Vec<DiffEntry> {
    let mut out = Vec::new();
    diff_rec(old, new, "", &mut out);
    out
}

fn diff_rec(old: &Value, new: &Value, path: &str, out: &mut Vec<DiffEntry>) {
    if old == new {
        return;
    }
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for key in keys {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                let av = a.get(key).cloned().unwrap_or(Value::Null);
                let bv = b.get(key).cloned().unwrap_or(Value::Null);
                if av.is_null() && !a.contains_key(key) {
                    out.push(DiffEntry {
                        path: child_path,
                        old: None,
                        new: Some(render_leaf(&bv)),
                    });
                } else if bv.is_null() && !b.contains_key(key) {
                    out.push(DiffEntry {
                        path: child_path,
                        old: Some(render_leaf(&av)),
                        new: None,
                    });
                } else {
                    diff_rec(&av, &bv, &child_path, out);
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => {
            let common = a.len().min(b.len());
            for i in 0..common {
                diff_rec(&a[i], &b[i], &format!("{path}[{i}]"), out);
            }
            for (i, v) in a.iter().enumerate().skip(common) {
                out.push(DiffEntry {
                    path: format!("{path}[{i}]"),
                    old: Some(render_leaf(v)),
                    new: None,
                });
            }
            for (i, v) in b.iter().enumerate().skip(common) {
                out.push(DiffEntry {
                    path: format!("{path}[{i}]"),
                    old: None,
                    new: Some(render_leaf(v)),
                });
            }
        }
        _ => {
            out.push(DiffEntry {
                path: path.to_string(),
                old: Some(render_leaf(old)),
                new: Some(render_leaf(new)),
            });
        }
    }
}

/// The sheet as `serde_json::Value` (for diffing against imports).
pub fn sheet_value(sheet: &Sheet) -> Value {
    serde_json::to_value(sheet).unwrap_or(Value::Null)
}

// --- Markdown rendering ---------------------------------------------------------

fn fmt_mod(m: i32) -> String {
    if m >= 0 {
        format!("+{m}")
    } else {
        format!("{m}")
    }
}

/// HTML-escapes `&`, `<`, `>` so archived markdown cannot carry raw HTML into
/// SilverBullet (the .md export is for archiving in the shared space — the
/// sheet content may come from an untrusted import; review finding #33).
fn md_escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Table-cell rendering: HTML-escape, escape pipes for markdown tables,
/// flatten newlines.
fn md_escape(s: &str) -> String {
    md_escape_html(s).replace('|', "\\|").replace('\n', " ")
}

/// Human-readable markdown rendering of a sheet (spec §4.4: for archiving
/// in SilverBullet). Plain text only — never HTML.
pub fn render_markdown(sheet: &Sheet, derived: &Derived) -> String {
    let mut md = String::new();
    md.push_str(&format!("# {}\n\n", md_escape(&sheet.name)));
    md.push_str(&format!(
        "- Ruleset: **{}**\n- Level: {} · Proficiency bonus: {}\n",
        sheet.ruleset.as_str(),
        derived.total_level,
        fmt_mod(derived.proficiency_bonus)
    ));
    if let Some(sp) = &sheet.species {
        md.push_str(&format!("- Species: {}\n", sp.to_key()));
    }
    if let Some(bg) = &sheet.background {
        md.push_str(&format!("- Background: {}\n", bg.to_key()));
    }
    if !sheet.classes.is_empty() {
        let classes: Vec<String> = sheet
            .classes
            .iter()
            .map(|c| {
                let sub = c
                    .subclass
                    .as_ref()
                    .map(|s| format!(" ({})", s.to_key()))
                    .unwrap_or_default();
                format!("{} {} {}{}", c.class.to_key(), c.level, "", sub)
                    .replace("  ", " ")
                    .trim()
                    .to_string()
            })
            .collect();
        md.push_str(&format!("- Classes: {}\n", classes.join(", ")));
    }
    md.push_str("\n## Abilities\n\n");
    md.push_str("| Ability | Score | Modifier |\n|---|---|---|\n");
    for ability in Ability::ALL {
        let i = ability.index();
        md.push_str(&format!(
            "| {} | {} | {} |\n",
            ability.as_str(),
            derived.ability_scores[i],
            fmt_mod(derived.ability_mods[i])
        ));
    }
    md.push_str(&format!(
        "\n## Combat & vitals\n\n- Armor class: {} (computed default {} )\n- Initiative: {}\n",
        sheet
            .overrides
            .get("armor_class")
            .map(render_leaf)
            .unwrap_or_else(|| derived.armor_class.to_string()),
        derived.armor_class,
        fmt_mod(derived.initiative)
    ));
    md.push_str(&format!(
        "- Speed: {}\n- HP: {}/{}{}\n",
        sheet
            .speed
            .map(|s| s.to_string())
            .unwrap_or_else(|| "—".into()),
        sheet.hit_points.current,
        sheet.hit_points.max,
        if sheet.hit_points.temporary > 0 {
            format!(" (+{} temp)", sheet.hit_points.temporary)
        } else {
            String::new()
        }
    ));
    if let (Some(dc), Some(atk)) = (derived.spell_save_dc, derived.spell_attack_bonus) {
        md.push_str(&format!(
            "- Spell save DC: {dc} · Spell attack bonus: {}\n",
            fmt_mod(atk)
        ));
    }
    if derived.spell_slots.iter().any(|s| *s > 0) {
        md.push_str("- Spell slots: ");
        for (i, s) in derived.spell_slots.iter().enumerate() {
            if *s > 0 {
                md.push_str(&format!("{}×{}; ", s, ordinal(i + 1)));
            }
        }
        md.push('\n');
    }
    md.push_str(&format!(
        "- Carrying capacity: {} lb{}\n",
        derived.carrying_capacity,
        derived
            .total_load
            .map(|l| format!(" (carrying {l} lb)"))
            .unwrap_or_default()
    ));
    if let Some(e) = derived.encumbrance {
        md.push_str(&format!(
            "- Encumbrance variant: encumbered above {} lb, heavily above {} lb\n",
            e.lightly, e.heavily
        ));
    }
    if let Some(l) = derived.lift_drag {
        md.push_str(&format!("- Lift/drag up to {l} lb\n"));
    }
    if !sheet.skills.is_empty() {
        md.push_str("\n## Skills\n\n");
        for (skill, prof) in &sheet.skills {
            md.push_str(&format!(
                "- {} ({}): {}\n",
                skill.as_str(),
                fmt_mod(derived.skill_mods[skill]),
                prof.as_str()
            ));
        }
    }
    if !sheet.attacks.is_empty() {
        md.push_str("\n## Attacks\n\n| Attack | Bonus | Damage |\n|---|---|---|\n");
        for (i, row) in sheet.attacks.iter().enumerate() {
            let bonus = sheet
                .overrides
                .get(&format!("attacks.{i}.bonus"))
                .and_then(|v| v.as_i64())
                .map(|v| v as i32)
                .unwrap_or_else(|| derived.attack_bonuses.get(i).copied().unwrap_or(0));
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                md_escape(&row.name),
                fmt_mod(bonus),
                md_escape(&row.damage)
            ));
        }
    }
    if !sheet.spells.is_empty() {
        md.push_str("\n## Spells\n\n");
        for sp in &sheet.spells {
            md.push_str(&format!("- {}\n", sp.to_key()));
        }
    }
    if !sheet.features.is_empty() {
        md.push_str("\n## Features\n\n");
        for f in &sheet.features {
            md.push_str(&format!("- {}\n", f.to_key()));
        }
    }
    if !sheet.inventory.is_empty() {
        md.push_str("\n## Inventory\n\n| Item | Qty | Notes |\n|---|---|---|\n");
        for item in &sheet.inventory {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                item.item.to_key(),
                item.qty,
                md_escape(&item.notes)
            ));
        }
    }
    let c = &sheet.currency;
    md.push_str(&format!(
        "\n## Purse\n\n{} cp · {} sp · {} ep · {} gp · {} pp\n",
        c.cp, c.sp, c.ep, c.gp, c.pp
    ));
    if !sheet.notes.is_empty() {
        // HTML-escaped, newlines preserved (markdown paragraphs).
        md.push_str(&format!("\n## Notes\n\n{}\n", md_escape_html(&sheet.notes)));
    }
    md
}

fn ordinal(n: usize) -> String {
    let suffix = match n {
        1 => "st",
        2 => "nd",
        3 => "rd",
        _ => "th",
    };
    format!("{n}{suffix}-level")
}

/// A compact plain-text block of the sheet for LLM context later (M4);
/// defined now so the shape is stable. Not used by the UI yet.
#[allow(dead_code)]
pub fn compact_block(sheet: &Sheet, derived: &Derived) -> String {
    let classes: Vec<String> = sheet
        .classes
        .iter()
        .map(|c| format!("{} {}", c.class.to_key(), c.level))
        .collect();
    format!(
        "{} ({}), level {} {}: STR {} DEX {} CON {} INT {} WIS {} CHA {}, PB {}, AC {}, HP {}/{}, DC {}",
        sheet.name,
        sheet.ruleset.as_str(),
        derived.total_level,
        classes.join("/"),
        derived.ability_scores[0],
        derived.ability_scores[1],
        derived.ability_scores[2],
        derived.ability_scores[3],
        derived.ability_scores[4],
        derived.ability_scores[5],
        derived.proficiency_bonus,
        derived.armor_class,
        sheet.hit_points.current,
        sheet.hit_points.max,
        derived
            .spell_save_dc
            .map(|d| d.to_string())
            .unwrap_or_else(|| "—".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derive::derive;
    use crate::ruleref::RuleRef;
    use crate::ruleset::Ruleset;
    use crate::sheet::{Abilities, AbilityScore, ClassEntry};

    fn sample_sheet() -> Sheet {
        let mut s = Sheet::empty(Ruleset::V2024, "Aria the Bold");
        s.abilities = Abilities {
            str: AbilityScore { score: 10 },
            dex: AbilityScore { score: 14 },
            con: AbilityScore { score: 12 },
            int: AbilityScore { score: 16 },
            wis: AbilityScore { score: 10 },
            cha: AbilityScore { score: 8 },
        };
        s.species = Some(RuleRef::parse("elf|phb").unwrap());
        s.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 3,
            subclass: Some(RuleRef::parse("evocation|phb").unwrap()),
        });
        s.spells.push(RuleRef::parse("fireball|phb").unwrap());
        s.overrides.insert("armor_class".into(), Value::from(13));
        s
    }

    #[test]
    fn export_import_round_trip_is_byte_identical() {
        let sheet = sample_sheet();
        let export = export_json(&sheet);
        let outcome = validate_import(&export).unwrap();
        assert!(outcome.warnings.is_empty());
        assert_eq!(outcome.sheet, sheet);
        let reexport = export_json(&outcome.sheet);
        assert_eq!(
            export, reexport,
            "export → import → export must be byte-identical"
        );
    }

    #[test]
    fn round_trip_drops_quarantined_fields_byte_identically() {
        let sheet = sample_sheet();
        let mut text = String::from_utf8(export_json(&sheet)).unwrap();
        // inject an unknown field with a huge (beyond-u64) number literal
        assert!(text.ends_with('}'));
        text.insert_str(
            text.len() - 1,
            ",\n  \"future_field\": 99999999999999999999999",
        );
        let outcome = validate_import(text.as_bytes()).unwrap();
        assert_eq!(outcome.warnings.len(), 1);
        assert!(outcome.warnings[0].contains("future_field"));
        // the quarantined field is dropped from the applied sheet, so the
        // re-export equals the original export byte for byte
        assert_eq!(outcome.sheet, sheet);
        assert_eq!(export_json(&outcome.sheet), export_json(&sheet));
    }

    #[test]
    fn import_rejects_oversized() {
        let big = vec![b' '; MAX_IMPORT_BYTES + 1];
        assert!(matches!(validate_import(&big), Err(ImportError::TooLarge)));
    }

    #[test]
    fn import_rejects_malformed_json() {
        assert!(matches!(
            validate_import(b"{not json"),
            Err(ImportError::Malformed(_))
        ));
        assert!(matches!(
            validate_import(b"[1,2,3]"),
            Err(ImportError::Schema(_))
        ));
    }

    #[test]
    fn import_rejects_wrong_schema_version_and_bad_values() {
        let sheet = sample_sheet();
        let mut v = sheet_value(&sheet);
        v.as_object_mut()
            .unwrap()
            .insert("schemaVersion".into(), Value::from(2));
        let bytes = serde_json::to_vec_pretty(&v).unwrap();
        assert!(matches!(
            validate_import(&bytes),
            Err(ImportError::Schema(_))
        ));

        let mut v = sheet_value(&sheet);
        v.as_object_mut()
            .unwrap()
            .insert("ruleset".into(), Value::from("2015"));
        let bytes = serde_json::to_vec_pretty(&v).unwrap();
        assert!(validate_import(&bytes).is_err());

        let mut v = sheet_value(&sheet);
        v["abilities"]["str"]["score"] = Value::from(99);
        let bytes = serde_json::to_vec_pretty(&v).unwrap();
        assert!(matches!(
            validate_import(&bytes),
            Err(ImportError::Schema(_))
        ));

        // bad ref charset
        let mut v = sheet_value(&sheet);
        v["species"] = Value::from("<script>|phb");
        let bytes = serde_json::to_vec_pretty(&v).unwrap();
        assert!(validate_import(&bytes).is_err());
    }

    #[test]
    fn import_quarantines_unknown_fields_with_warnings() {
        let sheet = sample_sheet();
        let mut v = sheet_value(&sheet);
        v.as_object_mut()
            .unwrap()
            .insert("homebrew_flag".into(), Value::from(true));
        v["classes"][0]
            .as_object_mut()
            .unwrap()
            .insert("custom".into(), Value::from(1));
        let bytes = serde_json::to_vec_pretty(&v).unwrap();
        let outcome = validate_import(&bytes).unwrap();
        assert_eq!(outcome.warnings.len(), 2);
        assert!(outcome.warnings.iter().any(|w| w.contains("homebrew_flag")));
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("classes[0].custom"))
        );
        // applied sheet equals the original (unknown fields dropped)
        assert_eq!(outcome.sheet, sheet);
        // and re-export is byte-identical to the original export
        assert_eq!(export_json(&outcome.sheet), export_json(&sheet));
    }

    #[test]
    fn attack_row_bonus_override_is_quarantined_not_rejected() {
        // The stale key from the pre-#decision-3 design must quarantine with
        // a warning (like any unknown field), not hard-reject the import.
        let mut v = sheet_value(&sample_sheet());
        v["attacks"] = serde_json::json!([{
            "name": "Slam",
            "ability": "str",
            "proficient": true,
            "damage": "",
            "bonus_override": 99
        }]);
        let bytes = serde_json::to_vec_pretty(&v).unwrap();
        let outcome = validate_import(&bytes).unwrap();
        assert_eq!(outcome.warnings.len(), 1);
        assert!(outcome.warnings[0].contains("attacks[0].bonus_override"));
        assert_eq!(outcome.sheet.attacks[0].name, "Slam");
        // the quarantined key did not leak into overrides (sample_sheet
        // already has armor_class=13 there)
        assert!(
            !outcome
                .sheet
                .overrides
                .keys()
                .any(|k| k.starts_with("attacks."))
        );
    }

    #[test]
    fn diff_shows_field_level_changes() {
        let old = sample_sheet();
        let mut new = sample_sheet();
        new.name = "Aria the Brave".into();
        new.abilities.dex.score = 16;
        new.spells.push(RuleRef::parse("shield|phb").unwrap());
        let entries = diff_json(&sheet_value(&old), &sheet_value(&new));
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert!(paths.contains(&"name"));
        assert!(paths.contains(&"abilities.dex.score"));
        assert!(paths.contains(&"spells[1]"));
        assert!(!paths.contains(&"abilities.str.score"));
        let name_entry = entries.iter().find(|e| e.path == "name").unwrap();
        assert_eq!(name_entry.old.as_deref(), Some("\"Aria the Bold\""));
        assert_eq!(name_entry.new.as_deref(), Some("\"Aria the Brave\""));
    }

    #[test]
    fn markdown_escapes_html_in_name_and_notes() {
        let mut s = sample_sheet();
        s.name = "<script>alert(1)</script> | pipe".into();
        s.notes = "<script>alert(\"xss\")</script> & <b>bold</b>\nline2".into();
        let md = render_markdown(&s, &derive(&s));
        assert!(md.contains("&lt;script&gt;"), "name escaped: {md}");
        assert!(!md.contains("<script>"), "no raw script tag in {md}");
        assert!(
            md.contains("&amp; &lt;b&gt;bold&lt;/b&gt;"),
            "notes escaped: {md}"
        );
        assert!(md.contains("\\| pipe"), "pipe still escaped");
        assert!(md.contains("line2"), "note newlines preserved");
    }

    #[test]
    fn markdown_renders_all_sections() {
        let sheet = sample_sheet();
        let derived = derive(&sheet);
        let md = render_markdown(&sheet, &derived);
        assert!(md.contains("# Aria the Bold"));
        assert!(md.contains("**2024**"));
        assert!(md.contains("wizard|phb"));
        assert!(md.contains("fireball|phb"));
        assert!(md.contains("| dex | 14 | +2 |"));
        assert!(md.contains("Spell save DC: 13")); // 8 + 2 (PB at 3) + 3 (INT 16)
        // pipe escaping in names
        let mut s = sample_sheet();
        s.name = "Pipes | inside".into();
        let md = render_markdown(&s, &derive(&s));
        assert!(md.contains("# Pipes \\| inside"));
    }
}
