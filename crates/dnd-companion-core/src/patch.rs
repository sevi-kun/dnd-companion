//! Canonical field keys, the override grammar, and field-level patches.
//!
//! - **Computed fields** (derived in `derive.rs`) have canonical keys:
//!   `proficiency_bonus`, `initiative`, `armor_class`, `spell_save_dc`,
//!   `spell_attack_bonus`, `spell_slots.<1-9>`, `carrying_capacity`,
//!   `ability_mod.<ability>`, `skill_mod.<skill>`, `attacks.<i>.bonus`.
//!   A manual exception is stored in `Sheet::overrides` under that key.
//! - **Manual fields** (name, notes, speed, hit points, currency, ability
//!   scores, death saves, species, background, skills) are edited directly.
//! - **List fields** (M4 AI proposals): `spells.append`/`spells.remove`
//!   (value `"name|source"`), `features.append`/`features.remove`,
//!   `classes.append` (value a class entry object), `classes.remove` (value
//!   the row index), `classes.<i>.level`. All whitelisted, all re-validated
//!   by `Sheet::validate` after applying.
//!
//! `apply_patch` applies one field-level patch to a sheet. The path grammar
//! is a fixed whitelist — never parsed into arbitrary object access — so an
//! imported/queued patch can only touch a known field with a validated value
//! (CWE-94). This is also the offline sync queue's server-side
//! application point (ADR-005): patches carry the base `revision`, and the
//! caller only applies them when the revision matches.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::ruleref::RuleRef;
use crate::sheet::{Ability, MAX_NAME, MAX_NOTES, MAX_SCORE, MIN_SCORE, Sheet, Skill};

/// Why a patch or override was rejected.
#[derive(Debug, Error, PartialEq)]
pub enum PatchError {
    #[error("unknown field path '{0}'")]
    UnknownPath(String),
    #[error("field '{key}' expects {expected}, got {got}")]
    WrongType {
        key: String,
        expected: &'static str,
        got: String,
    },
    #[error("value for '{key}' out of range: {detail}")]
    OutOfRange { key: String, detail: String },
}

/// The canonical computed-field keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideKey {
    ProficiencyBonus,
    Initiative,
    ArmorClass,
    SpellSaveDc,
    SpellAttackBonus,
    SpellSlots(u8),
    CarryingCapacity,
    AbilityMod(Ability),
    SkillMod(Skill),
    AttackBonus(usize),
}

impl OverrideKey {
    /// The canonical string key used in `overrides` and patch paths.
    pub fn as_key(&self) -> String {
        match self {
            OverrideKey::ProficiencyBonus => "proficiency_bonus".into(),
            OverrideKey::Initiative => "initiative".into(),
            OverrideKey::ArmorClass => "armor_class".into(),
            OverrideKey::SpellSaveDc => "spell_save_dc".into(),
            OverrideKey::SpellAttackBonus => "spell_attack_bonus".into(),
            OverrideKey::SpellSlots(n) => format!("spell_slots.{n}"),
            OverrideKey::CarryingCapacity => "carrying_capacity".into(),
            OverrideKey::AbilityMod(a) => format!("ability_mod.{}", a.as_str()),
            OverrideKey::SkillMod(s) => format!("skill_mod.{}", s.as_str()),
            OverrideKey::AttackBonus(i) => format!("attacks.{i}.bonus"),
        }
    }

    /// Parses a canonical override key.
    pub fn parse(key: &str) -> Option<OverrideKey> {
        match key {
            "proficiency_bonus" => Some(OverrideKey::ProficiencyBonus),
            "initiative" => Some(OverrideKey::Initiative),
            "armor_class" => Some(OverrideKey::ArmorClass),
            "spell_save_dc" => Some(OverrideKey::SpellSaveDc),
            "spell_attack_bonus" => Some(OverrideKey::SpellAttackBonus),
            "carrying_capacity" => Some(OverrideKey::CarryingCapacity),
            _ => {
                if let Some(rest) = key.strip_prefix("spell_slots.") {
                    let n: u8 = rest.parse().ok()?;
                    (1..=9).contains(&n).then_some(OverrideKey::SpellSlots(n))
                } else if let Some(rest) = key.strip_prefix("ability_mod.") {
                    Ability::parse(rest).map(OverrideKey::AbilityMod)
                } else if let Some(rest) = key.strip_prefix("skill_mod.") {
                    Skill::parse(rest).map(OverrideKey::SkillMod)
                } else if let Some(rest) = key.strip_prefix("attacks.") {
                    let (idx, tail) = rest.split_once('.')?;
                    if tail == "bonus" {
                        idx.parse::<usize>().ok().map(OverrideKey::AttackBonus)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        }
    }
}

/// Validates (and normalizes) an override value for a key. Returns the value
/// to store. Ranges are deliberately generous but bounded (CWE-400).
pub fn validate_override(key: &str, value: &Value) -> Result<(), PatchError> {
    let Some(parsed) = OverrideKey::parse(key) else {
        return Err(PatchError::UnknownPath(key.to_string()));
    };
    match parsed {
        OverrideKey::CarryingCapacity => check_u32(key, value, 0, 1_000_000),
        OverrideKey::SpellSlots(_) => check_u32(key, value, 0, 30),
        OverrideKey::AttackBonus(_) => check_i32(key, value, -99, 99),
        _ => check_i32(key, value, -99, 99),
    }
}

fn check_i32(key: &str, value: &Value, min: i64, max: i64) -> Result<(), PatchError> {
    match value.as_i64() {
        Some(v) if (min..=max).contains(&v) => Ok(()),
        Some(v) => Err(PatchError::OutOfRange {
            key: key.to_string(),
            detail: format!("{v} not in {min}..={max}"),
        }),
        None => Err(PatchError::WrongType {
            key: key.to_string(),
            expected: "integer",
            got: value.to_string(),
        }),
    }
}

fn check_u32(key: &str, value: &Value, min: u32, max: u32) -> Result<(), PatchError> {
    match value.as_u64() {
        Some(v) if (min as u64..=max as u64).contains(&v) => Ok(()),
        Some(v) => Err(PatchError::OutOfRange {
            key: key.to_string(),
            detail: format!("{v} not in {min}..={max}"),
        }),
        None => Err(PatchError::WrongType {
            key: key.to_string(),
            expected: "non-negative integer",
            got: value.to_string(),
        }),
    }
}

/// One field-level patch (the offline edit queue's unit, ADR-005).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldPatch {
    pub path: String,
    pub op: PatchOp,
    #[serde(default)]
    pub value: Option<Value>,
}

/// Patch operation: set a field, or clear an override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PatchOp {
    Set,
    Clear,
}

/// A structured sheet-change proposal (the `propose_sheet_patch` tool's
/// payload; ARCHITECTURE §4: core owns the shared `SheetPatch` type).
///
/// A proposal is **never applied automatically**: the AI loop validates
/// it by dry-run against a sheet clone, the app stores it as a pending
/// proposal, and only an explicit user approval through the CSRF-protected
/// route applies it (through this same `apply_patch` grammar).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SheetPatch {
    /// One-line human summary shown in the approval diff UI.
    pub summary: String,
    pub patches: Vec<FieldPatch>,
}

/// Maximum patches in one proposal (CWE-400: bounded model output).
pub const MAX_PATCHES: usize = 16;
/// Maximum summary length in chars.
pub const MAX_PATCH_SUMMARY: usize = 500;
/// Maximum length of one patch path.
pub const MAX_PATCH_PATH: usize = 128;

impl SheetPatch {
    /// Validates the proposal's shape caps (paths, count, summary).
    pub fn validate_shape(&self) -> Result<(), PatchError> {
        if self.patches.len() > MAX_PATCHES {
            return Err(PatchError::OutOfRange {
                key: "patches".into(),
                detail: format!("{} patches > {MAX_PATCHES}", self.patches.len()),
            });
        }
        if self.summary.chars().count() > MAX_PATCH_SUMMARY {
            return Err(PatchError::OutOfRange {
                key: "summary".into(),
                detail: format!("summary longer than {MAX_PATCH_SUMMARY} chars"),
            });
        }
        for p in &self.patches {
            if p.path.chars().count() > MAX_PATCH_PATH {
                return Err(PatchError::UnknownPath(p.path.clone()));
            }
        }
        Ok(())
    }

    /// Dry-run: applies every patch in order to a clone of `sheet`, so a
    /// proposal is only accepted when it would apply cleanly right now.
    /// The approval path re-applies against the live row (revision-
    /// checked), so a sheet that moved in between fails there, never
    /// silently.
    pub fn dry_run(&self, sheet: &Sheet) -> Result<Sheet, PatchError> {
        self.validate_shape()?;
        let mut clone = sheet.clone();
        for p in &self.patches {
            apply_patch(&mut clone, p)?;
        }
        Ok(clone)
    }
}

/// Applies one patch to the sheet, atomically: the patch is applied to a
/// clone and the clone is re-validated; only then is the sheet replaced, so
/// a rejected patch never leaves a half-mutated sheet behind. Only
/// whitelisted paths are accepted; values are validated.
pub fn apply_patch(sheet: &mut Sheet, patch: &FieldPatch) -> Result<(), PatchError> {
    let mut clone = sheet.clone();
    apply_patch_inner(&mut clone, patch)?;
    clone.validate().map_err(|e| PatchError::OutOfRange {
        key: patch.path.clone(),
        detail: e.to_string(),
    })?;
    *sheet = clone;
    Ok(())
}

/// The whitelist walk (no validation — the wrapper validates the clone).
fn apply_patch_inner(sheet: &mut Sheet, patch: &FieldPatch) -> Result<(), PatchError> {
    let path = patch.path.as_str();
    // Computed-field overrides go through the overrides map.
    if let Some(key) = OverrideKey::parse(path) {
        match patch.op {
            PatchOp::Clear => {
                sheet.overrides.remove(path);
            }
            PatchOp::Set => {
                let Some(value) = &patch.value else {
                    return Err(PatchError::WrongType {
                        key: path.to_string(),
                        expected: "value",
                        got: "null".into(),
                    });
                };
                validate_override(path, value)?;
                if let OverrideKey::AttackBonus(i) = key
                    && i >= sheet.attacks.len()
                {
                    return Err(PatchError::OutOfRange {
                        key: path.to_string(),
                        detail: format!(
                            "attack index {i} out of range ({} rows)",
                            sheet.attacks.len()
                        ),
                    });
                }
                sheet.overrides.insert(path.to_string(), value.clone());
            }
        }
        return Ok(());
    }
    // Manual scalar fields.
    match path {
        "name" => {
            let s = expect_string(path, patch)?;
            if s.is_empty() || s.chars().count() > MAX_NAME || s.chars().any(|c| c.is_control()) {
                return Err(PatchError::OutOfRange {
                    key: path.into(),
                    detail: format!("name must be 1-{MAX_NAME} chars, no control chars"),
                });
            }
            sheet.name = s;
        }
        "notes" => {
            let s = expect_string(path, patch)?;
            if s.chars().count() > MAX_NOTES
                || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err(PatchError::OutOfRange {
                    key: path.into(),
                    detail: format!("notes must be <= {MAX_NOTES} chars"),
                });
            }
            sheet.notes = s;
        }
        "speed" => match patch.op {
            PatchOp::Clear => sheet.speed = None,
            PatchOp::Set => {
                let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                    key: path.into(),
                    expected: "non-negative integer or null",
                    got: "missing".into(),
                })?;
                if v.is_null() {
                    sheet.speed = None;
                } else {
                    check_u32(path, v, 0, 10_000)?;
                    sheet.speed = Some(v.as_u64().unwrap_or(0) as u32);
                }
            }
        },
        "inspiration" => {
            let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                key: path.into(),
                expected: "boolean",
                got: "missing".into(),
            })?;
            match v.as_bool() {
                Some(b) => sheet.inspiration = b,
                None => {
                    return Err(PatchError::WrongType {
                        key: path.into(),
                        expected: "boolean",
                        got: v.to_string(),
                    });
                }
            }
        }
        // --- List fields (M4: the AI patch-proposal grammar extension) ---
        // Whitelisted list paths only; values are validated and the whole
        // sheet is re-validated afterwards (MAX_LIST / MAX_CLASSES / level
        // ranges / duplicate-class rules all live in `Sheet::validate`).
        "spells.append" | "features.append" => {
            let list = if path == "spells.append" {
                &mut sheet.spells
            } else {
                &mut sheet.features
            };
            match patch.op {
                PatchOp::Set => {
                    let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                        key: path.into(),
                        expected: "\"name|source\"",
                        got: "missing".into(),
                    })?;
                    let s = v.as_str().ok_or_else(|| PatchError::WrongType {
                        key: path.into(),
                        expected: "\"name|source\"",
                        got: v.to_string(),
                    })?;
                    let r = RuleRef::parse(s).map_err(|e| PatchError::OutOfRange {
                        key: path.into(),
                        detail: e.to_string(),
                    })?;
                    if list.contains(&r) {
                        return Err(PatchError::OutOfRange {
                            key: path.into(),
                            detail: format!("{} already present", r.to_key()),
                        });
                    }
                    list.push(r);
                }
                PatchOp::Clear => {
                    return Err(PatchError::WrongType {
                        key: path.into(),
                        expected: "op \"set\" with a \"name|source\" value",
                        got: "clear".into(),
                    });
                }
            }
        }
        "spells.remove" | "features.remove" => {
            let list = if path == "spells.remove" {
                &mut sheet.spells
            } else {
                &mut sheet.features
            };
            match patch.op {
                PatchOp::Set => {
                    let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                        key: path.into(),
                        expected: "\"name|source\"",
                        got: "missing".into(),
                    })?;
                    let s = v.as_str().ok_or_else(|| PatchError::WrongType {
                        key: path.into(),
                        expected: "\"name|source\"",
                        got: v.to_string(),
                    })?;
                    let r = RuleRef::parse(s).map_err(|e| PatchError::OutOfRange {
                        key: path.into(),
                        detail: e.to_string(),
                    })?;
                    match list.iter().position(|e| *e == r) {
                        Some(i) => {
                            list.remove(i);
                        }
                        None => {
                            return Err(PatchError::OutOfRange {
                                key: path.into(),
                                detail: format!("{} not present", r.to_key()),
                            });
                        }
                    }
                }
                PatchOp::Clear => list.clear(),
            }
        }
        "classes.append" => {
            let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                key: path.into(),
                expected: "{\"ref\": \"name|source\", \"level\": 1-20, \"subclass\"?: \"name|source\"|null}",
                got: "missing".into(),
            })?;
            if patch.op == PatchOp::Clear {
                return Err(PatchError::WrongType {
                    key: path.into(),
                    expected: "op \"set\" with a class entry object",
                    got: "clear".into(),
                });
            }
            let entry: crate::sheet::ClassEntry =
                serde_json::from_value(v.clone()).map_err(|e| PatchError::WrongType {
                    key: path.into(),
                    expected: "class entry object",
                    got: format!("{e}: {v}"),
                })?;
            if entry.level == 0 || entry.level > crate::sheet::MAX_LEVEL {
                return Err(PatchError::OutOfRange {
                    key: path.into(),
                    detail: format!("level {} not in 1-{}", entry.level, crate::sheet::MAX_LEVEL),
                });
            }
            sheet.classes.push(entry);
        }
        "classes.remove" => {
            let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                key: path.into(),
                expected: "class index (integer)",
                got: "missing".into(),
            })?;
            let i = v.as_u64().ok_or_else(|| PatchError::WrongType {
                key: path.into(),
                expected: "class index (integer)",
                got: v.to_string(),
            })? as usize;
            if patch.op == PatchOp::Clear || i >= sheet.classes.len() {
                return Err(PatchError::OutOfRange {
                    key: path.into(),
                    detail: format!(
                        "class index {i} out of range ({} rows)",
                        sheet.classes.len()
                    ),
                });
            }
            sheet.classes.remove(i);
        }
        "species" | "background" => {
            let target = if path == "species" {
                &mut sheet.species
            } else {
                &mut sheet.background
            };
            match patch.op {
                PatchOp::Clear => *target = None,
                PatchOp::Set => {
                    let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                        key: path.into(),
                        expected: "\"name|source\" or null",
                        got: "missing".into(),
                    })?;
                    if v.is_null() {
                        *target = None;
                    } else {
                        let s = v.as_str().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "\"name|source\"",
                            got: v.to_string(),
                        })?;
                        *target = Some(RuleRef::parse(s).map_err(|e| PatchError::OutOfRange {
                            key: path.into(),
                            detail: e.to_string(),
                        })?);
                    }
                }
            }
        }
        _ => {
            if let Some(rest) = path.strip_prefix("abilities.") {
                if let Some((ab, tail)) = rest.split_once('.') {
                    if tail == "score" {
                        let ability = Ability::parse(ab)
                            .ok_or_else(|| PatchError::UnknownPath(path.into()))?;
                        let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "integer",
                            got: "missing".into(),
                        })?;
                        let n = v.as_u64().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "integer",
                            got: v.to_string(),
                        })?;
                        if !(MIN_SCORE as u64..=MAX_SCORE as u64).contains(&n) {
                            return Err(PatchError::OutOfRange {
                                key: path.into(),
                                detail: format!("score {n} not in {MIN_SCORE}-{MAX_SCORE}"),
                            });
                        }
                        sheet.abilities.set(ability, n as u8);
                    } else {
                        return Err(PatchError::UnknownPath(path.into()));
                    }
                } else {
                    return Err(PatchError::UnknownPath(path.into()));
                }
            } else if let Some(rest) = path.strip_prefix("hit_points.") {
                let field = match rest {
                    "max" => 0,
                    "current" => 1,
                    "temporary" => 2,
                    _ => return Err(PatchError::UnknownPath(path.into())),
                };
                let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                    key: path.into(),
                    expected: "non-negative integer",
                    got: "missing".into(),
                })?;
                check_u32(path, v, 0, 100_000)?;
                let n = v.as_u64().unwrap_or(0) as u32;
                match field {
                    0 => sheet.hit_points.max = n,
                    1 => sheet.hit_points.current = n,
                    _ => sheet.hit_points.temporary = n,
                }
            } else if let Some(rest) = path.strip_prefix("currency.") {
                let slot = match rest {
                    "cp" => 0,
                    "sp" => 1,
                    "ep" => 2,
                    "gp" => 3,
                    "pp" => 4,
                    _ => return Err(PatchError::UnknownPath(path.into())),
                };
                let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                    key: path.into(),
                    expected: "non-negative integer",
                    got: "missing".into(),
                })?;
                check_u32(path, v, 0, 1_000_000_000)?;
                let n = v.as_u64().unwrap_or(0) as u32;
                let c = &mut sheet.currency;
                match slot {
                    0 => c.cp = n,
                    1 => c.sp = n,
                    2 => c.ep = n,
                    3 => c.gp = n,
                    _ => c.pp = n,
                }
            } else if let Some(rest) = path.strip_prefix("death_saves.") {
                let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                    key: path.into(),
                    expected: "integer 0-3",
                    got: "missing".into(),
                })?;
                check_u32(path, v, 0, 3)?;
                let n = v.as_u64().unwrap_or(0) as u8;
                match rest {
                    "successes" => sheet.death_saves.successes = n,
                    "failures" => sheet.death_saves.failures = n,
                    _ => return Err(PatchError::UnknownPath(path.into())),
                }
            } else if let Some(rest) = path.strip_prefix("classes.") {
                // classes.<i>.level — the "level up" proposal path.
                if let Some((idx, tail)) = rest.split_once('.') {
                    if tail == "level" {
                        let i: usize = idx
                            .parse()
                            .map_err(|_| PatchError::UnknownPath(path.into()))?;
                        let Some(entry) = sheet.classes.get_mut(i) else {
                            return Err(PatchError::OutOfRange {
                                key: path.into(),
                                detail: format!(
                                    "class index {i} out of range ({} rows)",
                                    sheet.classes.len()
                                ),
                            });
                        };
                        let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "integer 1-20",
                            got: "missing".into(),
                        })?;
                        let n = v.as_u64().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "integer 1-20",
                            got: v.to_string(),
                        })?;
                        if !(1..=crate::sheet::MAX_LEVEL as u64).contains(&n) {
                            return Err(PatchError::OutOfRange {
                                key: path.into(),
                                detail: format!("level {n} not in 1-{}", crate::sheet::MAX_LEVEL),
                            });
                        }
                        entry.level = n as u8;
                    } else {
                        return Err(PatchError::UnknownPath(path.into()));
                    }
                } else {
                    return Err(PatchError::UnknownPath(path.into()));
                }
            } else if let Some(rest) = path.strip_prefix("skills.") {
                let skill =
                    Skill::parse(rest).ok_or_else(|| PatchError::UnknownPath(path.into()))?;
                match patch.op {
                    PatchOp::Clear => {
                        sheet.skills.remove(&skill);
                    }
                    PatchOp::Set => {
                        let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "\"none\"|\"proficient\"|\"expertise\"",
                            got: "missing".into(),
                        })?;
                        let s = v.as_str().ok_or_else(|| PatchError::WrongType {
                            key: path.into(),
                            expected: "\"none\"|\"proficient\"|\"expertise\"",
                            got: v.to_string(),
                        })?;
                        let prof = crate::sheet::Proficiency::parse(s).ok_or_else(|| {
                            PatchError::WrongType {
                                key: path.into(),
                                expected: "\"none\"|\"proficient\"|\"expertise\"",
                                got: s.to_string(),
                            }
                        })?;
                        if prof == crate::sheet::Proficiency::None {
                            sheet.skills.remove(&skill);
                        } else {
                            sheet.skills.insert(skill, prof);
                        }
                    }
                }
            } else {
                return Err(PatchError::UnknownPath(path.into()));
            }
        }
    }
    Ok(())
}

fn expect_string(path: &str, patch: &FieldPatch) -> Result<String, PatchError> {
    let v = patch.value.as_ref().ok_or_else(|| PatchError::WrongType {
        key: path.to_string(),
        expected: "string",
        got: "missing".into(),
    })?;
    v.as_str()
        .map(str::to_string)
        .ok_or_else(|| PatchError::WrongType {
            key: path.to_string(),
            expected: "string",
            got: v.to_string(),
        })
}

/// Sanitizes an arbitrary string (e.g. a sheet name) into a safe filename
/// component for `Content-Disposition` (CWE-22: export filenames are built
/// from sheet names). Keeps `[A-Za-z0-9._-]`, replaces everything else
/// with `_`, strips leading dots (so `..` can never survive), caps the
/// length, and falls back to `"sheet"` when nothing remains.
pub fn safe_filename_component(raw: &str) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    // Fall back when nothing alphanumeric survived (e.g. ".." or "  ").
    if trimmed.is_empty() || !trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
        return "sheet".to_string();
    }
    trimmed.chars().take(64).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ruleset::Ruleset;

    #[test]
    fn override_key_round_trip() {
        for key in [
            "proficiency_bonus",
            "initiative",
            "armor_class",
            "spell_save_dc",
            "spell_attack_bonus",
            "spell_slots.1",
            "spell_slots.9",
            "carrying_capacity",
            "ability_mod.str",
            "skill_mod.stealth",
            "attacks.0.bonus",
        ] {
            let parsed = OverrideKey::parse(key).unwrap();
            assert_eq!(parsed.as_key(), key);
        }
        assert!(OverrideKey::parse("spell_slots.0").is_none());
        assert!(OverrideKey::parse("spell_slots.10").is_none());
        assert!(OverrideKey::parse("ability_mod.foo").is_none());
        assert!(OverrideKey::parse("attacks.0.damage").is_none());
        assert!(OverrideKey::parse("../etc/passwd").is_none());
        assert!(OverrideKey::parse("name").is_none());
    }

    #[test]
    fn override_values_are_validated() {
        assert!(validate_override("armor_class", &Value::from(15)).is_ok());
        assert!(validate_override("armor_class", &Value::from(100)).is_err());
        assert!(validate_override("armor_class", &Value::from("15")).is_err());
        assert!(validate_override("spell_slots.3", &Value::from(2)).is_ok());
        assert!(validate_override("spell_slots.3", &Value::from(31)).is_err());
        assert!(validate_override("carrying_capacity", &Value::from(-1)).is_err());
        assert!(validate_override("nope", &Value::from(1)).is_err());
    }

    #[test]
    fn apply_patch_sets_and_clears_overrides() {
        let mut sheet = Sheet::empty(Ruleset::V2024, "T");
        let patch = FieldPatch {
            path: "armor_class".into(),
            op: PatchOp::Set,
            value: Some(Value::from(18)),
        };
        apply_patch(&mut sheet, &patch).unwrap();
        assert_eq!(sheet.overrides.get("armor_class"), Some(&Value::from(18)));
        let clear = FieldPatch {
            path: "armor_class".into(),
            op: PatchOp::Clear,
            value: None,
        };
        apply_patch(&mut sheet, &clear).unwrap();
        assert!(!sheet.overrides.contains_key("armor_class"));
    }

    #[test]
    fn apply_patch_rejects_unknown_paths_and_bad_values() {
        let mut sheet = Sheet::empty(Ruleset::V2024, "T");
        let bad = FieldPatch {
            path: "overrides".into(),
            op: PatchOp::Set,
            value: Some(Value::from(1)),
        };
        assert!(matches!(
            apply_patch(&mut sheet, &bad),
            Err(PatchError::UnknownPath(_))
        ));
        let bad = FieldPatch {
            path: "abilities.str.score".into(),
            op: PatchOp::Set,
            value: Some(Value::from(99)),
        };
        assert!(apply_patch(&mut sheet, &bad).is_err());
        let bad = FieldPatch {
            path: "hit_points.max".into(),
            op: PatchOp::Set,
            value: Some(Value::from("lots")),
        };
        assert!(matches!(
            apply_patch(&mut sheet, &bad),
            Err(PatchError::WrongType { .. })
        ));
        // attack index bounds are checked
        let bad = FieldPatch {
            path: "attacks.5.bonus".into(),
            op: PatchOp::Set,
            value: Some(Value::from(3)),
        };
        assert!(apply_patch(&mut sheet, &bad).is_err());
    }

    /// #56: apply_patch is atomic — a rejected patch leaves the sheet
    /// byte-identical (no half-mutated state).
    #[test]
    fn failed_apply_patch_leaves_sheet_byte_identical() {
        let mut sheet = Sheet::empty(Ruleset::V2024, "T");
        // Give the sheet some non-default state to compare against.
        apply_patch(
            &mut sheet,
            &FieldPatch {
                path: "hit_points.max".into(),
                op: PatchOp::Set,
                value: Some(Value::from(20)),
            },
        )
        .unwrap();
        let before = serde_json::to_string(&sheet).unwrap();
        // A patch that fails validation mid-way (out-of-range score).
        let bad = FieldPatch {
            path: "abilities.str.score".into(),
            op: PatchOp::Set,
            value: Some(Value::from(99)),
        };
        assert!(apply_patch(&mut sheet, &bad).is_err());
        // A patch with an unknown path.
        let bad2 = FieldPatch {
            path: "overrides".into(),
            op: PatchOp::Set,
            value: Some(Value::from(1)),
        };
        assert!(apply_patch(&mut sheet, &bad2).is_err());
        let after = serde_json::to_string(&sheet).unwrap();
        assert_eq!(
            before, after,
            "failed apply_patch must not mutate the sheet"
        );
    }

    #[test]
    fn apply_patch_edits_manual_fields() {
        let mut sheet = Sheet::empty(Ruleset::V2014, "T");
        apply_patch(
            &mut sheet,
            &FieldPatch {
                path: "name".into(),
                op: PatchOp::Set,
                value: Some(Value::from("Rogue One")),
            },
        )
        .unwrap();
        assert_eq!(sheet.name, "Rogue One");
        apply_patch(
            &mut sheet,
            &FieldPatch {
                path: "abilities.dex.score".into(),
                op: PatchOp::Set,
                value: Some(Value::from(18)),
            },
        )
        .unwrap();
        assert_eq!(sheet.abilities.dex.score, 18);
        apply_patch(
            &mut sheet,
            &FieldPatch {
                path: "species".into(),
                op: PatchOp::Set,
                value: Some(Value::from("elf|phb")),
            },
        )
        .unwrap();
        assert_eq!(sheet.species.as_ref().unwrap().to_key(), "elf|phb");
        apply_patch(
            &mut sheet,
            &FieldPatch {
                path: "species".into(),
                op: PatchOp::Clear,
                value: None,
            },
        )
        .unwrap();
        assert!(sheet.species.is_none());
        apply_patch(
            &mut sheet,
            &FieldPatch {
                path: "skills.stealth".into(),
                op: PatchOp::Set,
                value: Some(Value::from("expertise")),
            },
        )
        .unwrap();
        assert_eq!(
            sheet.skills.get(&Skill::Stealth),
            Some(&crate::sheet::Proficiency::Expertise)
        );
    }

    #[test]
    fn apply_patch_list_paths() {
        let mut sheet = Sheet::empty(Ruleset::V2024, "T");
        let set = |path: &str, value: Value| FieldPatch {
            path: path.into(),
            op: PatchOp::Set,
            value: Some(value),
        };
        // spells append/remove
        apply_patch(
            &mut sheet,
            &set("spells.append", Value::from("fireball|phb")),
        )
        .unwrap();
        assert_eq!(sheet.spells.len(), 1);
        assert!(
            apply_patch(
                &mut sheet,
                &set("spells.append", Value::from("fireball|phb"))
            )
            .is_err()
        );
        apply_patch(
            &mut sheet,
            &set("spells.remove", Value::from("fireball|phb")),
        )
        .unwrap();
        assert!(sheet.spells.is_empty());
        assert!(
            apply_patch(
                &mut sheet,
                &set("spells.remove", Value::from("fireball|phb"))
            )
            .is_err()
        );
        // features append
        apply_patch(
            &mut sheet,
            &set("features.append", Value::from("sneak attack|phb")),
        )
        .unwrap();
        assert_eq!(sheet.features.len(), 1);
        // classes append + level + remove
        apply_patch(
            &mut sheet,
            &set(
                "classes.append",
                serde_json::json!({"ref": "wizard|phb", "level": 3}),
            ),
        )
        .unwrap();
        assert_eq!(sheet.classes.len(), 1);
        apply_patch(&mut sheet, &set("classes.0.level", Value::from(5))).unwrap();
        assert_eq!(sheet.classes[0].level, 5);
        assert!(apply_patch(&mut sheet, &set("classes.0.level", Value::from(0))).is_err());
        assert!(apply_patch(&mut sheet, &set("classes.9.level", Value::from(5))).is_err());
        assert!(
            apply_patch(
                &mut sheet,
                &set(
                    "classes.append",
                    serde_json::json!({"ref": "wizard|phb", "level": 1})
                )
            )
            .is_err()
        );
        apply_patch(&mut sheet, &set("classes.remove", Value::from(0))).unwrap();
        assert!(sheet.classes.is_empty());
        // bad ref value rejected
        assert!(apply_patch(&mut sheet, &set("spells.append", Value::from("no-pipe"))).is_err());
    }

    #[test]
    fn sheet_patch_dry_run_applies_in_order() {
        let sheet = Sheet::empty(Ruleset::V2024, "T");
        let patch = SheetPatch {
            summary: "level up".into(),
            patches: vec![
                FieldPatch {
                    path: "classes.append".into(),
                    op: PatchOp::Set,
                    value: Some(serde_json::json!({"ref": "wizard|phb", "level": 4})),
                },
                FieldPatch {
                    path: "classes.0.level".into(),
                    op: PatchOp::Set,
                    value: Some(Value::from(5)),
                },
            ],
        };
        let out = patch.dry_run(&sheet).unwrap();
        assert_eq!(out.classes[0].level, 5);
        // A failing second patch rejects the whole proposal.
        let bad = SheetPatch {
            summary: "bad".into(),
            patches: vec![FieldPatch {
                path: "classes.0.level".into(),
                op: PatchOp::Set,
                value: Some(Value::from(5)),
            }],
        };
        assert!(bad.dry_run(&sheet).is_err());
    }

    #[test]
    fn safe_filename_component_jailed() {
        assert_eq!(safe_filename_component("My Rogue"), "My_Rogue");
        assert_eq!(safe_filename_component(".."), "sheet");
        assert_eq!(safe_filename_component("../evil"), "_evil");
        assert_eq!(safe_filename_component("..."), "sheet");
        assert_eq!(safe_filename_component(""), "sheet");
        assert_eq!(safe_filename_component("a/b\\c<d>\"e`"), "a_b_c_d__e_");
        assert_eq!(safe_filename_component("  "), "sheet");
        let long = "x".repeat(200);
        assert_eq!(safe_filename_component(&long).len(), 64);
        // unicode letters are replaced (ASCII-only output)
        assert_eq!(safe_filename_component("ñoño"), "_o_o");
    }
}
