//! The versioned character-sheet schema (ARCHITECTURE §3, spec §4.3–4.4).
//!
//! The sheet is stored as typed JSON in `characters.sheet_json` and exported
//! verbatim. **Computed values are never stored** — the derived-stat engine
//! (`derive.rs`) computes them per request; `overrides` holds only the manual
//! exceptions, keyed by the canonical field keys in `patch.rs`.
//!
//! Every string field is length-capped and checked for control characters at
//! validation time (CWE-94/CWE-79: imported JSON is untrusted; rendering
//! escapes, but we do not rely on escaping alone).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::ruleref::RuleRef;
use crate::ruleset::Ruleset;

/// The only schema version this build understands (import rejects others).
pub const SCHEMA_VERSION: u32 = 1;

/// Field-size caps (import validation + form handling; CWE-400).
pub const MAX_NAME: usize = 128;
pub const MAX_NOTES: usize = 64 * 1024;
pub const MAX_SMALL_STRING: usize = 4096; // attack names, inventory notes, damage text
pub const MAX_DAMAGE: usize = 256;
pub const MAX_LIST: usize = 1000; // spells / features / inventory
pub const MAX_CLASSES: usize = 8;
pub const MAX_ATTACKS: usize = 100;
pub const MAX_LEVEL: u8 = 20;
pub const MAX_SCORE: u8 = 30;
pub const MIN_SCORE: u8 = 1;

/// A validation failure of a sheet document.
#[derive(Debug, Error)]
pub enum SheetError {
    #[error("schemaVersion must be {SCHEMA_VERSION}")]
    BadSchemaVersion,
    #[error("name must be 1-{MAX_NAME} characters without control characters")]
    BadName,
    #[error("ability score for {0} must be {MIN_SCORE}-{MAX_SCORE}")]
    BadScore(&'static str),
    #[error("class level must be 1-{MAX_LEVEL}")]
    BadLevel,
    #[error("total class level exceeds {MAX_LEVEL}")]
    TooManyLevels,
    #[error("duplicate class entry '{0}'")]
    DuplicateClass(String),
    #[error("too many entries in '{0}' (max {1})")]
    ListTooLong(&'static str, usize),
    #[error("string field '{field}' exceeds {max} characters or contains control characters")]
    BadString { field: &'static str, max: usize },
    #[error("numeric field '{0}' out of range")]
    BadNumber(&'static str),
    #[error("override key '{0}' is not a known field")]
    UnknownOverrideKey(String),
    #[error("override value for '{key}' has the wrong type or is out of range: {detail}")]
    BadOverrideValue { key: String, detail: String },
}

// --- Abilities and skills ---------------------------------------------------

/// The six abilities. Serialized lowercase (`"str"`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ability {
    Str,
    Dex,
    Con,
    Int,
    Wis,
    Cha,
}

impl Ability {
    pub const ALL: [Ability; 6] = [
        Ability::Str,
        Ability::Dex,
        Ability::Con,
        Ability::Int,
        Ability::Wis,
        Ability::Cha,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Ability::Str => "str",
            Ability::Dex => "dex",
            Ability::Con => "con",
            Ability::Int => "int",
            Ability::Wis => "wis",
            Ability::Cha => "cha",
        }
    }
    pub fn parse(s: &str) -> Option<Ability> {
        Ability::ALL.into_iter().find(|a| a.as_str() == s)
    }
    /// Stable index 0..6 used by the derived engine.
    pub fn index(self) -> usize {
        Ability::ALL
            .into_iter()
            .position(|a| a == self)
            .unwrap_or(0)
    }
}

/// Proficiency level in a skill (2014 and 2024 use the same three levels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proficiency {
    #[default]
    None,
    Proficient,
    Expertise,
}

impl Proficiency {
    pub fn as_str(self) -> &'static str {
        match self {
            Proficiency::None => "none",
            Proficiency::Proficient => "proficient",
            Proficiency::Expertise => "expertise",
        }
    }
    pub fn parse(s: &str) -> Option<Proficiency> {
        match s {
            "none" => Some(Proficiency::None),
            "proficient" => Some(Proficiency::Proficient),
            "expertise" => Some(Proficiency::Expertise),
            _ => None,
        }
    }
}

/// The 18 skills (identical list in both editions), serialized snake_case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Skill {
    Acrobatics,
    AnimalHandling,
    Arcana,
    Athletics,
    Deception,
    History,
    Insight,
    Intimidation,
    Investigation,
    Medicine,
    Nature,
    Perception,
    Performance,
    Persuasion,
    Religion,
    SleightOfHand,
    Stealth,
    Survival,
}

impl Skill {
    pub const ALL: [Skill; 18] = [
        Skill::Acrobatics,
        Skill::AnimalHandling,
        Skill::Arcana,
        Skill::Athletics,
        Skill::Deception,
        Skill::History,
        Skill::Insight,
        Skill::Intimidation,
        Skill::Investigation,
        Skill::Medicine,
        Skill::Nature,
        Skill::Perception,
        Skill::Performance,
        Skill::Persuasion,
        Skill::Religion,
        Skill::SleightOfHand,
        Skill::Stealth,
        Skill::Survival,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Skill::Acrobatics => "acrobatics",
            Skill::AnimalHandling => "animal_handling",
            Skill::Arcana => "arcana",
            Skill::Athletics => "athletics",
            Skill::Deception => "deception",
            Skill::History => "history",
            Skill::Insight => "insight",
            Skill::Intimidation => "intimidation",
            Skill::Investigation => "investigation",
            Skill::Medicine => "medicine",
            Skill::Nature => "nature",
            Skill::Perception => "perception",
            Skill::Performance => "performance",
            Skill::Persuasion => "persuasion",
            Skill::Religion => "religion",
            Skill::SleightOfHand => "sleight_of_hand",
            Skill::Stealth => "stealth",
            Skill::Survival => "survival",
        }
    }
    pub fn parse(s: &str) -> Option<Skill> {
        Skill::ALL.into_iter().find(|sk| sk.as_str() == s)
    }
    /// The ability each skill is based on (same mapping in both editions).
    pub fn ability(self) -> Ability {
        match self {
            Skill::Acrobatics | Skill::SleightOfHand | Skill::Stealth => Ability::Dex,
            Skill::AnimalHandling
            | Skill::Insight
            | Skill::Medicine
            | Skill::Perception
            | Skill::Survival => Ability::Wis,
            Skill::Arcana
            | Skill::History
            | Skill::Investigation
            | Skill::Nature
            | Skill::Religion => Ability::Int,
            Skill::Athletics => Ability::Str,
            Skill::Deception | Skill::Intimidation | Skill::Performance | Skill::Persuasion => {
                Ability::Cha
            }
        }
    }
}

// --- Sheet document ----------------------------------------------------------

/// One ability score. The score is the manual field; the modifier is
/// always derived (`derive.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbilityScore {
    pub score: u8,
}

/// The six ability scores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Abilities {
    pub str: AbilityScore,
    pub dex: AbilityScore,
    pub con: AbilityScore,
    pub int: AbilityScore,
    pub wis: AbilityScore,
    pub cha: AbilityScore,
}

impl Abilities {
    pub fn get(&self, ability: Ability) -> u8 {
        match ability {
            Ability::Str => self.str.score,
            Ability::Dex => self.dex.score,
            Ability::Con => self.con.score,
            Ability::Int => self.int.score,
            Ability::Wis => self.wis.score,
            Ability::Cha => self.cha.score,
        }
    }
    pub fn set(&mut self, ability: Ability, score: u8) {
        let slot = match ability {
            Ability::Str => &mut self.str,
            Ability::Dex => &mut self.dex,
            Ability::Con => &mut self.con,
            Ability::Int => &mut self.int,
            Ability::Wis => &mut self.wis,
            Ability::Cha => &mut self.cha,
        };
        slot.score = score;
    }
    pub fn scores_array(&self) -> [u8; 6] {
        Ability::ALL.map(|a| self.get(a))
    }
}

/// One class entry. Multiclassing sums levels for derived stats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassEntry {
    #[serde(rename = "ref")]
    pub class: RuleRef,
    pub level: u8,
    #[serde(default)]
    pub subclass: Option<RuleRef>,
}

/// One attack row. `damage` is free text describing the physical roll the
/// user makes — the app never parses or rolls it (no dice features, ever).
/// The computed bonus is a static `proficiency + ability modifier`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttackRow {
    pub name: String,
    pub ability: Ability,
    #[serde(default)]
    pub proficient: bool,
    #[serde(default)]
    pub damage: String,
    #[serde(default)]
    pub bonus_override: Option<i32>,
}

/// One inventory line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InventoryItem {
    #[serde(rename = "ref")]
    pub item: RuleRef,
    pub qty: u32,
    #[serde(default)]
    pub notes: String,
    /// Optional per-unit weight in pounds, for the carrying-capacity math.
    #[serde(default)]
    pub weight_lb: Option<u32>,
}

/// Purse, in copper pieces and up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Currency {
    #[serde(default)]
    pub cp: u32,
    #[serde(default)]
    pub sp: u32,
    #[serde(default)]
    pub ep: u32,
    #[serde(default)]
    pub gp: u32,
    #[serde(default)]
    pub pp: u32,
}

/// Hit points are manual: the user rolls physical dice and records the
/// result. Nothing here is ever computed from a die.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HitPoints {
    #[serde(default)]
    pub max: u32,
    #[serde(default)]
    pub current: u32,
    #[serde(default)]
    pub temporary: u32,
}

/// Death save tallies (0-3 each).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeathSaves {
    #[serde(default)]
    pub successes: u8,
    #[serde(default)]
    pub failures: u8,
}

/// The character sheet, schema version 1. Stored canonically in
/// `characters.sheet_json`; export serves the canonical bytes so that
/// export → import → export is byte-identical (spec §4.4).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sheet {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    pub ruleset: Ruleset,
    pub name: String,
    pub abilities: Abilities,
    #[serde(default)]
    pub species: Option<RuleRef>,
    #[serde(default)]
    pub background: Option<RuleRef>,
    #[serde(default)]
    pub classes: Vec<ClassEntry>,
    /// Skill key → proficiency level (manual choice until the index lands).
    #[serde(default)]
    pub skills: BTreeMap<Skill, Proficiency>,
    #[serde(default)]
    pub spells: Vec<RuleRef>,
    #[serde(default)]
    pub features: Vec<RuleRef>,
    #[serde(default)]
    pub attacks: Vec<AttackRow>,
    #[serde(default)]
    pub inventory: Vec<InventoryItem>,
    #[serde(default)]
    pub currency: Currency,
    #[serde(default)]
    pub hit_points: HitPoints,
    /// Manual speed (races are indexed only in M3; until then there is no
    /// computed default, so speed is a plain manual field).
    #[serde(default)]
    pub speed: Option<u32>,
    #[serde(default)]
    pub inspiration: bool,
    #[serde(default)]
    pub death_saves: DeathSaves,
    /// Manual overrides of computed fields, keyed by canonical field key
    /// (`patch.rs`). The value shapes are validated per key.
    #[serde(default)]
    pub overrides: BTreeMap<String, Value>,
    #[serde(default)]
    pub notes: String,
}

impl Sheet {
    /// A minimal valid sheet (used by the creation form's defaults).
    pub fn empty(ruleset: Ruleset, name: &str) -> Sheet {
        Sheet {
            schema_version: SCHEMA_VERSION,
            ruleset,
            name: name.to_string(),
            abilities: Abilities {
                str: AbilityScore { score: 10 },
                dex: AbilityScore { score: 10 },
                con: AbilityScore { score: 10 },
                int: AbilityScore { score: 10 },
                wis: AbilityScore { score: 10 },
                cha: AbilityScore { score: 10 },
            },
            species: None,
            background: None,
            classes: Vec::new(),
            skills: BTreeMap::new(),
            spells: Vec::new(),
            features: Vec::new(),
            attacks: Vec::new(),
            inventory: Vec::new(),
            currency: Currency::default(),
            hit_points: HitPoints::default(),
            speed: None,
            inspiration: false,
            death_saves: DeathSaves::default(),
            overrides: BTreeMap::new(),
            notes: String::new(),
        }
    }

    /// Total class level (capped at [`MAX_LEVEL`] by validation).
    pub fn total_level(&self) -> u32 {
        self.classes.iter().map(|c| c.level as u32).sum()
    }

    /// Full validation of a sheet document (import path, and re-run after
    /// every mutation). Deserialization already enforces types and the ref
    /// charset; this checks ranges, sizes, and override key/value shapes.
    pub fn validate(&self) -> Result<(), SheetError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(SheetError::BadSchemaVersion);
        }
        if self.name.is_empty()
            || self.name.chars().count() > MAX_NAME
            || self.name.chars().any(|c| c.is_control())
        {
            return Err(SheetError::BadName);
        }
        for ability in Ability::ALL {
            let score = self.abilities.get(ability);
            if !(MIN_SCORE..=MAX_SCORE).contains(&score) {
                return Err(SheetError::BadScore(ability.as_str()));
            }
        }
        if self.classes.len() > MAX_CLASSES {
            return Err(SheetError::ListTooLong("classes", MAX_CLASSES));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut total: u32 = 0;
        for entry in &self.classes {
            if entry.level == 0 || entry.level > MAX_LEVEL {
                return Err(SheetError::BadLevel);
            }
            if !seen.insert(entry.class.to_key()) {
                return Err(SheetError::DuplicateClass(entry.class.to_key()));
            }
            total += entry.level as u32;
        }
        if total > MAX_LEVEL as u32 {
            return Err(SheetError::TooManyLevels);
        }
        if self.spells.len() > MAX_LIST {
            return Err(SheetError::ListTooLong("spells", MAX_LIST));
        }
        if self.features.len() > MAX_LIST {
            return Err(SheetError::ListTooLong("features", MAX_LIST));
        }
        if self.attacks.len() > MAX_ATTACKS {
            return Err(SheetError::ListTooLong("attacks", MAX_ATTACKS));
        }
        if self.inventory.len() > MAX_LIST {
            return Err(SheetError::ListTooLong("inventory", MAX_LIST));
        }
        for attack in &self.attacks {
            check_small_string("attack name", &attack.name, MAX_SMALL_STRING)?;
            check_small_string("attack damage", &attack.damage, MAX_DAMAGE)?;
            if let Some(bonus) = attack.bonus_override
                && !(-99..=99).contains(&bonus)
            {
                return Err(SheetError::BadNumber("attacks[].bonus_override"));
            }
        }
        for item in &self.inventory {
            if item.qty > 1_000_000 {
                return Err(SheetError::BadNumber("inventory[].qty"));
            }
            check_small_string("inventory notes", &item.notes, MAX_SMALL_STRING)?;
            if let Some(w) = item.weight_lb
                && w > 1_000_000
            {
                return Err(SheetError::BadNumber("inventory[].weight_lb"));
            }
        }
        for v in [
            self.currency.cp,
            self.currency.sp,
            self.currency.ep,
            self.currency.gp,
            self.currency.pp,
        ] {
            if v > 1_000_000_000 {
                return Err(SheetError::BadNumber("currency"));
            }
        }
        for v in [
            self.hit_points.max,
            self.hit_points.current,
            self.hit_points.temporary,
        ] {
            if v > 100_000 {
                return Err(SheetError::BadNumber("hit_points"));
            }
        }
        if self.death_saves.successes > 3 || self.death_saves.failures > 3 {
            return Err(SheetError::BadNumber("death_saves"));
        }
        if let Some(speed) = self.speed
            && speed > 10_000
        {
            return Err(SheetError::BadNumber("speed"));
        }
        if self.notes.chars().count() > MAX_NOTES
            || self
                .notes
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            return Err(SheetError::BadString {
                field: "notes",
                max: MAX_NOTES,
            });
        }
        for (key, value) in &self.overrides {
            crate::patch::validate_override(key, value).map_err(|e| match e {
                crate::patch::PatchError::UnknownPath(_) => {
                    SheetError::UnknownOverrideKey(key.clone())
                }
                other => SheetError::BadOverrideValue {
                    key: key.clone(),
                    detail: other.to_string(),
                },
            })?;
        }
        Ok(())
    }
}

fn check_small_string(field: &'static str, s: &str, max: usize) -> Result<(), SheetError> {
    if s.chars().count() > max || s.chars().any(|c| c.is_control() && c != '\n' && c != '\t') {
        return Err(SheetError::BadString { field, max });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_ability_mapping_is_complete() {
        for skill in Skill::ALL {
            // every skill maps to a valid ability
            assert!(Ability::ALL.contains(&skill.ability()));
            assert_eq!(Skill::parse(skill.as_str()), Some(skill));
        }
        assert_eq!(Skill::Stealth.ability(), Ability::Dex);
        assert_eq!(Skill::Arcana.ability(), Ability::Int);
        assert_eq!(Skill::Athletics.ability(), Ability::Str);
    }

    #[test]
    fn ability_index_is_stable() {
        assert_eq!(Ability::Str.index(), 0);
        assert_eq!(Ability::Cha.index(), 5);
        assert_eq!(Ability::parse("dex"), Some(Ability::Dex));
        assert_eq!(Ability::parse("cha2"), None);
    }

    #[test]
    fn empty_sheet_validates() {
        let sheet = Sheet::empty(Ruleset::V2024, "Test");
        sheet.validate().unwrap();
    }

    #[test]
    fn validation_rejects_bad_inputs() {
        let mut sheet = Sheet::empty(Ruleset::V2014, "Test");
        sheet.schema_version = 2;
        assert!(matches!(
            sheet.validate(),
            Err(SheetError::BadSchemaVersion)
        ));
        sheet.schema_version = SCHEMA_VERSION;

        sheet.name = String::new();
        assert!(matches!(sheet.validate(), Err(SheetError::BadName)));
        sheet.name = "ok".into();

        sheet.abilities.set(Ability::Str, 31);
        assert!(matches!(sheet.validate(), Err(SheetError::BadScore("str"))));
        sheet.abilities.set(Ability::Str, 0);
        assert!(matches!(sheet.validate(), Err(SheetError::BadScore("str"))));
        sheet.abilities.set(Ability::Str, 10);

        sheet.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 0,
            subclass: None,
        });
        assert!(matches!(sheet.validate(), Err(SheetError::BadLevel)));
        sheet.classes[0].level = 20;
        sheet.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 1,
            subclass: None,
        });
        assert!(matches!(
            sheet.validate(),
            Err(SheetError::DuplicateClass(_))
        ));
        sheet.classes.pop();
        sheet.classes[0].level = 21;
        assert!(matches!(sheet.validate(), Err(SheetError::BadLevel)));
        sheet.classes[0].level = 20;
        sheet.classes.push(ClassEntry {
            class: RuleRef::parse("fighter|phb").unwrap(),
            level: 1,
            subclass: None,
        });
        assert!(matches!(sheet.validate(), Err(SheetError::TooManyLevels)));
        sheet.classes.pop();
        assert!(sheet.validate().is_ok());

        sheet.overrides.insert("not_a_key".into(), Value::from(1));
        assert!(matches!(
            sheet.validate(),
            Err(SheetError::UnknownOverrideKey(_))
        ));
    }

    #[test]
    fn deny_unknown_fields_works() {
        let mut sheet = Sheet::empty(Ruleset::V2024, "T");
        sheet.species = Some(RuleRef::parse("elf|phb").unwrap());
        let json = serde_json::to_value(&sheet).unwrap();
        let mut with_extra = json.clone();
        with_extra
            .as_object_mut()
            .unwrap()
            .insert("surprise".into(), Value::from(1));
        assert!(serde_json::from_value::<Sheet>(with_extra).is_err());
        assert!(serde_json::from_value::<Sheet>(json).is_ok());
    }
}
