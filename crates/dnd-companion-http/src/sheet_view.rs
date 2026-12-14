//! View model for the character sheet UI: turns a `Sheet` + `Derived` into
//! template-friendly rows. The key rule (spec §4.3): computed values are
//! visually distinct from manual ones, and every computed field can be
//! manually overridden — an override is flagged "edited" with a tooltip
//! showing the computed value.

use dnd_companion_core::derive::{self, Derived};
use dnd_companion_core::sheet::{Ability, Skill};
use dnd_companion_core::{Ruleset, Sheet};
use serde::Serialize;
use serde_json::Value;

use crate::characters::CharacterRow;

/// One displayed stat cell (a computed field, possibly overridden).
#[derive(Debug, Clone)]
pub struct StatCell {
    /// Canonical field key (also the DOM id suffix: `field-{key}`).
    pub key: String,
    pub label: String,
    /// The effective display value (override if present, else computed).
    pub value: String,
    /// The computed value, for the "edited" tooltip (None = no computed
    /// value exists; the field is then purely manual).
    pub computed: Option<String>,
    pub overridden: bool,
    /// Inline error from a rejected override edit (re-rendered row).
    pub error: Option<String>,
}

fn fmt_i32(v: i32) -> String {
    if v >= 0 {
        format!("+{v}")
    } else {
        format!("{v}")
    }
}

/// Resolves one computed field against the overrides map.
pub fn stat_cell(key: &str, label: &str, computed: Option<String>, sheet: &Sheet) -> StatCell {
    let (value, overridden) = match sheet.overrides.get(key) {
        Some(v) => (render_value(v), true),
        None => (computed.clone().unwrap_or_else(|| "—".to_string()), false),
    };
    StatCell {
        key: key.to_string(),
        label: label.to_string(),
        value,
        computed,
        overridden,
        error: None,
    }
}

/// Renders an override value for display (and for prefilling the editor).
pub fn render_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// The sheet pane view model.
#[derive(Debug, Clone)]
pub struct SheetView {
    pub id: i64,
    pub name: String,
    pub ruleset: &'static str,
    pub revision: i64,
    pub level: u8,
    pub classes: Vec<String>,
    pub species: Option<String>,
    pub background: Option<String>,
    pub ability_rows: Vec<AbilityRow>,
    pub stat_cells: Vec<StatCell>,
    pub skill_rows: Vec<SkillRow>,
    pub attacks: Vec<AttackView>,
    pub spells: Vec<String>,
    pub features: Vec<String>,
    pub inventory: Vec<InventoryView>,
    pub currency: CurrencyView,
    pub hit_points: HpView,
    pub speed: Option<u32>,
    pub inspiration: bool,
    pub death_saves: (u8, u8),
    pub carrying_note: String,
    pub notes: String,
}

#[derive(Debug, Clone)]
pub struct AbilityRow {
    pub ability: &'static str,
    pub score: u8,
    pub mod_cell: StatCell,
}

#[derive(Debug, Clone)]
pub struct SkillRow {
    pub skill: &'static str,
    pub proficiency: String,
    pub mod_cell: StatCell,
}

#[derive(Debug, Clone)]
pub struct AttackView {
    pub name: String,
    pub ability: String,
    pub proficient: bool,
    pub damage: String,
    pub bonus_cell: StatCell,
}

#[derive(Debug, Clone)]
pub struct InventoryView {
    pub item: String,
    pub qty: u32,
    pub notes: String,
    pub weight: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct CurrencyView {
    pub cp: u32,
    pub sp: u32,
    pub ep: u32,
    pub gp: u32,
    pub pp: u32,
}

#[derive(Debug, Clone)]
pub struct HpView {
    pub max: u32,
    pub current: u32,
    pub temporary: u32,
}

/// Builds the sheet view from a stored row.
pub fn build_sheet_view(row: &CharacterRow) -> Result<SheetView, anyhow::Error> {
    let sheet = row.sheet()?;
    build_view(row.id, row.revision, &sheet)
}

/// Builds the view model from id/revision/sheet.
pub fn build_view(id: i64, revision: i64, sheet: &Sheet) -> Result<SheetView, anyhow::Error> {
    let d: Derived = derive::derive(sheet);
    let ability_rows = Ability::ALL
        .iter()
        .map(|a| {
            let key = format!("ability_mod.{}", a.as_str());
            AbilityRow {
                ability: a.as_str(),
                score: sheet.abilities.get(*a),
                mod_cell: stat_cell(
                    &key,
                    a.as_str(),
                    Some(fmt_i32(d.ability_mods[a.index()])),
                    sheet,
                ),
            }
        })
        .collect();

    let mut stat_cells = vec![
        stat_cell(
            "proficiency_bonus",
            "Proficiency",
            Some(fmt_i32(d.proficiency_bonus)),
            sheet,
        ),
        stat_cell(
            "initiative",
            "Initiative",
            Some(fmt_i32(d.initiative)),
            sheet,
        ),
        stat_cell(
            "armor_class",
            "Armor class",
            Some(d.armor_class.to_string()),
            sheet,
        ),
        stat_cell(
            "spell_save_dc",
            // RAW the DC is per class/spell; as one displayed stat we show
            // the highest (review finding #28) — per-class cells are M4+.
            "Spell save DC (highest)",
            d.spell_save_dc.map(|v| v.to_string()),
            sheet,
        ),
        stat_cell(
            "spell_attack_bonus",
            "Spell attack",
            d.spell_attack_bonus.map(fmt_i32),
            sheet,
        ),
        stat_cell(
            "carrying_capacity",
            "Carrying capacity (lb)",
            Some(d.carrying_capacity.to_string()),
            sheet,
        ),
    ];
    for (i, slots) in d.spell_slots.iter().enumerate() {
        let key = format!("spell_slots.{}", i + 1);
        stat_cells.push(stat_cell(
            &key,
            &format!("Spell slots {}-level", i + 1),
            Some(slots.to_string()),
            sheet,
        ));
    }

    let skill_rows = Skill::ALL
        .iter()
        .map(|s| {
            let key = format!("skill_mod.{}", s.as_str());
            let prof = sheet
                .skills
                .get(s)
                .map(|p| p.as_str().to_string())
                .unwrap_or_else(|| "none".to_string());
            SkillRow {
                skill: s.as_str(),
                proficiency: prof,
                mod_cell: stat_cell(&key, s.as_str(), Some(fmt_i32(d.skill_mods[s])), sheet),
            }
        })
        .collect();

    let attacks = sheet
        .attacks
        .iter()
        .enumerate()
        .map(|(i, row)| {
            let key = format!("attacks.{i}.bonus");
            let computed = d.attack_bonuses.get(i).copied().map(fmt_i32);
            let cell = stat_cell(&key, &row.name, computed, sheet);
            AttackView {
                name: row.name.clone(),
                ability: row.ability.as_str().to_string(),
                proficient: row.proficient,
                damage: row.damage.clone(),
                bonus_cell: cell,
            }
        })
        .collect();

    let carrying_note = match sheet.ruleset {
        Ruleset::V2014 => d
            .encumbrance
            .map(|e| {
                format!(
                    "encumbrance variant: encumbered above {} lb, heavily above {} lb",
                    e.lightly, e.heavily
                )
            })
            .unwrap_or_default(),
        Ruleset::V2024 => d
            .lift_drag
            .map(|l| format!("lift/drag up to {l} lb"))
            .unwrap_or_default(),
    };

    Ok(SheetView {
        id,
        name: sheet.name.clone(),
        ruleset: sheet.ruleset.as_str(),
        revision,
        level: d.total_level,
        classes: sheet
            .classes
            .iter()
            .map(|c| {
                let sub = c
                    .subclass
                    .as_ref()
                    .map(|s| format!(" ({})", s.to_key()))
                    .unwrap_or_default();
                format!("{} {}{}", c.class.to_key(), c.level, sub)
            })
            .collect(),
        species: sheet.species.as_ref().map(|r| r.to_key()),
        background: sheet.background.as_ref().map(|r| r.to_key()),
        ability_rows,
        stat_cells,
        skill_rows,
        attacks,
        spells: sheet.spells.iter().map(|r| r.to_key()).collect(),
        features: sheet.features.iter().map(|r| r.to_key()).collect(),
        inventory: sheet
            .inventory
            .iter()
            .map(|i| InventoryView {
                item: i.item.to_key(),
                qty: i.qty,
                notes: i.notes.clone(),
                weight: i.weight_lb,
            })
            .collect(),
        currency: CurrencyView {
            cp: sheet.currency.cp,
            sp: sheet.currency.sp,
            ep: sheet.currency.ep,
            gp: sheet.currency.gp,
            pp: sheet.currency.pp,
        },
        hit_points: HpView {
            max: sheet.hit_points.max,
            current: sheet.hit_points.current,
            temporary: sheet.hit_points.temporary,
        },
        speed: sheet.speed,
        inspiration: sheet.inspiration,
        death_saves: (sheet.death_saves.successes, sheet.death_saves.failures),
        carrying_note,
        notes: sheet.notes.clone(),
    })
}

/// The JSON snapshot served by `GET /characters/{id}/sheet.json` (the offline
/// foundation's last-loaded sheet, ADR-005).
#[derive(Debug, Serialize)]
pub struct SheetJsonResponse {
    pub character_id: i64,
    pub revision: i64,
    pub sheet: Value,
    pub derived: DerivedJson,
}

#[derive(Debug, Serialize)]
pub struct DerivedJson {
    pub ruleset: String,
    pub total_level: u8,
    pub proficiency_bonus: i32,
    pub initiative: i32,
    pub armor_class: i32,
    pub spell_save_dc: Option<i32>,
    pub spell_attack_bonus: Option<i32>,
    pub spell_slots: [u32; 9],
    pub carrying_capacity: u32,
    pub total_load: Option<u32>,
    pub encumbrance: Option<(u32, u32)>,
    pub lift_drag: Option<u32>,
    pub ability_mods: [i32; 6],
    pub skill_mods: Vec<(String, i32)>,
    pub attack_bonuses: Vec<i32>,
}

pub fn build_sheet_json(row: &CharacterRow) -> Result<SheetJsonResponse, anyhow::Error> {
    let sheet = row.sheet()?;
    let d = derive::derive(&sheet);
    Ok(SheetJsonResponse {
        character_id: row.id,
        revision: row.revision,
        sheet: serde_json::to_value(&sheet)?,
        derived: DerivedJson {
            ruleset: sheet.ruleset.as_str().to_string(),
            total_level: d.total_level,
            proficiency_bonus: d.proficiency_bonus,
            initiative: d.initiative,
            armor_class: d.armor_class,
            spell_save_dc: d.spell_save_dc,
            spell_attack_bonus: d.spell_attack_bonus,
            spell_slots: d.spell_slots,
            carrying_capacity: d.carrying_capacity,
            total_load: d.total_load,
            encumbrance: d.encumbrance.map(|e| (e.lightly, e.heavily)),
            lift_drag: d.lift_drag,
            ability_mods: d.ability_mods,
            skill_mods: d
                .skill_mods
                .iter()
                .map(|(s, m)| (s.as_str().to_string(), *m))
                .collect(),
            attack_bonuses: d.attack_bonuses.clone(),
        },
    })
}
