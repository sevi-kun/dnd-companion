//! The derived-stat engine: everything computed from a sheet, per ruleset
//! (spec §4.3). Computed values are **never stored** in `sheet_json` — this
//! module derives them on demand; `Sheet::overrides` holds only the manual
//! exceptions (see `patch.rs` for the canonical field keys).
//!
//! Ruleset differences encoded here (2014 vs 2024), all sourced from the
//! PHB of the respective edition:
//! - half-caster spell-slot progression: both editions' PHB class tables use
//!   `ceil(level/2)`; 2014 additionally grants no casting below class level 2
//!   (the `floor(level/2)` rounding belongs to the *multiclass* combination
//!   rule, not the class tables — see [`multiclass_half_level`]);
//! - carrying: both editions use capacity `15 × STR`; 2014 optionally
//!   tracks encumbrance (the PHB *variant* rule: `5 × STR`, `10 × STR`),
//!   while 2024 drops encumbrance and adds lifting/dragging at `30 × STR`.
//!
//! Everything else the engine computes (proficiency bonus, ability
//! modifiers, spell save DC formula, full-caster and warlock slot tables,
//! skill modifiers, static attack bonuses) is identical in both editions.
//!
//! Class data (which classes cast, with which ability, and the slot tables)
//! comes from a small built-in table of the PHB base classes. The rules index
//! (M3) will supersede it with indexed data; until then an **unknown** class
//! ref simply yields no class-derived value and the field stays manual —
//! nothing is guessed (spec §4.3).

use std::collections::BTreeMap;

use crate::ruleref::RuleRef;
use crate::ruleset::Ruleset;
use crate::sheet::{Ability, ClassEntry, Proficiency, Sheet, Skill};

/// `floor((score - 10) / 2)` — identical in both editions.
pub fn ability_modifier(score: u8) -> i32 {
    (score as i32 - 10).div_euclid(2)
}

/// Proficiency bonus by total character level (identical table in both
/// editions): +2 at 1st, +3 at 5th, +4 at 9th, +5 at 13th, +6 at 17th.
pub fn proficiency_bonus(total_level: u8) -> i32 {
    let level = total_level.min(crate::sheet::MAX_LEVEL) as i32;
    2 + (level - 1).max(0) / 4
}

/// How a class contributes spell slots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasterKind {
    /// No spellcasting.
    None,
    /// Full caster (bard, cleric, druid, sorcerer, wizard): the full table at
    /// the class's own level. Identical in both editions.
    Full,
    /// Half caster (paladin, ranger): edition-dependent progression, see
    /// [`half_caster_level`].
    Half,
    /// Warlock pact magic: slot level `min(ceil(level/2), 5)`, count 1/2/3/4
    /// by level band. Identical in both editions.
    Pact,
}

/// Built-in PHB base-class table (stopgap until the M3 rules index
/// supersedes it). Keyed by lowercase class name; only `phb`-sourced refs
/// match, so homebrew classes with the same name never collide with it.
pub struct ClassInfo {
    pub casting_ability: Option<Ability>,
    pub kind: CasterKind,
}

/// Looks up a class in the built-in PHB table. `None` = unknown → the
/// sheet leaves the affected fields manual.
pub fn class_info(class_ref: &RuleRef) -> Option<ClassInfo> {
    if !class_ref.source.eq_ignore_ascii_case("phb") {
        return None;
    }
    let (ability, kind) = match class_ref.name.to_ascii_lowercase().as_str() {
        "barbarian" => (None, CasterKind::None),
        "bard" => (Some(Ability::Cha), CasterKind::Full),
        "cleric" => (Some(Ability::Wis), CasterKind::Full),
        "druid" => (Some(Ability::Wis), CasterKind::Full),
        "fighter" => (None, CasterKind::None),
        "monk" => (None, CasterKind::None),
        "paladin" => (Some(Ability::Cha), CasterKind::Half),
        "ranger" => (Some(Ability::Wis), CasterKind::Half),
        "rogue" => (None, CasterKind::None),
        "sorcerer" => (Some(Ability::Cha), CasterKind::Full),
        "warlock" => (Some(Ability::Cha), CasterKind::Pact),
        "wizard" => (Some(Ability::Int), CasterKind::Full),
        _ => return None,
    };
    Some(ClassInfo {
        casting_ability: ability,
        kind,
    })
}

/// Full-caster spell slots per caster level 1..=20, slot levels 1..=9.
/// Identical in the 2014 and 2024 PHB.
pub const FULL_CASTER_SLOTS: [[u32; 9]; 20] = [
    [2, 0, 0, 0, 0, 0, 0, 0, 0],
    [3, 0, 0, 0, 0, 0, 0, 0, 0],
    [4, 2, 0, 0, 0, 0, 0, 0, 0],
    [4, 3, 0, 0, 0, 0, 0, 0, 0],
    [4, 3, 2, 0, 0, 0, 0, 0, 0],
    [4, 3, 3, 0, 0, 0, 0, 0, 0],
    [4, 3, 3, 1, 0, 0, 0, 0, 0],
    [4, 3, 3, 2, 0, 0, 0, 0, 0],
    [4, 3, 3, 3, 1, 0, 0, 0, 0],
    [4, 3, 3, 3, 2, 0, 0, 0, 0],
    [4, 3, 3, 3, 2, 1, 0, 0, 0],
    [4, 3, 3, 3, 2, 1, 0, 0, 0],
    [4, 3, 3, 3, 2, 1, 1, 0, 0],
    [4, 3, 3, 3, 2, 1, 1, 0, 0],
    [4, 3, 3, 3, 2, 1, 1, 1, 0],
    [4, 3, 3, 3, 2, 1, 1, 1, 0],
    [4, 3, 3, 3, 2, 1, 1, 1, 1],
    [4, 3, 3, 3, 3, 1, 1, 1, 1],
    [4, 3, 3, 3, 3, 2, 1, 1, 1],
    [4, 3, 3, 3, 3, 2, 2, 1, 1],
];

/// Half-caster level for a class level, per the PHB class tables: both
/// editions use `ceil(level/2)`; 2014 additionally grants no casting below
/// class level 2 (→ 0). (The multiclass combination rounds half-caster
/// levels down in 2014 — a different rule, see [`multiclass_half_level`].)
pub fn half_caster_level(ruleset: Ruleset, class_level: u8) -> u8 {
    match ruleset {
        Ruleset::V2014 if class_level < 2 => 0,
        _ => class_level.div_ceil(2),
    }
}

/// A half-caster's contribution to the *combined multiclass* caster
/// level: 2014 rounds down, 2024 rounds up (PHB multiclass spellcasting
/// rule — distinct from the single-class class tables in
/// [`half_caster_level`]).
pub fn multiclass_half_level(ruleset: Ruleset, class_level: u8) -> u8 {
    match ruleset {
        Ruleset::V2014 => class_level / 2,
        Ruleset::V2024 => class_level.div_ceil(2),
    }
}

/// Warlock pact-magic slots for a warlock level: `(slot_level, count)`.
pub fn pact_slots(warlock_level: u8) -> (u8, u32) {
    let level = warlock_level.min(crate::sheet::MAX_LEVEL);
    let slot_level = level.div_ceil(2).min(5);
    let count = match level {
        1 => 1,
        2..=10 => 2,
        11..=16 => 3,
        _ => 4,
    };
    (slot_level, count)
}

/// Spell slots contributed by one class entry, as `[u32; 9]` (slot levels
/// 1..=9). Unknown classes contribute nothing (their slots stay manual
/// via overrides).
pub fn class_slots(ruleset: Ruleset, class_ref: &RuleRef, level: u8) -> [u32; 9] {
    let Some(info) = class_info(class_ref) else {
        return [0; 9];
    };
    match info.kind {
        CasterKind::None => [0; 9],
        CasterKind::Full => {
            let idx = (level.clamp(1, crate::sheet::MAX_LEVEL) - 1) as usize;
            FULL_CASTER_SLOTS[idx.min(19)]
        }
        CasterKind::Half => {
            let caster = half_caster_level(ruleset, level);
            if caster == 0 {
                [0; 9]
            } else {
                FULL_CASTER_SLOTS[(caster - 1).min(19) as usize]
            }
        }
        CasterKind::Pact => {
            let (slot_level, count) = pact_slots(level);
            let mut out = [0; 9];
            out[(slot_level - 1) as usize] = count;
            out
        }
    }
}

/// 2014 encumbrance thresholds under the PHB's optional encumbrance
/// *variant* rule (the core 2014 rule is capacity only): lightly encumbered
/// above `5 × STR`, heavily above `10 × STR`. 2024 drops encumbrance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Encumbrance {
    pub lightly: u32,
    pub heavily: u32,
}

/// Everything derived from a sheet. This is what the UI renders as
/// "computed" values; `Sheet::overrides` can replace any of the scalar
/// fields (the UI then flags the field as edited and tooltips the computed
/// value).
#[derive(Debug, Clone, PartialEq)]
pub struct Derived {
    pub total_level: u8,
    pub ability_scores: [u8; 6],
    pub ability_mods: [i32; 6],
    pub proficiency_bonus: i32,
    /// Initiative = DEX modifier (both editions).
    pub initiative: i32,
    /// Unarmored AC = 10 + DEX modifier (both editions); the sheet's real AC
    /// usually comes from armor — a manual override.
    pub armor_class: i32,
    pub spell_save_dc: Option<i32>,
    pub spell_attack_bonus: Option<i32>,
    /// Slots per spell level 1..=9 (index 0 = 1st level), summed over classes.
    pub spell_slots: [u32; 9],
    /// Carrying capacity in pounds: `15 × STR` (both editions).
    pub carrying_capacity: u32,
    /// Total carried load, when every inventory line has a weight.
    pub total_load: Option<u32>,
    /// 2014 only: encumbrance thresholds (optional variant rule).
    pub encumbrance: Option<Encumbrance>,
    /// 2024 only: lift/drag capacity (`30 × STR`).
    pub lift_drag: Option<u32>,
    /// Skill modifier per skill (ability mod + proficiency/expertise bonus).
    pub skill_mods: BTreeMap<Skill, i32>,
    /// Static computed attack bonus per attack row.
    pub attack_bonuses: Vec<i32>,
}

/// Derives all computed values from a sheet.
pub fn derive(sheet: &Sheet) -> Derived {
    let total_level = sheet.total_level().min(crate::sheet::MAX_LEVEL as u32) as u8;
    let scores = sheet.abilities.scores_array();
    let mods: [i32; 6] = scores.map(ability_modifier);
    let pb = proficiency_bonus(total_level);
    let dex_mod = mods[Ability::Dex.index()];
    let str = scores[Ability::Str.index()];

    // Spellcasting: 8 + PB + the best casting ability modifier among known
    // casting classes (formula identical in both editions). RAW, the DC is
    // per class/spell; as a single displayed stat we show the highest.
    let mut best_casting_mod: Option<i32> = None;
    // Slot tables. A single spellcasting class uses its own PHB class table
    // ([`class_slots`], which for half casters is ceil(level/2), 2014 gated
    // below level 2). With TWO OR MORE non-Pact spellcasting classes, the
    // multiclass rule applies instead: combine caster levels (full casters
    // contribute all levels; half casters per the multiclass rounding rule —
    // 2014 floor, 2024 ceil, see [`multiclass_half_level`]) and look the
    // shared table up ONCE. Pact classes are never combined; their pact
    // slots are tracked separately and summed on top in both cases.
    let mut slots = [0u32; 9];
    let mut pact = [0u32; 9];
    let mut caster_entries: Vec<&ClassEntry> = Vec::new();
    for entry in &sheet.classes {
        let Some(info) = class_info(&entry.class) else {
            continue;
        };
        if let Some(ability) = info.casting_ability {
            let m = mods[ability.index()];
            best_casting_mod = Some(best_casting_mod.map_or(m, |b: i32| b.max(m)));
        }
        match info.kind {
            CasterKind::None => {}
            CasterKind::Pact => {
                let ps = class_slots(sheet.ruleset, &entry.class, entry.level);
                for (i, sl) in ps.iter().enumerate() {
                    pact[i] += sl;
                }
            }
            CasterKind::Full | CasterKind::Half => caster_entries.push(entry),
        }
    }
    if caster_entries.len() <= 1 {
        // Single (or no) spellcasting class: its own class table.
        if let Some(entry) = caster_entries.first() {
            slots = class_slots(sheet.ruleset, &entry.class, entry.level);
        }
    } else {
        // Multiclass: combine caster levels, one shared-table lookup.
        let mut combined: u32 = 0;
        for entry in &caster_entries {
            let info = class_info(&entry.class).unwrap_or(ClassInfo {
                casting_ability: None,
                kind: CasterKind::None,
            });
            match info.kind {
                CasterKind::Full => combined += entry.level as u32,
                CasterKind::Half => {
                    combined += multiclass_half_level(sheet.ruleset, entry.level) as u32
                }
                _ => {}
            }
        }
        if combined > 0 {
            let idx = (combined.min(crate::sheet::MAX_LEVEL as u32) - 1) as usize;
            slots = FULL_CASTER_SLOTS[idx.min(19)];
        }
    }
    for (i, sl) in pact.iter().enumerate() {
        slots[i] += sl;
    }
    let spell_save_dc = best_casting_mod.map(|m| 8 + pb + m);
    let spell_attack_bonus = best_casting_mod.map(|m| pb + m);

    let skill_mods = Skill::ALL
        .into_iter()
        .map(|skill| {
            let base = mods[skill.ability().index()];
            let prof = match sheet.skills.get(&skill).copied().unwrap_or_default() {
                Proficiency::None => 0,
                Proficiency::Proficient => pb,
                Proficiency::Expertise => 2 * pb,
            };
            (skill, base + prof)
        })
        .collect();

    let attack_bonuses = sheet
        .attacks
        .iter()
        .map(|row| {
            let base = mods[row.ability.index()];
            base + if row.proficient { pb } else { 0 }
        })
        .collect();

    let carrying_capacity = 15 * str as u32;
    let total_load = if sheet.inventory.iter().all(|i| i.weight_lb.is_some()) {
        Some(
            sheet
                .inventory
                .iter()
                .map(|i| i.qty.saturating_mul(i.weight_lb.unwrap_or(0)))
                .sum(),
        )
    } else {
        None
    };
    let (encumbrance, lift_drag) = match sheet.ruleset {
        Ruleset::V2014 => (
            Some(Encumbrance {
                lightly: 5 * str as u32,
                heavily: 10 * str as u32,
            }),
            None,
        ),
        Ruleset::V2024 => (None, Some(30 * str as u32)),
    };

    Derived {
        total_level,
        ability_scores: scores,
        ability_mods: mods,
        proficiency_bonus: pb,
        initiative: dex_mod,
        armor_class: 10 + dex_mod,
        spell_save_dc,
        spell_attack_bonus,
        spell_slots: slots,
        carrying_capacity,
        total_load,
        encumbrance,
        lift_drag,
        skill_mods,
        attack_bonuses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sheet::{Abilities, AbilityScore, AttackRow, ClassEntry, HitPoints};

    fn sheet_2014() -> Sheet {
        let mut s = Sheet::empty(Ruleset::V2014, "A");
        s.abilities = Abilities {
            str: AbilityScore { score: 16 },
            dex: AbilityScore { score: 14 },
            con: AbilityScore { score: 12 },
            int: AbilityScore { score: 10 },
            wis: AbilityScore { score: 8 },
            cha: AbilityScore { score: 13 },
        };
        s
    }

    #[test]
    fn ability_modifier_table() {
        assert_eq!(ability_modifier(1), -5);
        assert_eq!(ability_modifier(8), -1);
        assert_eq!(ability_modifier(10), 0);
        assert_eq!(ability_modifier(11), 0);
        assert_eq!(ability_modifier(12), 1);
        assert_eq!(ability_modifier(30), 10);
    }

    #[test]
    fn proficiency_bonus_progression() {
        let expected = [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6];
        for (level, want) in expected.iter().enumerate() {
            assert_eq!(
                proficiency_bonus(level as u8 + 1),
                *want,
                "level {}",
                level + 1
            );
        }
    }

    #[test]
    fn full_caster_slots_2014_and_2024_agree() {
        // Full-caster slot table is identical in both editions.
        let mut wiz14 = sheet_2014();
        wiz14.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 5,
            subclass: None,
        });
        let mut wiz24 = Sheet::empty(Ruleset::V2024, "B");
        wiz24.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 5,
            subclass: None,
        });
        let d14 = derive(&wiz14);
        let d24 = derive(&wiz24);
        assert_eq!(d14.spell_slots, [4, 3, 2, 0, 0, 0, 0, 0, 0]);
        assert_eq!(d14.spell_slots, d24.spell_slots);
        // 5th-level wizard with INT 10: DC 8 + 3 + 0 = 11, attack +3.
        assert_eq!(d14.spell_save_dc, Some(11));
        assert_eq!(d14.spell_attack_bonus, Some(3));
    }

    #[test]
    fn half_caster_progression_differs_by_ruleset() {
        // PHB class tables: both editions use ceil(level/2); 2014 grants no
        // casting below class level 2. Values verified against the 2014 PHB
        // paladin/ranger tables and the (identical-from-2-on) 2024 tables.
        let phb_2014: [(u8, [u32; 9]); 5] = [
            (2, [2, 0, 0, 0, 0, 0, 0, 0, 0]),
            (3, [3, 0, 0, 0, 0, 0, 0, 0, 0]),
            (5, [4, 2, 0, 0, 0, 0, 0, 0, 0]),
            (9, [4, 3, 2, 0, 0, 0, 0, 0, 0]),
            (17, [4, 3, 3, 3, 1, 0, 0, 0, 0]),
        ];
        for (level, want) in phb_2014 {
            let mut p = sheet_2014();
            p.classes.push(ClassEntry {
                class: RuleRef::parse("paladin|phb").unwrap(),
                level,
                subclass: None,
            });
            assert_eq!(
                derive(&p).spell_slots,
                want,
                "2014 paladin level {level} must match the PHB table"
            );
            assert_eq!(
                class_slots(
                    Ruleset::V2014,
                    &RuleRef::parse("paladin|phb").unwrap(),
                    level
                ),
                want
            );
            // 2024: identical from class level 2 on, plus casting at level 1.
            let mut p24 = Sheet::empty(Ruleset::V2024, "P");
            p24.classes.push(ClassEntry {
                class: RuleRef::parse("paladin|phb").unwrap(),
                level,
                subclass: None,
            });
            assert_eq!(derive(&p24).spell_slots, want, "2024 paladin level {level}");
        }
        // 2014 level 1: no casting yet (gate), 2024 level 1: 2 x 1st-level.
        assert_eq!(
            class_slots(Ruleset::V2014, &RuleRef::parse("paladin|phb").unwrap(), 1),
            [0; 9]
        );
        assert_eq!(
            class_slots(Ruleset::V2024, &RuleRef::parse("paladin|phb").unwrap(), 1)[0],
            2
        );
        // exact spot checks
        assert_eq!(
            class_slots(Ruleset::V2014, &RuleRef::parse("ranger|phb").unwrap(), 2)[0],
            2
        );
        assert_eq!(
            class_slots(Ruleset::V2024, &RuleRef::parse("ranger|phb").unwrap(), 2)[0],
            2
        );
        assert_eq!(
            class_slots(Ruleset::V2014, &RuleRef::parse("ranger|phb").unwrap(), 3)[0],
            3
        );
        assert_eq!(
            class_slots(Ruleset::V2024, &RuleRef::parse("ranger|phb").unwrap(), 3)[0],
            3
        );
        assert_eq!(
            class_slots(Ruleset::V2024, &RuleRef::parse("ranger|phb").unwrap(), 5),
            [4, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            class_slots(Ruleset::V2014, &RuleRef::parse("ranger|phb").unwrap(), 5),
            [4, 2, 0, 0, 0, 0, 0, 0, 0]
        );
        // the multiclass rounding rule is a different function
        assert_eq!(multiclass_half_level(Ruleset::V2014, 5), 2);
        assert_eq!(multiclass_half_level(Ruleset::V2024, 5), 3);
        assert_eq!(half_caster_level(Ruleset::V2014, 5), 3);
    }

    #[test]
    fn warlock_pact_slots() {
        assert_eq!(pact_slots(1), (1, 1));
        assert_eq!(pact_slots(2), (1, 2));
        assert_eq!(pact_slots(5), (3, 2));
        assert_eq!(pact_slots(9), (5, 2));
        assert_eq!(pact_slots(11), (5, 3));
        assert_eq!(pact_slots(17), (5, 4));
        let wl = RuleRef::parse("warlock|phb").unwrap();
        let mut out = [0; 9];
        out[4] = 2; // 5th-level slots: 2 at warlock 9
        assert_eq!(class_slots(Ruleset::V2024, &wl, 9), out);
    }

    #[test]
    fn carrying_differs_by_ruleset() {
        let mut s = sheet_2014(); // STR 16
        let d14 = derive(&s);
        assert_eq!(d14.carrying_capacity, 240);
        assert_eq!(
            d14.encumbrance,
            Some(Encumbrance {
                lightly: 80,
                heavily: 160
            })
        );
        assert_eq!(d14.lift_drag, None);

        s.ruleset = Ruleset::V2024;
        let d24 = derive(&s);
        assert_eq!(d24.carrying_capacity, 240);
        assert_eq!(d24.encumbrance, None);
        assert_eq!(d24.lift_drag, Some(480));
    }

    #[test]
    fn total_load_only_when_all_weights_known() {
        let mut s = sheet_2014();
        assert_eq!(derive(&s).total_load, Some(0));
        s.inventory.push(crate::sheet::InventoryItem {
            item: RuleRef::parse("longsword|phb").unwrap(),
            qty: 1,
            notes: String::new(),
            weight_lb: Some(3),
        });
        assert_eq!(derive(&s).total_load, Some(3));
        s.inventory.push(crate::sheet::InventoryItem {
            item: RuleRef::parse("rope|phb").unwrap(),
            qty: 1,
            notes: String::new(),
            weight_lb: None,
        });
        assert_eq!(derive(&s).total_load, None);
    }

    #[test]
    fn skill_mods_and_attack_bonus_are_static() {
        let mut s = sheet_2014(); // DEX 14 (+2), CHA 13 (+1), level 1 -> PB +2
        s.classes.push(ClassEntry {
            class: RuleRef::parse("rogue|phb").unwrap(),
            level: 1,
            subclass: None,
        });
        s.skills.insert(Skill::Stealth, Proficiency::Expertise);
        s.skills.insert(Skill::Persuasion, Proficiency::Proficient);
        s.attacks.push(AttackRow {
            name: "Shortsword".into(),
            ability: Ability::Dex,
            proficient: true,
            damage: "1d6+2 piercing".into(),
        });
        s.attacks.push(AttackRow {
            name: "Unarmed".into(),
            ability: Ability::Str,
            proficient: false,
            damage: String::new(),
        });
        let d = derive(&s);
        assert_eq!(d.skill_mods[&Skill::Stealth], 2 + 2 * 2); // DEX +2, expertise +4
        assert_eq!(d.skill_mods[&Skill::Persuasion], 1 + 2); // CHA +1, prof +2
        assert_eq!(d.skill_mods[&Skill::Arcana], 0); // INT +0, not proficient
        assert_eq!(d.attack_bonuses, vec![2 + 2, 3]); // finesse-ish DEX + PB; STR +3 no prof
        assert_eq!(d.proficiency_bonus, 2);
        assert_eq!(d.initiative, 2);
        assert_eq!(d.armor_class, 12);
        // rogue has no casting ability -> no spell DC
        assert_eq!(d.spell_save_dc, None);
        let _ = HitPoints::default();
    }

    #[test]
    fn unknown_class_yields_no_derived_slots() {
        let mut s = Sheet::empty(Ruleset::V2024, "H");
        s.classes.push(ClassEntry {
            class: RuleRef::parse("artificer|tce").unwrap(),
            level: 5,
            subclass: None,
        });
        let d = derive(&s);
        assert_eq!(d.spell_slots, [0; 9]);
        assert_eq!(d.spell_save_dc, None);
        assert_eq!(d.total_level, 5);
    }

    #[test]
    fn class_info_requires_phb_source() {
        assert!(class_info(&RuleRef::parse("wizard|phb").unwrap()).is_some());
        assert!(class_info(&RuleRef::parse("wizard|homebrew").unwrap()).is_none());
        assert!(class_info(&RuleRef::parse("Wizard|PHB").unwrap()).is_some());
        assert!(class_info(&RuleRef::parse("dragon|mm").unwrap()).is_none());
    }

    #[test]
    fn multiclass_slots_combined_not_summed() {
        // RAW multiclass rule: wizard 3 + sorcerer 3 -> combined caster
        // level 6 -> shared table row 6 = [4, 3, 3] (NOT 8/4/0).
        let mut s = Sheet::empty(Ruleset::V2024, "M");
        s.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 3,
            subclass: None,
        });
        s.classes.push(ClassEntry {
            class: RuleRef::parse("sorcerer|phb").unwrap(),
            level: 3,
            subclass: None,
        });
        let d = derive(&s);
        assert_eq!(d.spell_slots, [4, 3, 3, 0, 0, 0, 0, 0, 0]);
        assert_eq!(d.total_level, 6);
        assert_eq!(d.proficiency_bonus, 3);
    }

    #[test]
    fn multiclass_half_caster_mix_per_edition() {
        // 2014: paladin 5 contributes floor(5/2)=2, wizard 5 contributes 5
        // -> combined 7 -> [4, 3, 3, 1].
        let mut s14 = Sheet::empty(Ruleset::V2014, "A");
        s14.classes.push(ClassEntry {
            class: RuleRef::parse("paladin|phb").unwrap(),
            level: 5,
            subclass: None,
        });
        s14.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 5,
            subclass: None,
        });
        assert_eq!(
            derive(&s14).spell_slots,
            [4, 3, 3, 1, 0, 0, 0, 0, 0],
            "2014 paladin 5 / wizard 5"
        );
        // 2024: paladin 5 contributes ceil(5/2)=3, wizard 5 -> combined 8
        // -> [4, 3, 3, 2].
        let mut s24 = Sheet::empty(Ruleset::V2024, "B");
        s24.classes.push(ClassEntry {
            class: RuleRef::parse("paladin|phb").unwrap(),
            level: 5,
            subclass: None,
        });
        s24.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 5,
            subclass: None,
        });
        assert_eq!(
            derive(&s24).spell_slots,
            [4, 3, 3, 2, 0, 0, 0, 0, 0],
            "2024 paladin 5 / wizard 5"
        );
    }

    #[test]
    fn pact_slots_stay_separate_in_multiclass() {
        // warlock 3 + wizard 3 (2024): combined caster level 3 -> [4, 2];
        // pact magic adds warlock 3 -> 2 x 2nd-level on top -> [4, 4].
        let mut s = Sheet::empty(Ruleset::V2024, "W");
        s.classes.push(ClassEntry {
            class: RuleRef::parse("warlock|phb").unwrap(),
            level: 3,
            subclass: None,
        });
        s.classes.push(ClassEntry {
            class: RuleRef::parse("wizard|phb").unwrap(),
            level: 3,
            subclass: None,
        });
        let d = derive(&s);
        assert_eq!(d.spell_slots, [4, 4, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(d.total_level, 6);
    }
}
