//! Parsing of the character create/edit form (urlencoded multi-value fields)
//! into a validated `Sheet`. Used by `POST /characters` and
//! `POST /characters/{id}` — and, for offline sync, by the `form:update`
//! patch, so both paths apply exactly the same validation.
//!
//! Field naming: repeated rows use parallel arrays (`class_ref[]`,
//! `class_level[]`, …); skills use one select per skill (`skill_<name>`);
//! spells/features are one `name|source` per line in a textarea.

use dnd_companion_core::Ruleset;
use dnd_companion_core::abilities::{self, AbilityMethod};
use dnd_companion_core::ruleref::RuleRef;
use dnd_companion_core::sheet::{
    Abilities, Ability, AbilityScore, AttackRow, ClassEntry, Currency, DeathSaves, HitPoints,
    InventoryItem, Proficiency, Sheet, Skill,
};

/// Collects the values of one field name, preserving order.
fn values<'a>(fields: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    fields
        .iter()
        .filter(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn one(fields: &[(String, String)], name: &str) -> String {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.trim().to_string())
        .unwrap_or_default()
}

/// Parses a score field (`score_str`, …) into a u8.
fn parse_score(fields: &[(String, String)], ability: Ability) -> Result<u8, String> {
    let raw = one(fields, &format!("score_{}", ability.as_str()));
    raw.parse::<u8>().map_err(|_| {
        format!(
            "ability score for {} must be a number 1-30",
            ability.as_str()
        )
    })
}

fn parse_opt_ref(raw: &str, field: &str, errors: &mut Vec<String>) -> Option<RuleRef> {
    if raw.is_empty() {
        return None;
    }
    match RuleRef::parse(raw) {
        Ok(r) => Some(r),
        Err(e) => {
            errors.push(format!("{field}: {e}"));
            None
        }
    }
}

fn parse_ref_lines(raw: &str, field: &str, errors: &mut Vec<String>) -> Vec<RuleRef> {
    raw.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .filter_map(|l| match RuleRef::parse(l) {
            Ok(r) => Some(r),
            Err(e) => {
                errors.push(format!("{field}: line '{l}': {e}"));
                None
            }
        })
        .collect()
}

/// Builds a sheet from form fields. `ruleset` is supplied by the caller
/// (creation: from the form's ruleset choice; update: from the stored row —
/// immutable). `existing` is the current sheet on edit (to preserve
/// overrides, which the big form does not edit).
pub fn parse_sheet_form(
    fields: &[(String, String)],
    ruleset: Ruleset,
    existing: Option<&Sheet>,
    creation_method: Option<AbilityMethod>,
) -> Result<Sheet, Vec<String>> {
    let mut errors: Vec<String> = Vec::new();

    let name = one(fields, "name");
    if name.is_empty() {
        errors.push("name is required".to_string());
    }

    let mut scores = [10u8; 6];
    for (i, ability) in Ability::ALL.iter().enumerate() {
        match parse_score(fields, *ability) {
            Ok(s) => scores[i] = s,
            Err(e) => errors.push(e),
        }
    }
    if let Some(method) = creation_method
        && errors.is_empty()
        && let Err(e) = abilities::validate_scores(method, &scores)
    {
        errors.push(e.to_string());
    }

    let mut sheet = match existing {
        Some(s) => s.clone(),
        None => Sheet::empty(ruleset, &name),
    };
    // The ruleset always comes from the caller (stored row / creation
    // choice), never re-read from arbitrary form input on update.
    sheet.ruleset = ruleset;
    sheet.name = name;
    sheet.abilities = Abilities {
        str: AbilityScore { score: scores[0] },
        dex: AbilityScore { score: scores[1] },
        con: AbilityScore { score: scores[2] },
        int: AbilityScore { score: scores[3] },
        wis: AbilityScore { score: scores[4] },
        cha: AbilityScore { score: scores[5] },
    };
    sheet.species = parse_opt_ref(&one(fields, "species"), "species", &mut errors);
    sheet.background = parse_opt_ref(&one(fields, "background"), "background", &mut errors);

    // Classes: parallel arrays.
    let class_refs = values(fields, "class_ref");
    let class_levels = values(fields, "class_level");
    let class_subs = values(fields, "class_subclass");
    let mut classes = Vec::new();
    for (i, cref) in class_refs.iter().enumerate() {
        let cref = cref.trim();
        if cref.is_empty() {
            continue;
        }
        let level_raw = class_levels.get(i).copied().unwrap_or("").trim();
        let level: u8 = match level_raw.parse() {
            Ok(l) if (1..=20).contains(&l) => l,
            _ => {
                errors.push(format!("class '{cref}': level must be 1-20"));
                continue;
            }
        };
        let class = match RuleRef::parse(cref) {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("class '{cref}': {e}"));
                continue;
            }
        };
        let sub_raw = class_subs.get(i).map(|s| s.trim()).unwrap_or("");
        let subclass = if sub_raw.is_empty() {
            None
        } else {
            match RuleRef::parse(sub_raw) {
                Ok(r) => Some(r),
                Err(e) => {
                    errors.push(format!("subclass '{sub_raw}': {e}"));
                    None
                }
            }
        };
        classes.push(ClassEntry {
            class,
            level,
            subclass,
        });
    }
    sheet.classes = classes;

    // Skills: one select per skill.
    let mut skills = std::collections::BTreeMap::new();
    for skill in Skill::ALL {
        let raw = one(fields, &format!("skill_{}", skill.as_str()));
        if let Some(p) = Proficiency::parse(&raw)
            && p != Proficiency::None
        {
            skills.insert(skill, p);
        }
    }
    sheet.skills = skills;

    sheet.spells = parse_ref_lines(&one(fields, "spells"), "spells", &mut errors);
    sheet.features = parse_ref_lines(&one(fields, "features"), "features", &mut errors);

    // Attacks: parallel arrays.
    let atk_names = values(fields, "attack_name");
    let atk_abilities = values(fields, "attack_ability");
    let atk_prof = values(fields, "attack_proficient"); // checkbox: present per row index via marker
    let atk_damages = values(fields, "attack_damage");
    let mut attacks = Vec::new();
    for (i, name) in atk_names.iter().enumerate() {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let ability = Ability::parse(atk_abilities.get(i).copied().unwrap_or("").trim())
            .unwrap_or(Ability::Str);
        // checkbox semantics: the row's proficient box submits "on" when checked
        let proficient = atk_prof
            .get(i)
            .map(|v| *v == "on" || *v == "true")
            .unwrap_or(false);
        let damage = atk_damages.get(i).copied().unwrap_or("").trim().to_string();
        attacks.push(AttackRow {
            name: name.to_string(),
            ability,
            proficient,
            damage,
        });
    }
    sheet.attacks = attacks;

    // Inventory: parallel arrays.
    let inv_refs = values(fields, "inv_ref");
    let inv_qtys = values(fields, "inv_qty");
    let inv_notes = values(fields, "inv_notes");
    let inv_weights = values(fields, "inv_weight");
    let mut inventory = Vec::new();
    for (i, iref) in inv_refs.iter().enumerate() {
        let iref = iref.trim();
        if iref.is_empty() {
            continue;
        }
        let item = match RuleRef::parse(iref) {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("inventory '{iref}': {e}"));
                continue;
            }
        };
        let qty: u32 = inv_qtys
            .get(i)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(1);
        let notes = inv_notes.get(i).copied().unwrap_or("").trim().to_string();
        let weight: Option<u32> = inv_weights.get(i).and_then(|v| {
            let t = v.trim();
            if t.is_empty() { None } else { t.parse().ok() }
        });
        inventory.push(InventoryItem {
            item,
            qty,
            notes,
            weight_lb: weight,
        });
    }
    sheet.inventory = inventory;

    // Currency / hp / misc scalars.
    let parse_u32 = |name: &str, errors: &mut Vec<String>| -> u32 {
        let raw = one(fields, name);
        if raw.is_empty() {
            0
        } else {
            match raw.parse::<u32>() {
                Ok(v) => v,
                Err(_) => {
                    errors.push(format!("{name} must be a non-negative number"));
                    0
                }
            }
        }
    };
    sheet.currency = Currency {
        cp: parse_u32("cur_cp", &mut errors),
        sp: parse_u32("cur_sp", &mut errors),
        ep: parse_u32("cur_ep", &mut errors),
        gp: parse_u32("cur_gp", &mut errors),
        pp: parse_u32("cur_pp", &mut errors),
    };
    sheet.hit_points = HitPoints {
        max: parse_u32("hp_max", &mut errors),
        current: parse_u32("hp_current", &mut errors),
        temporary: parse_u32("hp_temp", &mut errors),
    };
    let speed_raw = one(fields, "speed");
    sheet.speed = if speed_raw.is_empty() {
        None
    } else {
        match speed_raw.parse::<u32>() {
            Ok(v) => Some(v),
            Err(_) => {
                errors.push("speed must be a non-negative number".to_string());
                None
            }
        }
    };
    sheet.inspiration = fields
        .iter()
        .any(|(k, v)| k == "inspiration" && (v == "on" || v == "true"));
    let ds_success = one(fields, "death_successes");
    let ds_failures = one(fields, "death_failures");
    sheet.death_saves = DeathSaves {
        successes: ds_success.parse().unwrap_or(0),
        failures: ds_failures.parse().unwrap_or(0),
    };
    sheet.notes = fields
        .iter()
        .find(|(k, _)| k == "notes")
        .map(|(_, v)| v.clone())
        .unwrap_or_default();

    if !errors.is_empty() {
        return Err(errors);
    }
    sheet
        .validate()
        .map_err(|e| vec![format!("sheet validation failed: {e}")])?;
    Ok(sheet)
}

/// The ruleset chosen on the creation form (validated).
pub fn parse_ruleset_choice(fields: &[(String, String)]) -> Result<Ruleset, String> {
    let raw = one(fields, "ruleset");
    Ruleset::parse(&raw).ok_or_else(|| "ruleset must be 2014 or 2024".to_string())
}

/// The ability method chosen on the creation form.
pub fn parse_ability_method(fields: &[(String, String)]) -> AbilityMethod {
    AbilityMethod::parse(&one(fields, "ability_method")).unwrap_or(AbilityMethod::Manual)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnd_companion_core::Ruleset;

    fn fields(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_a_full_form() {
        let f = fields(&[
            ("name", "Test Rogue"),
            ("ruleset", "2024"),
            ("ability_method", "point_buy"),
            ("score_str", "8"),
            ("score_dex", "15"),
            ("score_con", "14"),
            ("score_int", "13"),
            ("score_wis", "12"),
            ("score_cha", "10"),
            ("species", "elf|phb"),
            ("background", "urchin|phb"),
            ("class_ref", "rogue|phb"),
            ("class_level", "3"),
            ("class_subclass", "thief|phb"),
            ("skill_stealth", "expertise"),
            ("skill_perception", "proficient"),
            ("spells", "fireball|phb\n\nshield|phb"),
            ("features", "sneak attack|phb"),
            ("attack_name", "Shortsword"),
            ("attack_ability", "dex"),
            ("attack_proficient", "on"),
            ("attack_damage", "1d6+2 piercing"),
            ("inv_ref", "longsword|phb"),
            ("inv_qty", "1"),
            ("inv_notes", ""),
            ("inv_weight", "3"),
            ("cur_gp", "15"),
            ("hp_max", "24"),
            ("hp_current", "20"),
            ("speed", "30"),
            ("inspiration", "on"),
            ("notes", "hello"),
        ]);
        let sheet =
            parse_sheet_form(&f, Ruleset::V2024, None, Some(AbilityMethod::PointBuy)).unwrap();
        assert_eq!(sheet.name, "Test Rogue");
        assert_eq!(sheet.abilities.dex.score, 15);
        assert_eq!(sheet.species.unwrap().to_key(), "elf|phb");
        assert_eq!(sheet.classes.len(), 1);
        assert_eq!(sheet.classes[0].level, 3);
        assert_eq!(sheet.skills[&Skill::Stealth], Proficiency::Expertise);
        assert_eq!(sheet.spells.len(), 2);
        assert!(sheet.attacks[0].proficient);
        assert_eq!(sheet.inventory[0].weight_lb, Some(3));
        assert_eq!(sheet.currency.gp, 15);
        assert_eq!(sheet.speed, Some(30));
        assert!(sheet.inspiration);
        assert_eq!(sheet.notes, "hello");
    }

    #[test]
    fn rejects_bad_refs_and_scores() {
        let f = fields(&[
            ("name", "X"),
            ("score_str", "abc"),
            ("species", "<bad>|phb"),
            ("class_ref", "wizard|phb"),
            ("class_level", "0"),
        ]);
        let errs = parse_sheet_form(&f, Ruleset::V2014, None, None).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("str")));
        assert!(errs.iter().any(|e| e.contains("species")));
        assert!(errs.iter().any(|e| e.contains("level")));
    }

    #[test]
    fn point_buy_method_is_enforced_on_creation() {
        // 15,15,15,15,15,15 costs 45 > 27
        let f = fields(&[
            ("name", "X"),
            ("ability_method", "point_buy"),
            ("score_str", "15"),
            ("score_dex", "15"),
            ("score_con", "15"),
            ("score_int", "15"),
            ("score_wis", "15"),
            ("score_cha", "15"),
        ]);
        let errs =
            parse_sheet_form(&f, Ruleset::V2024, None, Some(AbilityMethod::PointBuy)).unwrap_err();
        assert!(errs.iter().any(|e| e.contains("budget")));
    }

    #[test]
    fn ruleset_from_form_choice() {
        assert_eq!(
            parse_ruleset_choice(&fields(&[("ruleset", "2014")])).unwrap(),
            Ruleset::V2014
        );
        assert!(parse_ruleset_choice(&fields(&[("ruleset", "1999")])).is_err());
    }
}
