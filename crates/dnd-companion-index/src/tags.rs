//! `{@tag …}` rendering-tag stripping: converts 5e.tools entry text to
//! plain display text for the index (spec §5.3).
//!
//! Ingested 5etools JSON is untrusted input (spec §8, CWE-94): tags are
//! never rendered as HTML by this app, and the stripped output never
//! keeps raw entity markup — it is plain text for FTS5 and (in M4) the
//! LLM context. The rules mirror 5e.tools' own plain-text rendering
//! (`Renderer.tag.getStripped` in the site's `js/render.js`):
//!
//! - default: the first `|`-separated segment (the display text), or `""`;
//! - a handful of tags whose site rendering differs (`dc`, `scaledice`,
//!   `scaledamage`, `atk`, and the fixed standalone tags) get their
//!   site-known display form;
//! - tags may nest (`{@note …{@dice 1d6}…}`); the display segment is
//!   stripped recursively.
//!
//! Bounds are enforced at every step (CWE-94: untrusted data, size
//! limits): a tag longer than [`MAX_TAG_SPAN`] is emitted literally
//! (never a runaway scan), and nesting deeper than [`MAX_TAG_DEPTH`]
//! stops stripping inside the display segment.

/// Maximum characters scanned for a tag's closing brace.
const MAX_TAG_SPAN: usize = 4_096;
/// Maximum tag nesting depth inside a display segment.
const MAX_TAG_DEPTH: usize = 16;

/// Strips all `{@…}` tags from `input`, replacing each with its display
/// text. Output is bounded to roughly `input.len()` plus separators.
pub fn strip_tags(input: &str) -> String {
    strip_bounded(input, 0)
}

fn strip_bounded(input: &str, depth: usize) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'@' {
            let Some((tag_name, content, end)) = scan_tag(input, i) else {
                // Unterminated tag: keep the brace literally and move on.
                out.push('{');
                i += 1;
                continue;
            };
            let display = display_text(&tag_name, content, depth);
            out.push_str(&display);
            i = end;
        } else {
            let ch = input[i..].chars().next().unwrap_or('{');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Finds the tag starting at `start` (`{@`), returning
/// `(tag name, content, index just past the closing brace)`.
/// Nested braces belong to the tag (site tags nest); the span is bounded.
fn scan_tag(input: &str, start: usize) -> Option<(String, &str, usize)> {
    let bytes = input.as_bytes();
    let mut i = start + 2; // past "{@"
    let mut depth = 1usize;
    let limit = (start + MAX_TAG_SPAN).min(bytes.len());
    while i < limit {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    let inner = &input[start + 2..i];
                    let (name, content) = split_tag(inner);
                    return Some((name, content, i + 1));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Splits `name content…` on the first run of whitespace.
fn split_tag(inner: &str) -> (String, &str) {
    let trimmed_start = inner.trim_start();
    let Some(split) = trimmed_start.find(char::is_whitespace) else {
        return (trimmed_start.to_string(), "");
    };
    let name = trimmed_start[..split].to_string();
    let content = trimmed_start[split..].trim_start();
    (name, content)
}

/// `Renderer.splitTagByPipe` (`Renderer._splitByPipeBase("@")` in the
/// site's `js/render.js`): splits tag content on `|` **only at `{@`
/// nesting depth 0** — pipes inside nested tags belong to the nested
/// tag. An escaped `\|` stays literal; the final segment is pushed only
/// when non-empty, exactly like the site.
fn split_tag_by_pipe(content: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            // `{` followed by `@` opens a nested tag (site: `char2 ===
            // leadingCharacter`); the `@` needs no separate step.
            b'{' if bytes.get(i + 1) == Some(&b'@') => {
                depth += 1;
                i += 2;
                continue;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
            }
            // Escaped `\|` is a literal pipe (site: `char0 === "\\"`).
            b'|' if depth == 0 && i > 0 && bytes[i - 1] == b'\\' => {}
            b'|' if depth == 0 => {
                out.push(&content[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let last = &content[start..];
    if !last.is_empty() {
        out.push(last);
    }
    out
}

/// The display text for one tag, mirroring the site's plain-text rules.
fn display_text(tag: &str, content: &str, depth: usize) -> String {
    let segments: Vec<&str> = split_tag_by_pipe(content)
        .iter()
        .map(|s| s.trim())
        .collect();
    let first = segments.first().copied().unwrap_or("");
    let raw = match tag {
        // `DC ${displayText || dcText}` (site: TagDc._getStripped) — the
        // display text (segment 1) wins when present.
        "dc" => {
            let dc = segments
                .get(1)
                .filter(|s| !s.is_empty())
                .or(segments.first().filter(|s| !s.is_empty()))
                .copied()
                .unwrap_or("");
            if dc.is_empty() {
                String::new()
            } else {
                format!("DC {dc}")
            }
        }
        // scaledice/scaledamage: the site uses the display text (5th),
        // else the per-scale value (3rd), else the base value.
        "scaledice" | "scaledamage" => [segments.get(4), segments.get(2)]
            .into_iter()
            .flatten()
            .find(|s| !s.is_empty())
            .copied()
            .unwrap_or(first)
            .to_string(),
        // {@hit 7} → "+7" (site: _TagDiceFlavor "@hit" — the display text
        // (segment 1) wins, else a non-negative number gets an explicit
        // sign; non-numeric rolls stay raw).
        "hit" => {
            if let Some(display) = segments.get(1).filter(|s| !s.is_empty()) {
                display.to_string()
            } else if let Ok(n) = first.parse::<f64>() {
                if n >= 0.0 {
                    format!("+{n}")
                } else {
                    n.to_string()
                }
            } else {
                first.to_string()
            }
        }
        // Attack tags: full names + the site's trailing colon,
        // "mw,rw" → "Melee or Ranged Weapon Attack:". (The site's
        // attackTagToFull dedups letters across groups, which only
        // diverges for mixed-kind combos like "mw,rs" — Rust's cleaner
        // per-group form is kept; noted difference, review finding #40.)
        "atk" | "atkr" => attack_to_full(content).unwrap_or_else(|| first.to_string()),
        // {@recharge 5} → "(Recharge 5–6)" (site: _TagDiceFlavor
        // "recharge" — en dash, no suffix at 6, "?" for non-numeric).
        "recharge" => {
            let roll = segments.first().copied().unwrap_or("");
            let n = if roll.is_empty() {
                Some(6)
            } else {
                roll.parse::<i64>().ok()
            };
            match n {
                Some(n) if n < 6 => format!("(Recharge {n}\u{2013}6)"),
                Some(n) => format!("(Recharge {n})"),
                None => "(Recharge ?)".to_string(),
            }
        }
        // Standalone tags with fixed display forms.
        "h" if content.is_empty() => "Hit: ".to_string(),
        // The site's miss tag is {@m} (TagMissText), not "miss".
        "m" if content.is_empty() => "Miss: ".to_string(),
        "hom" if content.is_empty() => "Hit or Miss: ".to_string(),
        "trigger" if content.is_empty() => "Trigger: ".to_string(),
        "response" if content.is_empty() => "Response:".to_string(),
        "success" if content.is_empty() => "Success:".to_string(),
        "failure" if content.is_empty() => "Failure:".to_string(),
        // `${Parser.attAbvToFull(text)} Saving Throw:` (site: TagActSave)
        // — the ability abbreviation maps to its full name; unknown
        // abbreviations pass through raw.
        "actSave" => {
            let ability = match first {
                "str" => "Strength",
                "dex" => "Dexterity",
                "con" => "Constitution",
                "int" => "Intelligence",
                "wis" => "Wisdom",
                "cha" => "Charisma",
                other => other,
            };
            if ability.is_empty() {
                "Saving Throw:".to_string()
            } else {
                format!("{ability} Saving Throw:")
            }
        }
        "actSaveSuccess" if content.is_empty() => "Success:".to_string(),
        "actSaveFail" if content.is_empty() => "Failure:".to_string(),
        "yourSpellCastingAbility" if content.is_empty() => "your spellcasting ability".to_string(),
        "hitYourSpellAttack" if content.is_empty() => "your spell attack modifier".to_string(),
        "dcYourSpellSave" if content.is_empty() => "your spell save DC".to_string(),
        "coinflip" if content.is_empty() => "flip a coin".to_string(),
        // Default: the display text is the first segment.
        _ => first.to_string(),
    };
    if depth >= MAX_TAG_DEPTH {
        raw
    } else {
        strip_bounded(&raw, depth + 1)
    }
}

/// `Renderer.attackTagToFull`: `mw` → "Melee Weapon Attack:", etc.
/// (the site's form carries a trailing colon); a comma list shares the
/// kind when all parts agree ("mw,rw" → "Melee or Ranged Weapon
/// Attack:"), else names are joined with " or ".
fn attack_to_full(content: &str) -> Option<String> {
    let mut ranges: Vec<&str> = Vec::new();
    let mut kinds: Vec<&str> = Vec::new();
    for part in content.split(',').map(str::trim) {
        let (range, kind) = match part {
            "mw" => ("Melee", "Weapon Attack"),
            "rw" => ("Ranged", "Weapon Attack"),
            "ms" => ("Melee", "Spell Attack"),
            "rs" => ("Ranged", "Spell Attack"),
            _ => return None,
        };
        if !ranges.contains(&range) {
            ranges.push(range);
        }
        kinds.push(kind);
    }
    let kind = if kinds.windows(2).all(|w| w[0] == w[1]) {
        kinds[0]
    } else {
        "Attack"
    };
    Some(format!("{} {}:", ranges.join(" or "), kind))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_rule_is_the_first_pipe_segment() {
        assert_eq!(strip_tags("{@condition Blinded|PHB}"), "Blinded");
        assert_eq!(strip_tags("{@dice 8d6}"), "8d6");
        assert_eq!(strip_tags("{@hit +7}"), "+7");
        assert_eq!(strip_tags("{@spell fireball|phb}"), "fireball");
        assert_eq!(
            strip_tags("makes a {@skill Athletics|phb} check"),
            "makes a Athletics check"
        );
        assert_eq!(
            strip_tags("{@filter 5th-level spells|spells|level=5}"),
            "5th-level spells"
        );
    }

    #[test]
    fn special_tags_follow_the_sites_plain_text_forms() {
        assert_eq!(strip_tags("a {@dc 15} save"), "a DC 15 save");
        assert_eq!(strip_tags("{@dc |15}"), "DC 15");
        assert_eq!(strip_tags("{@scaledamage 4d6|5th|1d6|cantrip|8d6}"), "8d6");
        assert_eq!(strip_tags("{@scaledamage 4d6|5th|1d6}"), "1d6");
        assert_eq!(strip_tags("{@atk mw}"), "Melee Weapon Attack:");
        assert_eq!(strip_tags("{@atk rw}"), "Ranged Weapon Attack:");
        assert_eq!(strip_tags("{@atk ms}"), "Melee Spell Attack:");
        assert_eq!(strip_tags("{@atk rs}"), "Ranged Spell Attack:");
        assert_eq!(strip_tags("{@atk mw,rw}"), "Melee or Ranged Weapon Attack:");
        assert_eq!(strip_tags("{@h}"), "Hit: ");
        assert_eq!(
            strip_tags("{@h}18 piercing damage"),
            "Hit: 18 piercing damage"
        );
        assert_eq!(
            strip_tags("{@yourSpellCastingAbility}"),
            "your spellcasting ability"
        );
    }

    #[test]
    fn nested_tags_strip_recursively() {
        assert_eq!(strip_tags("{@note {@dice 1d6} damage}"), "1d6 damage");
        assert_eq!(
            strip_tags("uses {@hit +5} and {@note {@dc 12}}"),
            "uses +5 and DC 12"
        );
    }

    #[test]
    fn unknown_and_argless_tags_degrade_to_empty() {
        assert_eq!(strip_tags("{@someFutureTag}"), "");
        assert_eq!(strip_tags("a{@unknownTag}b"), "ab");
    }

    #[test]
    fn unterminated_tag_is_kept_literally_and_bounded() {
        assert_eq!(strip_tags("{@unterminated text"), "{@unterminated text");
        // A very long unterminated tag must not swallow the whole input.
        let long = format!("{{@x{}end", "y".repeat(10_000));
        assert!(strip_tags(&long).starts_with("{@x"));
    }

    #[test]
    fn no_tags_is_untouched() {
        assert_eq!(strip_tags("plain text, no tags"), "plain text, no tags");
        assert_eq!(strip_tags(""), "");
    }

    #[test]
    fn per_tag_fidelity_matches_the_site_strings() {
        // #40: {@dc X|display} prefers the display text (site: TagDc).
        assert_eq!(strip_tags("a {@dc 15|Hard DC} save"), "a DC Hard DC save");
        assert_eq!(strip_tags("{@dc 15}"), "DC 15");
        assert_eq!(strip_tags("{@dc |15}"), "DC 15");
        // #40: the site's miss tag is {@m} (TagMissText) → "Miss: ".
        assert_eq!(strip_tags("{@m}"), "Miss: ");
        // #40: {@actSave <abv>} renders the full ability
        // (site: `${Parser.attAbvToFull(text)} Saving Throw:`).
        assert_eq!(strip_tags("{@actSave con}"), "Constitution Saving Throw:");
        assert_eq!(strip_tags("{@actSave str}"), "Strength Saving Throw:");
        assert_eq!(strip_tags("{@actSave cha}"), "Charisma Saving Throw:");
        // #40: {@atk …} keeps the site's trailing colon.
        assert_eq!(strip_tags("{@atk mw}"), "Melee Weapon Attack:");
        // #40: {@hit 7} renders the explicit sign for non-negative numbers.
        assert_eq!(strip_tags("{@hit 7}"), "+7");
        assert_eq!(strip_tags("{@hit +7}"), "+7");
        assert_eq!(strip_tags("{@hit -2}"), "-2");
        assert_eq!(strip_tags("{@hit 1d4+2}"), "1d4+2");
    }

    #[test]
    fn nested_pipe_bearing_tags_strip_cleanly() {
        // The real 2014-data shape from the review finding: pipes that
        // belong to the *nested* {@book …} tags must not split the outer
        // {@note}'s display segment (the pre-fix naive split garbled
        // this into "…on {@book Customizing a Background" and leaked
        // raw markup; site: Renderer.splitTagByPipe is depth-aware).
        let nested = "{@note See the section on {@book Customizing a Background|PHB|4|Customizing a Background} in the {@book Player's Handbook|PHB} for more information.}";
        assert_eq!(
            strip_tags(nested),
            "See the section on Customizing a Background in the Player's Handbook for more information."
        );
        assert!(!strip_tags(nested).contains("{@"));

        // Depth-aware split details, mirroring _splitByPipeBase("@"):
        let (name, content) = split_tag("note a|b|c");
        assert_eq!((name.as_str(), content), ("note", "a|b|c"));
        assert_eq!(split_tag_by_pipe("a|b|c"), ["a", "b", "c"]);
        // pipes inside nested tags stay in the segment:
        assert_eq!(split_tag_by_pipe("a {@b x|y} c|d"), ["a {@b x|y} c", "d"]);
        // escaped pipe stays literal:
        assert_eq!(split_tag_by_pipe(r"a\|b"), [r"a\|b"]);
        // the final empty segment is dropped (site: `if (curStr) out.push`):
        assert_eq!(split_tag_by_pipe("a|"), ["a"]);
        // a leading empty segment is kept:
        assert_eq!(split_tag_by_pipe("|a"), ["", "a"]);
    }

    #[test]
    fn stray_brace_is_fine() {
        assert_eq!(strip_tags("set {x} braces"), "set {x} braces");
        assert_eq!(strip_tags("ends with {"), "ends with {");
    }
}
