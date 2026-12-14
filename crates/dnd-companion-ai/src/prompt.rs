//! Backend-agnostic prompt assembly (ADR-006: lives here, in
//! `dnd-companion-ai`, so a future LLM backend changes nothing here).
//!
//! Assembles: system prompt (role, no-dice rule, citation format, tool
//! policy) + compact structured character-sheet block + retrieved rules
//! chunks with citations + conversation history window + the new user
//! message. Everything is size-capped; the sheet block is compact and
//! structured, never the raw JSON dump (spec §4.5).

use dnd_companion_core::sheet::Ability;
use dnd_companion_core::{Citation, Derived, Ruleset, Sheet};

use crate::client::ChatMessage;
use crate::ports::RetrievedChunk;

/// Max user/assistant messages kept from history (window).
pub const MAX_HISTORY_MESSAGES: usize = 20;
/// Max chars per history message content (truncated with a marker).
pub const MAX_HISTORY_MESSAGE_CHARS: usize = 4000;
/// Max chars of the user's new message (the route caps the body; the
/// loop truncates defensively).
pub const MAX_USER_MESSAGE_CHARS: usize = 4000;
/// Max total chars of the compact sheet block.
pub const MAX_SHEET_BLOCK_CHARS: usize = 4000;
/// Max rules chunks injected (no-tools mode) / referenced.
pub const MAX_RULES_CHUNKS: usize = 6;
/// Max chars of one chunk excerpt sent to the model.
pub const MAX_CHUNK_EXCERPT_CHARS: usize = 1500;

/// The system prompt. Hard rules baked in: never roll or simulate dice,
/// cite sources as `[Name|SOURCE]`, propose sheet changes only via the
/// tool (never claim they were applied), answer for the character's
/// ruleset.
pub fn system_prompt(ruleset: Ruleset, tools_enabled: bool, chunks: &[RetrievedChunk]) -> String {
    let mut p = format!(
        "You are the rules assistant built into dnd-companion, a self-hosted D&D app for a small \
         group. The active character uses the {ruleset} ruleset; answer per that ruleset and say \
         which edition a rule comes from when the two differ.\n\
         \n\
         Hard rules:\n\
         - You NEVER roll dice and never compute or simulate random outcomes. The players roll \
         physical dice. If a question needs a random result, state exactly what to roll and \
         let the user roll it; never produce a \"rolled\" number.\n\
         - Ground every rules claim in the rules index: call search_rules before answering \
         rules questions, and cite each source exactly as [Name|SOURCE] using the exact name and \
         source code of a retrieved entry (e.g. [Fireball|PHB]). Never invent a citation.\n\
         - Propose character-sheet changes ONLY through the propose_sheet_patch tool. A \
         proposal is never applied automatically; the user approves or rejects it in the UI. \
         Never claim a change was applied.\n\
         - Keep answers concise and plain-text (light markdown ok, no HTML).\n"
    );
    if tools_enabled {
        p.push_str(
            "\n\
             Tools: use search_rules to ground rules answers (cite hits as [Name|SOURCE]). \
             search_notes/read_note cover the group's shared campaign notes; write_note only \
             when the user explicitly asks for a note write — it requires approval. \
             propose_sheet_patch records a sheet-change proposal for the user to approve.\n",
        );
    } else {
        p.push_str(
            "\n\
             This model has no tool-calling capability, so no tools are offered. Answer from \
             the rules excerpts provided below (retrieved from the rules index for the user's \
             question) and cite them as [Name|SOURCE]. Say when you are unsure.\n",
        );
    }
    if !chunks.is_empty() {
        p.push_str("\nRules excerpts (from the index):\n");
        for c in chunks {
            p.push_str(&format!(
                "- [{}] ({}) — {}\n",
                c.ref_key(),
                c.entity_type,
                truncate(&c.excerpt, MAX_CHUNK_EXCERPT_CHARS)
            ));
        }
    }
    p
}

/// The compact, structured character-sheet block (never the raw JSON).
pub fn sheet_block(sheet: &Sheet, d: &Derived, revision: i64) -> String {
    let mut b = String::new();
    b.push_str(&format!(
        "Character sheet (ruleset {}, revision {}):\n",
        sheet.ruleset.as_str(),
        revision
    ));
    b.push_str(&format!("Name: {}\n", sheet.name));
    if let Some(sp) = &sheet.species {
        b.push_str(&format!("Species: {}\n", sp.to_key()));
    }
    if let Some(bg) = &sheet.background {
        b.push_str(&format!("Background: {}\n", bg.to_key()));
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
            })
            .collect();
        b.push_str(&format!("Classes: {}\n", classes.join(", ")));
    }
    b.push_str(&format!(
        "Level: {}; Proficiency bonus: {:+}; Initiative: {:+}; AC: {}; \
         HP: {}/{}{}; Speed: {}\n",
        d.total_level,
        d.proficiency_bonus,
        d.initiative,
        d.armor_class,
        sheet.hit_points.current,
        sheet.hit_points.max,
        if sheet.hit_points.temporary > 0 {
            format!(" (+{} temp)", sheet.hit_points.temporary)
        } else {
            String::new()
        },
        sheet
            .speed
            .map(|s| s.to_string())
            .unwrap_or_else(|| "—".into()),
    ));
    if let Some(dc) = d.spell_save_dc {
        b.push_str(&format!(
            "Spell save DC: {}; Spell attack: {:+}; ",
            dc,
            d.spell_attack_bonus.unwrap_or(0)
        ));
        let slots: Vec<String> = d
            .spell_slots
            .iter()
            .enumerate()
            .filter(|(_, n)| **n > 0)
            .map(|(i, n)| format!("{}×L{}", n, i + 1))
            .collect();
        b.push_str(&format!(
            "Spell slots: {}\n",
            if slots.is_empty() {
                "—".into()
            } else {
                slots.join(" ")
            }
        ));
    }
    let abilities: Vec<String> = Ability::ALL
        .iter()
        .map(|a| {
            format!(
                "{} {}({:+})",
                a.as_str(),
                sheet.abilities.get(*a),
                d.ability_mods[a.index()]
            )
        })
        .collect();
    b.push_str(&format!("Abilities: {}\n", abilities.join(" ")));
    let skills: Vec<String> = sheet
        .skills
        .iter()
        .map(|(s, p)| format!("{} {}", s.as_str(), p.as_str()))
        .collect();
    if !skills.is_empty() {
        b.push_str(&format!("Skills: {}\n", skills.join(", ")));
    }
    if !sheet.spells.is_empty() {
        let spells: Vec<String> = sheet.spells.iter().map(|r| r.to_key()).collect();
        b.push_str(&format!("Spells: {}\n", truncate(&spells.join(", "), 600)));
    }
    if !sheet.features.is_empty() {
        let feats: Vec<String> = sheet.features.iter().map(|r| r.to_key()).collect();
        b.push_str(&format!("Features: {}\n", truncate(&feats.join(", "), 600)));
    }
    if !sheet.overrides.is_empty() {
        let ov: Vec<String> = sheet
            .overrides
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        b.push_str(&format!(
            "Manual overrides: {}\n",
            truncate(&ov.join(", "), 300)
        ));
    }
    if !sheet.notes.is_empty() {
        b.push_str(&format!("Notes: {}\n", truncate(&sheet.notes, 400)));
    }
    truncate(&b, MAX_SHEET_BLOCK_CHARS)
}

/// Windows the history: the last `MAX_HISTORY_MESSAGES` user/assistant
/// messages, each content-truncated.
pub fn history_window(history: &[ChatMessage]) -> Vec<ChatMessage> {
    let mut msgs: Vec<&ChatMessage> = history
        .iter()
        .filter(|m| {
            matches!(
                m.role,
                crate::client::ChatRole::User | crate::client::ChatRole::Assistant
            ) && m.tool_calls.is_empty()
        })
        .collect();
    if msgs.len() > MAX_HISTORY_MESSAGES {
        msgs = msgs.split_at(msgs.len() - MAX_HISTORY_MESSAGES).1.to_vec();
    }
    msgs.into_iter()
        .map(|m| ChatMessage {
            content: truncate(&m.content, MAX_HISTORY_MESSAGE_CHARS),
            ..m.clone()
        })
        .collect()
}

/// Assembles the full message list for one turn. `system_override`
/// replaces the standard system prompt (used by the M4 wizard assist,
/// which has its own per-step prompt).
pub fn assemble(
    ruleset: Ruleset,
    tools_enabled: bool,
    system_override: Option<&str>,
    sheet: Option<(&Sheet, &Derived, i64)>,
    history: &[ChatMessage],
    pre_retrieved: &[RetrievedChunk],
    user_msg: &str,
) -> Vec<ChatMessage> {
    let chunks: Vec<RetrievedChunk> = pre_retrieved
        .iter()
        .take(MAX_RULES_CHUNKS)
        .cloned()
        .collect();
    let system = match system_override {
        Some(s) => s.to_string(),
        None => system_prompt(ruleset, tools_enabled, &chunks),
    };
    let mut messages = vec![ChatMessage::system(system)];
    if let Some((sheet, derived, revision)) = sheet {
        messages.push(ChatMessage::system(sheet_block(sheet, derived, revision)));
    }
    messages.extend(history_window(history));
    messages.push(ChatMessage::user(truncate(
        user_msg,
        MAX_USER_MESSAGE_CHARS,
    )));
    messages
}

/// Extracts candidate `[name|source]` citation refs from assistant text.
/// Each candidate is validated by the caller against the index before it
/// becomes a link (ARCHITECTURE §7); this only extracts the raw strings.
pub fn extract_citation_refs(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'['
            && let Some(close) = text[i + 1..].find(']')
        {
            let inner = &text[i + 1..i + 1 + close];
            if !inner.contains('[')
                && let Ok(r) = dnd_companion_core::RuleRef::parse(inner)
            {
                out.push((r.name, r.source));
            }
            i += 1 + close + 1;
            continue;
        }
        i += 1;
    }
    out
}

/// Validates candidate refs against the index via the `RulesSearch`
/// port; only resolved ones become citations.
pub async fn resolve_citations(
    ruleset: Ruleset,
    candidates: &[(String, String)],
    rules: &dyn crate::ports::RulesSearch,
) -> Vec<Citation> {
    let mut out = Vec::new();
    for (name, source) in candidates {
        if out.len() >= 12 {
            break;
        }
        match rules.resolve(ruleset, name, source).await {
            Ok(Some(c)) => {
                if !out.contains(&c) {
                    out.push(c);
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(%e, name, source, "citation resolution failed");
            }
        }
    }
    out
}

/// Bounds a string to `max` chars (char-boundary safe), with a marker.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ChatRole;
    use dnd_companion_core::patch::{FieldPatch, PatchOp, SheetPatch};
    use dnd_companion_core::sheet::ClassEntry;
    use serde_json::json;

    fn sheet_with_class() -> (Sheet, Derived) {
        let mut s = Sheet::empty(Ruleset::V2024, "Aria");
        s.classes.push(ClassEntry {
            class: dnd_companion_core::RuleRef::parse("wizard|phb").unwrap(),
            level: 3,
            subclass: None,
        });
        s.spells
            .push(dnd_companion_core::RuleRef::parse("fireball|phb").unwrap());
        let d = dnd_companion_core::derive(&s);
        (s, d)
    }

    #[test]
    fn system_prompt_states_no_dice_and_citation_format() {
        let p = system_prompt(Ruleset::V2024, true, &[]);
        assert!(p.contains("NEVER roll dice"));
        assert!(p.contains("[Name|SOURCE]"));
        assert!(p.contains("propose_sheet_patch"));
        assert!(p.contains("2024"));
        let p2 = system_prompt(Ruleset::V2014, false, &[]);
        assert!(p2.contains("no tool-calling capability"));
        assert!(p2.contains("2014"));
    }

    #[test]
    fn sheet_block_is_compact_and_structured_not_raw_json() {
        let (s, d) = sheet_with_class();
        let block = sheet_block(&s, &d, 7);
        assert!(block.contains("Character sheet (ruleset 2024, revision 7):"));
        assert!(block.contains("Name: Aria"));
        assert!(block.contains("wizard|phb"));
        assert!(block.contains("fireball|phb"));
        // Not the raw JSON dump:
        assert!(!block.contains("\"schemaVersion\""));
        assert!(!block.contains("\"abilities\":"));
        assert!(block.len() <= MAX_SHEET_BLOCK_CHARS + 1);
    }

    #[test]
    fn history_window_caps_and_truncates() {
        let history: Vec<ChatMessage> = (0..30)
            .map(|i| ChatMessage {
                role: if i % 2 == 0 {
                    ChatRole::User
                } else {
                    ChatRole::Assistant
                },
                content: format!("msg {i}"),
                tool_calls: vec![],
                tool_call_id: None,
                name: None,
            })
            .collect();
        let w = history_window(&history);
        assert_eq!(w.len(), MAX_HISTORY_MESSAGES);
        assert_eq!(w[0].content, "msg 10");
        // tool messages are excluded
        let mut h2 = history.clone();
        h2.push(ChatMessage {
            role: ChatRole::Tool,
            content: "tool result".into(),
            tool_calls: vec![],
            tool_call_id: Some("call-0".into()),
            name: Some("search_rules".into()),
        });
        assert_eq!(history_window(&h2).len(), MAX_HISTORY_MESSAGES);
        // long content truncated (char count; the marker adds one char)
        let long = ChatMessage::user("x".repeat(10_000));
        let w = history_window(&[long]);
        assert!(w[0].content.chars().count() <= MAX_HISTORY_MESSAGE_CHARS + 1);
    }

    #[test]
    fn extract_citation_refs_finds_valid_only() {
        let text = "Cast [Fireball|PHB] for AoE. See also [Melf's Minute Meteors|XGE], \
                    but not [not a ref] or [|phb] or [a|b|c].";
        let refs = extract_citation_refs(text);
        assert_eq!(
            refs,
            vec![
                ("Fireball".to_string(), "PHB".to_string()),
                ("Melf's Minute Meteors".to_string(), "XGE".to_string())
            ]
        );
    }

    #[test]
    fn assemble_orders_system_sheet_history_user() {
        let (s, d) = sheet_with_class();
        let history = vec![
            ChatMessage::user("hi"),
            ChatMessage::assistant("hello", vec![]),
        ];
        let msgs = assemble(
            Ruleset::V2024,
            true,
            None,
            Some((&s, &d, 3)),
            &history,
            &[],
            "what is fireball?",
        );
        assert_eq!(msgs.len(), 5);
        assert_eq!(msgs[0].role, ChatRole::System);
        assert!(msgs[0].content.contains("rules assistant"));
        assert_eq!(msgs[1].role, ChatRole::System);
        assert!(msgs[1].content.contains("Character sheet"));
        assert_eq!(msgs[2].content, "hi");
        assert_eq!(msgs[3].content, "hello");
        assert_eq!(msgs[4].content, "what is fireball?");
    }

    #[test]
    fn sheet_patch_proposal_roundtrip_via_json() {
        let patch = SheetPatch {
            summary: "add spell".into(),
            patches: vec![FieldPatch {
                path: "spells.append".into(),
                op: PatchOp::Set,
                value: Some(json!("fireball|phb")),
            }],
        };
        let v = serde_json::to_value(&patch).unwrap();
        let back: SheetPatch = serde_json::from_value(v).unwrap();
        assert_eq!(back, patch);
    }

    #[test]
    fn skill_as_str_exists_for_block() {
        // guard: the block uses Skill::as_str
        use dnd_companion_core::sheet::Skill;
        assert_eq!(Skill::Stealth.as_str(), "stealth");
    }
}
