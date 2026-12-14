//! The fixed tool set exposed to the model (spec §5.5, ADR-006).
//!
//! The set is closed: `search_rules`, `search_notes`, `read_note`,
//! `write_note`, `propose_sheet_patch`. The loop dispatches on these names
//!
//! The `path` patterns mirror the ONE note-path jail
//! (`dnd_companion_core::note_path`, finding #68): relative `*.md`,
//! no leading `/`, no empty/`..`/`.` segment, 128 chars total. The
//! pattern is the model's first line of defense; the validator is the
//! enforcement.
//! only — an unknown tool name is a non-fatal tool error fed back to the
//! model. Every tool's inputs and results are size-capped by the loop
//! (see `tool_loop`), and every parameter schema below is the contract the
//! model's arguments are validated against in `propose`/the executors.

use serde_json::json;

use crate::client::ToolDef;

/// The fixed tool names (dispatch keys of the loop).
pub struct ToolNames;

impl ToolNames {
    pub const SEARCH_RULES: &'static str = "search_rules";
    pub const SEARCH_NOTES: &'static str = "search_notes";
    pub const READ_NOTE: &'static str = "read_note";
    pub const WRITE_NOTE: &'static str = "write_note";
    pub const PROPOSE_SHEET_PATCH: &'static str = "propose_sheet_patch";

    pub const ALL: [&'static str; 5] = [
        Self::SEARCH_RULES,
        Self::SEARCH_NOTES,
        Self::READ_NOTE,
        Self::WRITE_NOTE,
        Self::PROPOSE_SHEET_PATCH,
    ];
}

/// The tool definitions handed to the model (empty when the model has no
/// `tools` capability — the no-tools prompt then injects rules context).
pub fn tool_defs() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: ToolNames::SEARCH_RULES.into(),
            description:
                "Search the indexed 5e.tools rules (spells, monsters, items, class features, …) \
                          for the active character's ruleset. Returns matching entries with their \
                          name|source citation keys and a text excerpt. Use this to ground every \
                          rules answer; cite hits as [Name|SOURCE]."
                    .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string", "description": "Search terms, e.g. \"fireball\" or \"grappling\" (max 200 chars)" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 8, "description": "Max results (default 5)" }
                },
                "required": ["query"]
            }),
        },
        ToolDef {
            name: ToolNames::SEARCH_NOTES.into(),
            description: "Search the group's shared campaign notes (the shared SilverBullet \
                          space; e.g. journal/ and characters/ pages). Returns matching \
                          page paths with short excerpts."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 8 }
                },
                "required": ["query"]
            }),
        },
        ToolDef {
            name: ToolNames::READ_NOTE.into(),
            description: "Read one note page by its relative path inside the space \
                          (e.g. \"journal/2026-12-14.md\")."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "pattern": "^(?!/)(?!.*//)(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*(?:^|/)\\.(?:/|$))[A-Za-z0-9._/-]{1,125}\\.md$" }
                },
                "required": ["path"]
            }),
        },
        ToolDef {
            name: ToolNames::WRITE_NOTE.into(),
            description: "Propose writing (or updating) one note page with full markdown \
                          content. NEVER writes directly: the proposal is shown to the user \
                          with a before/after preview and is written only after explicit \
                          approval. Use relative paths like journal/2026-12-14.md."
                .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "pattern": "^(?!/)(?!.*//)(?!.*(?:^|/)\\.\\.(?:/|$))(?!.*(?:^|/)\\.(?:/|$))[A-Za-z0-9._/-]{1,125}\\.md$" },
                    "content": { "type": "string", "description": "Markdown content (max 16384 chars)" }
                },
                "required": ["path", "content"]
            }),
        },
        ToolDef {
            name: ToolNames::PROPOSE_SHEET_PATCH.into(),
            description:
                "Propose structured edits to the active character sheet (e.g. add a spell, \
                          level up, override a computed field). The proposal is shown to the \
                          user as a diff and is applied ONLY after explicit approval — never \
                          automatically. Each patch is a whitelisted field path from the sheet \
                          patch grammar, op \"set\" (with value) or \"clear\": \
                          name, notes, speed, inspiration, species, background, \
                          abilities.<ab>.score, hit_points.{max,current,temporary}, \
                          currency.{cp,sp,ep,gp,pp}, death_saves.{successes,failures}, \
                          skills.<skill>, spells.append (value \"name|source\"), spells.remove, \
                          features.append, features.remove, classes.append (value \
                          {\"ref\":\"name|source\",\"level\":n}), classes.remove (value index), \
                          classes.<i>.level, or a computed-field override key: proficiency_bonus, \
                          initiative, armor_class, spell_save_dc, spell_attack_bonus, \
                          spell_slots.<1-9>, carrying_capacity, ability_mod.<ab>, \
                          skill_mod.<skill>, attacks.<i>.bonus."
                    .into(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "summary": { "type": "string", "description": "One-line summary for the approval diff (max 500 chars)" },
                    "patches": {
                        "type": "array",
                        "maxItems": 16,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": { "type": "string" },
                                "op": { "type": "string", "enum": ["set", "clear"] },
                                "value": { "description": "JSON value for op=set (omit for clear)" }
                            },
                            "required": ["path", "op"]
                        }
                    }
                },
                "required": ["summary", "patches"]
            }),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_set_is_fixed_and_unique() {
        let defs = tool_defs();
        let names: Vec<&str> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ToolNames::ALL);
        let mut dedup = names.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(dedup.len(), names.len());
        // Every schema is a JSON object with properties.
        for d in &defs {
            assert_eq!(d.parameters["type"], "object");
            assert!(d.parameters["properties"].is_object());
        }
    }
}
