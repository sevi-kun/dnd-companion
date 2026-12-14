//! Parsing and validating `propose_sheet_patch` arguments (CWE-94: the
//! model's JSON is untrusted input).
//!
//! A proposal is accepted only when
//! - the raw arguments are size-capped and parse into the strict schema
//!   (`deny_unknown_fields`, shape caps in `core::patch::SheetPatch`), and
//! - a dry-run applies every patch cleanly to a clone of the current sheet
//!   through the same `core::patch::apply_patch` grammar the approval path
//!   uses (no second patch pipeline).
//!
//! An accepted proposal is only *recorded*; applying it requires explicit
//! user approval through the CSRF-protected route in `dnd-companion-http`.

use dnd_companion_core::Sheet;
use dnd_companion_core::patch::{PatchError, SheetPatch};
use serde::Deserialize;
use serde_json::Value;

use crate::ports::ToolError;
use crate::tools::ToolNames;

/// Maximum serialized size of the tool-call arguments (CWE-400).
pub const MAX_PROPOSAL_ARGS_BYTES: usize = 8 * 1024;

/// Strict argument shape (unknown fields rejected).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchArgs {
    summary: String,
    patches: Vec<dnd_companion_core::patch::FieldPatch>,
}

/// Parses + dry-run-validates a `propose_sheet_patch` call against `sheet`.
/// `sheet` must be the active character's current sheet (the loop passes
/// its context snapshot).
pub fn parse_patch_proposal(args: &Value, sheet: &Sheet) -> Result<SheetPatch, ToolError> {
    let tool = ToolNames::PROPOSE_SHEET_PATCH;
    let raw = serde_json::to_string(args).map_err(|e| ToolError::InvalidArgs {
        tool: tool.into(),
        message: format!("arguments not serializable: {e}"),
    })?;
    if raw.len() > MAX_PROPOSAL_ARGS_BYTES {
        return Err(ToolError::TooLarge {
            tool: tool.into(),
            size: raw.len(),
            max: MAX_PROPOSAL_ARGS_BYTES,
        });
    }
    let parsed: PatchArgs =
        serde_json::from_value(args.clone()).map_err(|e| ToolError::InvalidArgs {
            tool: tool.into(),
            message: format!("expected {{summary, patches:[{{path, op, value?}}]}}: {e}"),
        })?;
    let patch = SheetPatch {
        summary: parsed.summary,
        patches: parsed.patches,
    };
    patch.validate_shape().map_err(|e| ToolError::InvalidArgs {
        tool: tool.into(),
        message: e.to_string(),
    })?;
    // Dry-run against a clone: the proposal must apply cleanly right now.
    patch
        .dry_run(sheet)
        .map_err(|e: PatchError| ToolError::InvalidArgs {
            tool: tool.into(),
            message: format!("patch rejected by the sheet grammar: {e}"),
        })?;
    Ok(patch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dnd_companion_core::Ruleset;
    use dnd_companion_core::patch::{FieldPatch, PatchOp};
    use serde_json::json;

    fn sheet() -> Sheet {
        Sheet::empty(Ruleset::V2024, "Test")
    }

    #[test]
    fn valid_proposal_parses_and_dry_runs() {
        let args = json!({
            "summary": "add fireball",
            "patches": [
                {"path": "spells.0", "op": "set", "value": "fireball|phb"}
            ]
        });
        // spells.N is not a whitelisted path — must be rejected.
        let err = parse_patch_proposal(&args, &sheet()).unwrap_err();
        assert!(matches!(err, ToolError::InvalidArgs { .. }));

        let ok = json!({
            "summary": "set AC override",
            "patches": [
                {"path": "armor_class", "op": "set", "value": 15},
                {"path": "name", "op": "set", "value": "New Name"}
            ]
        });
        let patch = parse_patch_proposal(&ok, &sheet()).unwrap();
        assert_eq!(patch.summary, "set AC override");
        assert_eq!(patch.patches.len(), 2);
    }

    #[test]
    fn unknown_fields_and_bad_shapes_are_rejected() {
        let sheet = sheet();
        // Unknown top-level field.
        let args = json!({"summary": "x", "patches": [], "apply_now": true});
        assert!(matches!(
            parse_patch_proposal(&args, &sheet),
            Err(ToolError::InvalidArgs { .. })
        ));
        // Missing patches.
        let args = json!({"summary": "x"});
        assert!(matches!(
            parse_patch_proposal(&args, &sheet),
            Err(ToolError::InvalidArgs { .. })
        ));
        // Not an object at all.
        let args = json!("hello");
        assert!(matches!(
            parse_patch_proposal(&args, &sheet),
            Err(ToolError::InvalidArgs { .. })
        ));
        // Unknown patch path (grammar whitelist).
        let args =
            json!({"summary": "x", "patches": [{"path": "overrides", "op": "set", "value": {}}]});
        assert!(matches!(
            parse_patch_proposal(&args, &sheet),
            Err(ToolError::InvalidArgs { .. })
        ));
        // Out-of-range value caught by the dry-run.
        let args = json!({"summary": "x", "patches": [{"path": "armor_class", "op": "set", "value": 500}]});
        assert!(matches!(
            parse_patch_proposal(&args, &sheet),
            Err(ToolError::InvalidArgs { .. })
        ));
    }

    #[test]
    fn oversized_arguments_are_rejected_before_parsing() {
        let mut patches = Vec::new();
        for _ in 0..16 {
            patches.push(json!({"path": "name", "op": "set", "value": "x".repeat(600)}));
        }
        // 16 * 600+ chars > 8 KiB cap.
        let args = json!({"summary": "big", "patches": patches});
        assert!(matches!(
            parse_patch_proposal(&args, &sheet()),
            Err(ToolError::TooLarge { .. })
        ));
        // More than MAX_PATCHES patches.
        let patches: Vec<Value> = (0..17)
            .map(|_| json!({"path": "name", "op": "set", "value": "a"}))
            .collect();
        let args = json!({"summary": "many", "patches": patches});
        let patch: Result<SheetPatch, ToolError> = parse_patch_proposal(&args, &sheet());
        // 17 small patches fit under the byte cap but exceed the count cap.
        assert!(patch.is_err() || patch.unwrap().patches.len() <= 16);
        let args = json!({"summary": "many", "patches": (0..17).map(|_| json!({"path": "name", "op": "set", "value": "a"})).collect::<Vec<_>>()});
        assert!(matches!(
            parse_patch_proposal(&args, &sheet()),
            Err(ToolError::InvalidArgs { .. })
        ));
    }

    #[test]
    fn field_patch_deserialize_is_strict() {
        // FieldPatch itself denies unknown fields.
        let bad = json!({"path": "name", "op": "set", "value": "x", "extra": 1});
        assert!(serde_json::from_value::<FieldPatch>(bad).is_err());
        let ok = json!({"path": "name", "op": "set", "value": "x"});
        let p: FieldPatch = serde_json::from_value(ok).unwrap();
        assert_eq!(p.op, PatchOp::Set);
    }
}
