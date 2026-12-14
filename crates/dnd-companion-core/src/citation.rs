//! `Citation` — the shared value type for AI answers: a `name|source`
//! reference to an indexed rules entity, resolved to its persisted
//! `hash_path` deep link (docs/ARCHITECTURE.md §3/§4: core owns the
//! shared value types `Ruleset`, `RuleRef`, `Citation`, `SheetPatch`).
//!
//! Trust boundary (ARCHITECTURE §7): a citation only becomes a link
//! when it was resolved against the rules index (`store::get_by_ref`).
//! The LLM emits candidate `name|source` strings; the app validates each
//! one through the index before storing it in `citations_json`, so a
//! hallucinated or hostile ref never reaches the browser as a link.

use serde::{Deserialize, Serialize};

use crate::ruleset::Ruleset;

/// One resolved citation. Serialized in `chat_messages.citations_json`
/// as `{name, source, ruleset, hashPath}` (ARCHITECTURE §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Citation {
    pub name: String,
    pub source: String,
    pub ruleset: Ruleset,
    /// The persisted deep link, e.g. `spells.html#fireball_phb` (already
    /// validated against the index at creation time).
    #[serde(rename = "hashPath")]
    pub hash_path: String,
}

impl Citation {
    /// The docs-panel URL for this citation: `/docs/<edition>/<hash_path>`.
    pub fn docs_url(&self) -> String {
        format!("/docs/{}/{}", self.ruleset.as_str(), self.hash_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn citation_serializes_per_architecture_schema() {
        let c = Citation {
            name: "Fireball".into(),
            source: "phb".into(),
            ruleset: Ruleset::V2014,
            hash_path: "spells.html#fireball_phb".into(),
        };
        let v = serde_json::to_value(&c).unwrap();
        assert_eq!(v["hashPath"], "spells.html#fireball_phb");
        assert_eq!(v["ruleset"], "2014");
        assert_eq!(c.docs_url(), "/docs/2014/spells.html#fireball_phb");
    }
}
