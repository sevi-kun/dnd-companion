//! The ruleset of a character: strictly one of the two supported editions
//! (spec §4.3). Chosen at creation, immutable afterwards — the `characters`
//! table enforces it with a CHECK and the update path never rewrites it.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The two supported rules editions: D&D 5e (2014 rules) and D&D 5.5e
/// (2024 rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ruleset {
    #[serde(rename = "2014")]
    V2014,
    #[serde(rename = "2024")]
    V2024,
}

impl Ruleset {
    /// The canonical string form ("2014" / "2024") used in JSON, the DB,
    /// and URLs.
    pub fn as_str(self) -> &'static str {
        match self {
            Ruleset::V2014 => "2014",
            Ruleset::V2024 => "2024",
        }
    }

    /// Parses the canonical string form.
    pub fn parse(s: &str) -> Option<Ruleset> {
        match s {
            "2014" => Some(Ruleset::V2014),
            "2024" => Some(Ruleset::V2024),
            _ => None,
        }
    }
}

impl fmt::Display for Ruleset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ruleset_round_trips_through_json() {
        assert_eq!(serde_json::to_string(&Ruleset::V2014).unwrap(), "\"2014\"");
        assert_eq!(
            serde_json::from_str::<Ruleset>("\"2024\"").unwrap(),
            Ruleset::V2024
        );
        assert!(serde_json::from_str::<Ruleset>("\"2015\"").is_err());
    }

    #[test]
    fn ruleset_parse_matches_serde() {
        for r in [Ruleset::V2014, Ruleset::V2024] {
            assert_eq!(Ruleset::parse(r.as_str()), Some(r));
        }
        assert_eq!(Ruleset::parse("phb"), None);
    }
}
