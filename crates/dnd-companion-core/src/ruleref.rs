//! `RuleRef` — the identity of every rules entity: `name|source`
//! (docs/ARCHITECTURE.md §3). The same scheme keys the rules index (M3),
//! citations, and 5e.tools hash deep links, so imports, the creation form,
//! and later the AI all share one identity scheme.
//!
//! Validation is strict (CWE-94: imported refs are untrusted): bounded
//! length, no control characters, and a conservative punctuation set — `|`,
//! `/`, `\`, quotes, and angle brackets are rejected outright so a ref can
//! never smuggle a path segment or markup fragment into a URL or file name.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Maximum length (in chars) of a reference name, e.g. a spell name.
pub const MAX_REF_NAME: usize = 128;
/// Maximum length (in chars) of a source code, e.g. `phb`.
pub const MAX_REF_SOURCE: usize = 32;

/// Characters allowed in a ref besides alphanumerics and whitespace.
/// 5e.tools names contain apostrophes, parentheses, commas, hyphens, etc.
const ALLOWED_PUNCT: &str = ".,'’()[]{}!?;:-_&+";

/// A `name|source` reference to an indexed rules entity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleRef {
    pub name: String,
    pub source: String,
}

/// Why a reference string was rejected.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RefError {
    #[error("reference must be 'name|source' with both parts non-empty")]
    Format,
    #[error(
        "reference part '{part}' is too long (name ≤ {MAX_REF_NAME}, source ≤ {MAX_REF_SOURCE} chars)"
    )]
    TooLong { part: &'static str },
    #[error(
        "reference part contains a disallowed character (control chars, '|', '/', '\\', quotes, angle brackets are rejected)"
    )]
    BadChar,
}

fn valid_part(part: &str, max: usize, which: &'static str) -> Result<(), RefError> {
    let len = part.chars().count();
    if len == 0 || len > max {
        return Err(RefError::TooLong { part: which });
    }
    if part
        .chars()
        .any(|c| !(c.is_alphanumeric() || c.is_whitespace() || ALLOWED_PUNCT.contains(c)))
    {
        return Err(RefError::BadChar);
    }
    Ok(())
}

impl RuleRef {
    /// Builds a validated reference.
    pub fn new(name: &str, source: &str) -> Result<RuleRef, RefError> {
        valid_part(name, MAX_REF_NAME, "name")?;
        valid_part(source, MAX_REF_SOURCE, "source")?;
        Ok(RuleRef {
            name: name.to_string(),
            source: source.to_string(),
        })
    }

    /// Parses the canonical `name|source` string form (split on the first
    /// `|`; a second `|` fails validation of the source part).
    pub fn parse(s: &str) -> Result<RuleRef, RefError> {
        let (name, source) = s.split_once('|').ok_or(RefError::Format)?;
        RuleRef::new(name, source)
    }

    /// The canonical `name|source` key.
    pub fn to_key(&self) -> String {
        format!("{}|{}", self.name, self.source)
    }
}

impl fmt::Display for RuleRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_key())
    }
}

/// Serialized as the plain `"name|source"` string (ARCHITECTURE §3).
impl Serialize for RuleRef {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_key())
    }
}

impl<'de> Deserialize<'de> for RuleRef {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        RuleRef::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_round_trips() {
        let r = RuleRef::parse("Fireball|phb").unwrap();
        assert_eq!(r.name, "Fireball");
        assert_eq!(r.source, "phb");
        assert_eq!(r.to_key(), "Fireball|phb");
        assert_eq!(serde_json::to_string(&r).unwrap(), "\"Fireball|phb\"");
        assert_eq!(
            serde_json::from_str::<RuleRef>("\"Melf's Minute Meteors|xge\"")
                .unwrap()
                .name,
            "Melf's Minute Meteors"
        );
    }

    #[test]
    fn parse_rejects_malformed() {
        assert!(matches!(RuleRef::parse("nosource"), Err(RefError::Format)));
        assert!(matches!(
            RuleRef::parse("|phb"),
            Err(RefError::TooLong { .. })
        ));
        assert!(matches!(RuleRef::parse("a|b|c"), Err(RefError::BadChar)));
        assert!(matches!(
            RuleRef::parse("../etc|phb"),
            Err(RefError::BadChar)
        ));
        assert!(matches!(
            RuleRef::parse("<script>|phb"),
            Err(RefError::BadChar)
        ));
        assert!(RuleRef::parse(&format!("{}|phb", "x".repeat(200))).is_err());
    }

    #[test]
    fn deserialize_rejects_non_string() {
        assert!(serde_json::from_str::<RuleRef>("42").is_err());
        assert!(serde_json::from_str::<RuleRef>("\"bad|ref|extra\"").is_err());
    }
}
