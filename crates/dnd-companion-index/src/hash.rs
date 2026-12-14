//! Deep-link hash generation, byte-for-byte matching 5e.tools'
//! `UrlUtil.encodeForHash` / `encodeArrayForHash`
//! (`spells.html#fireball_phb`).
//!
//! The deployed 5e.tools (2014 and 2024 editions share the same
//! `js/utils.js`) lowercases a value, percent-encodes it exactly like
//! JavaScript's `encodeURIComponent`, and lowercases the result; list
//! parts are joined with `HASH_LIST_SEP = "_"` (e.g. the site's own
//! prebuilt search index contains `fireball_phb`,
//! `healing%20spirit_xge`, `melf's%20minute%20meteors_xge`).
//!
//! Owner decision (recorded in docs/SESSIONS/M3.md): the `|` separator
//! shown as an example in spec §5.3 / ARCHITECTURE §3 belongs to an older
//! 5e.tools; the current site cannot resolve it, so the index generates
//! the site-accurate `_` form.

/// The 5e.tools hash list separator (`HASH_LIST_SEP`).
const HASH_LIST_SEP: char = '_';

/// Characters `encodeURIComponent` never escapes; every other byte of the
/// lowercased UTF-8 string becomes `%xx` (lowercase hex).
fn is_unescaped(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
}

fn push_percent(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('%');
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0xf) as usize] as char);
}

/// `UrlUtil.encodeForHash(value)`: lowercases, percent-encodes like
/// `encodeURIComponent`, lowercases again (affects only escape hex digits).
/// Bounded: the caller caps name/source length before storing.
pub fn encode_for_hash(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.to_lowercase().chars() {
        if is_unescaped(ch) {
            out.push(ch);
        } else {
            let mut buf = [0u8; 4];
            for byte in ch.encode_utf8(&mut buf).as_bytes() {
                push_percent(&mut out, *byte);
            }
        }
    }
    out
}

/// `UrlUtil.encodeArrayForHash(...parts)`: each part encoded, joined by
/// the list separator. 5e.tools builds most entity hashes from
/// `(name, source)`; class/subclass features and deities carry extra
/// identity parts (see `crate::entity`).
pub fn encode_array_for_hash(parts: &[&str]) -> String {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push(HASH_LIST_SEP);
        }
        out.push_str(&encode_for_hash(part));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_sites_own_search_index_examples() {
        // Values verified against the deployed 5e.tools' prebuilt
        // search/index.json (v1.221.11, both editions share the scheme).
        assert_eq!(encode_for_hash("Fireball"), "fireball");
        assert_eq!(encode_for_hash("PHB"), "phb");
        assert_eq!(encode_array_for_hash(&["Fireball", "PHB"]), "fireball_phb");
        assert_eq!(
            encode_array_for_hash(&["Healing Spirit", "XGE"]),
            "healing%20spirit_xge"
        );
        assert_eq!(
            encode_array_for_hash(&["Melf's Minute Meteors", "XGE"]),
            "melf's%20minute%20meteors_xge"
        );
    }

    #[test]
    fn percent_encodes_like_encodeuricomponent() {
        // encodeURIComponent leaves these untouched (after lowercasing):
        for c in ["a", "9", "-", "_", ".", "!", "~", "*", "'", "(", ")"] {
            assert_eq!(encode_for_hash(c), c);
        }
        // input is lowercased first (site behavior):
        assert_eq!(encode_for_hash("Z"), "z");
        // and the rest is escaped, lowercase hex:
        assert_eq!(encode_for_hash(" "), "%20");
        assert_eq!(encode_for_hash("@"), "%40");
        assert_eq!(encode_for_hash("|"), "%7c");
        assert_eq!(encode_for_hash("a/b"), "a%2fb");
        assert_eq!(encode_for_hash("\""), "%22");
    }

    #[test]
    fn lowercases_unicode_before_encoding() {
        assert_eq!(encode_for_hash("ÉCLAIR"), "%c3%a9clair");
    }

    #[test]
    fn joins_with_the_list_separator() {
        assert_eq!(encode_array_for_hash(&["a", "b", "c"]), "a_b_c");
        assert_eq!(encode_array_for_hash(&["a"]), "a");
        assert!(encode_array_for_hash(&[]).is_empty());
    }
}
