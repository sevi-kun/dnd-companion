//! The note-path jail — the ONE grammar every note path must pass
//! (CWE-22, finding #68).
//!
//! Note paths arrive from untrusted sources (the LLM's `write_note` /
//! `read_note` tool arguments) and, server-generated, from the journal and
//! sheet-mirror features. Before M5's fix pass this grammar existed in two
//! drifted copies (the ai tool loop's byte-counted version and the notes
//! crate's char-counted one); the single definition lives here — pure, no
//! I/O — and every enforcement point (the tool loop, the notes clients,
//! the approval gate) validates through it.
//!
//! The grammar: a **relative** `*.md` path of `[A-Za-z0-9._-]` segments,
//! 1–128 **chars**, no leading `/`, no empty segment, no `..` segment —
//! and no `.` segment either: a canonical relative path never needs one,
//! and rejecting it keeps every accepted path canonical (what the jail
//! promises). Callers percent-encode the validated path as a whole
//! (slashes included) before it becomes any URL (see
//! `encode_note_path`).

/// Maximum length of a note path (chars — the stricter of the two
/// pre-#68 copies; a byte count would accept 129-byte ASCII paths the
/// rest of the stack rejects).
pub const MAX_PATH_CHARS: usize = 128;

/// Validates a note path against the jail grammar. Returns the path
/// unchanged on success (it is already canonical: safe characters only).
pub fn validate_note_path(path: &str) -> Result<&str, String> {
    let segments: Vec<&str> = path.split('/').collect();
    let ok = !path.is_empty()
        && path.chars().count() <= MAX_PATH_CHARS
        && path.ends_with(".md")
        && !path.starts_with('/')
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        && segments
            .iter()
            .all(|seg| !seg.is_empty() && *seg != ".." && *seg != ".");
    if ok {
        Ok(path)
    } else {
        Err(format!(
            "path must be a relative .md path of [A-Za-z0-9._-] segments \
             (1-{MAX_PATH_CHARS} chars, no leading '/', no empty segment, no '..' or '.') — got {path:?}"
        ))
    }
}

/// Percent-encodes a validated note path for the SilverBullet `/.fs/` API:
/// every character that is not an unreserved URL character is encoded,
/// **including `/`** (the whole path is one path segment of the `/.fs/`
/// endpoint, exactly like the reference TypeScript client).
pub fn encode_note_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_good_paths() {
        assert_eq!(
            validate_note_path("journal/2026-12-15.md"),
            Ok("journal/2026-12-15.md")
        );
        assert_eq!(validate_note_path("characters.md"), Ok("characters.md"));
        assert_eq!(validate_note_path("a-b_c.d/e.md"), Ok("a-b_c.d/e.md"));
        assert_eq!(
            validate_note_path("characters/aria-of-dale.md"),
            Ok("characters/aria-of-dale.md")
        );
    }

    #[test]
    fn rejects_traversal_and_friends() {
        assert!(validate_note_path("../etc/passwd.md").is_err());
        assert!(validate_note_path("a/../../b.md").is_err());
        assert!(validate_note_path("/etc/passwd.md").is_err());
        assert!(validate_note_path("//host/x.md").is_err());
        assert!(validate_note_path("a//b.md").is_err());
        assert!(validate_note_path("a.md/").is_err());
        assert!(validate_note_path("no-ext").is_err());
        assert!(validate_note_path("evil<script>.md").is_err());
        assert!(validate_note_path(&format!("{}.md", "x".repeat(200))).is_err());
        assert!(validate_note_path("").is_err());
        assert!(validate_note_path("a%2fb.md").is_err());
    }

    // The `.`-segment decision (finding #68): rejected — a canonical
    // relative path never needs one.
    #[test]
    fn rejects_single_dot_segments() {
        assert!(validate_note_path("a/./b.md").is_err());
        assert!(validate_note_path("./journal/x.md").is_err());
        assert!(validate_note_path("journal/./x.md").is_err());
        // A `.` INSIDE a segment is fine (it is not a segment).
        assert!(validate_note_path("a-b_c.d/e.md").is_ok());
    }

    // Parity cases from the two pre-#68 copies: the unified grammar is
    // the stricter 128-CHAR limit, not the ai copy's 129-BYTE one. (The
    // grammar only accepts ASCII, so chars and bytes coincide for every
    // accepted path — the drift was exactly this 129th ASCII char.)
    #[test]
    fn length_limit_is_chars_not_bytes() {
        let exactly_128 = format!("{}.md", "x".repeat(125));
        assert_eq!(exactly_128.chars().count(), 128);
        assert!(validate_note_path(&exactly_128).is_ok());

        // 129 ASCII chars: the pre-#68 ai copy (len() <= 129 bytes)
        // ACCEPTED this; the unified jail rejects it.
        let one_too_long = format!("{}.md", "x".repeat(126));
        assert_eq!(one_too_long.chars().count(), 129);
        assert!(validate_note_path(&one_too_long).is_err());

        // Non-ASCII never passes the charset, at any length.
        assert!(validate_note_path(&format!("{}.md", "ü".repeat(10))).is_err());
    }

    #[test]
    fn encode_is_whole_path() {
        assert_eq!(
            encode_note_path("journal/2026-12-15.md"),
            "journal%2F2026-12-15.md"
        );
        // Only jail-grammar characters reach the encoder; everything else
        // (spaces, percent signs, unicode) is rejected before a URL exists.
        assert!(validate_note_path("a/b c.md").is_err());
        assert!(validate_note_path("a%2fb.md").is_err());
    }
}
