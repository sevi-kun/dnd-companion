//! Note-path validation and URL encoding (CWE-22).
//!
//! Note paths arrive from untrusted sources (the LLM's `write_note` /
//! `read_note` tool arguments) and, server-generated, from the journal and
//! sheet-mirror features. The single jail lives here: a path is a
//! **relative** `*.md` path of `[A-Za-z0-9._-]` segments (1–128 chars, no
//! leading `/`, no empty segment, no `..` segment) — exactly the grammar the
//! M4 tool loop validates (review #54). The REST client percent-encodes the
//! validated path as a whole (slashes included, matching SilverBullet's
//! `/.fs/` API), so nothing can smuggle extra path segments or traversal
//! into the URL.

/// Maximum length of a note path (chars).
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
        && segments.iter().all(|seg| !seg.is_empty() && *seg != "..");
    if ok {
        Ok(path)
    } else {
        Err(format!(
            "path must be a relative .md path of [A-Za-z0-9._-] segments \
             (1-{MAX_PATH_CHARS} chars, no leading '/', no empty segment, no '..') — got {path:?}"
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

/// Builds the `/.fs/<encoded>` path suffix for a note (the caller prepends
/// the configured space base URL). Validates first: an invalid path never
/// becomes a URL.
pub fn fs_path(path: &str) -> Result<String, String> {
    let valid = validate_note_path(path)?;
    Ok(format!("/.fs/{}", encode_note_path(valid)))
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

    #[test]
    fn fs_path_encodes_slashes_and_validates() {
        assert_eq!(
            fs_path("journal/2026-12-15.md").as_deref(),
            Ok("/.fs/journal%2F2026-12-15.md")
        );
        assert_eq!(
            fs_path("characters/aria-of-dale.md").as_deref(),
            Ok("/.fs/characters%2Faria-of-dale.md")
        );
        assert!(fs_path("../x.md").is_err());
        // Only jail-grammar characters reach the encoder; everything else
        // (spaces, percent signs, unicode) is rejected before a URL exists.
        assert!(fs_path("a/b c.md").is_err());
        assert!(fs_path("a%2fb.md").is_err());
    }
}
