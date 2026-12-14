//! SilverBullet `/.fs/` URL building on top of the ONE note-path jail
//! (finding #68): the grammar itself lives in `dnd_companion_core::
//! note_path` (pure, no I/O) so the AI tool loop and the notes stack
//! validate through a single definition. This module keeps only what is
//! SilverBullet-protocol-specific.
//!
//! The REST client percent-encodes the validated path as a whole (slashes
//! included, matching SilverBullet's `/.fs/` API), so nothing can smuggle
//! extra path segments or traversal into the URL.

use dnd_companion_core::note_path::{encode_note_path, validate_note_path};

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
        assert!(fs_path("a/b c.md").is_err());
        assert!(fs_path("a%2fb.md").is_err());
        assert!(fs_path("a/./b.md").is_err());
    }
}
