//! Source providers (ADR-007): the ingestion seam. A provider is a
//! directory + ruleset + source tag, configured by the app; ingestion
//! iterates providers uniformly, so a homebrew drop folder (M6) is one
//! config entry + a re-index, with zero ingestion-code changes.
//!
//! Security (spec §8): the configured provider directories are the only
//! paths ever read (CWE-22) — nothing user-controlled builds a path, and
//! symlinks are never followed (a symlink escaping the root is ignored,
//! not read). Scans are bounded (depth, entries, files, file size) so a
//! broken or hostile directory cannot stall or bloat a re-index.

use std::path::PathBuf;

use dnd_companion_core::Ruleset;

/// Maximum recursion depth when scanning a provider directory.
const MAX_SCAN_DEPTH: usize = 6;
/// Maximum directory entries read per directory.
const MAX_DIR_ENTRIES: usize = 4_096;
/// Maximum JSON files ingested per provider.
const MAX_FILES_PER_PROVIDER: usize = 4_096;
/// Maximum size of one ingested JSON file (the largest real 5etools
/// data files are a few MiB; this leaves generous headroom).
pub const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// One configured rules source (ADR-007): directory + ruleset + tag.
/// The tag identifies the provider in fingerprints, run logs, and the
/// admin status view; tags must be distinct across providers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceProvider {
    /// Filesystem root of the provider (a 5e.tools clone, or a folder
    /// of 5etools-format JSON files). The only path ever read.
    pub dir: PathBuf,
    pub ruleset: Ruleset,
    /// Short provider identity, e.g. `5etools-2014` (charset-validated).
    pub tag: String,
}

impl SourceProvider {
    /// Builds a provider, validating the tag: `a-z`, `0-9`, `-`,
    /// 1..=32 chars (it appears in logs and the admin status view).
    pub fn new(
        dir: impl Into<PathBuf>,
        ruleset: Ruleset,
        tag: &str,
    ) -> Result<Self, ProviderError> {
        let tag = tag.trim().to_ascii_lowercase();
        let len = tag.chars().count();
        if len == 0
            || len > 32
            || !tag
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(ProviderError::BadTag(tag));
        }
        Ok(SourceProvider {
            dir: dir.into(),
            ruleset,
            tag,
        })
    }
}

/// Why a provider configuration was rejected.
#[derive(Debug, thiserror::Error)]
pub enum ProviderError {
    #[error("provider tag must be 1-32 chars of a-z, 0-9, '-' (got {0:?})")]
    BadTag(String),
    #[error("provider tags must be distinct across providers (duplicate: {0})")]
    DuplicateTag(String),
    #[error("duplicate provider directory for ruleset {0}: {1}")]
    DuplicateDir(&'static str, std::path::PathBuf),
}

/// Validates a provider list: distinct tags (ADR-007), and no directory
/// listed twice for the same ruleset (which would double-ingest).
pub fn validate_providers(providers: &[SourceProvider]) -> Result<(), ProviderError> {
    let mut tags = std::collections::HashSet::new();
    let mut dirs = std::collections::HashSet::new();
    for p in providers {
        if !tags.insert(p.tag.clone()) {
            return Err(ProviderError::DuplicateTag(p.tag.clone()));
        }
        let dir_key = (p.ruleset, p.dir.clone());
        if !dirs.insert(dir_key) {
            return Err(ProviderError::DuplicateDir(
                p.ruleset.as_str(),
                p.dir.clone(),
            ));
        }
    }
    Ok(())
}

/// One ingested JSON file: its path relative to the provider root and
/// the SHA-256 of its bytes (the fingerprint material).
#[derive(Debug, Clone)]
pub struct SourceFile {
    /// Path relative to the provider dir, `/`-separated.
    pub rel_path: String,
    pub sha256: String,
}

/// A scanned provider: every candidate JSON file with its content hash,
/// in a deterministic order (sorted by relative path).
#[derive(Debug, Clone)]
pub struct ScannedProvider {
    pub tag: String,
    pub ruleset: Ruleset,
    /// The directory as configured (reported in errors).
    pub dir_display: String,
    /// The root that was actually scanned (`<dir>/data` for clones, the
    /// provider dir itself for drop folders); file paths are
    /// `root.join(rel_path)`.
    pub root: PathBuf,
    pub files: Vec<SourceFile>,
}

/// Errors from scanning a provider directory.
#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("provider directory not found: {0}")]
    Missing(PathBuf),
    #[error("reading {path} failed: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{path}: file too large for ingestion ({} > {} bytes)", .limit, MAX_FILE_BYTES)]
    TooLarge { path: PathBuf, limit: u64 },
}

/// Scans a provider directory for ingested JSON files. If `<dir>/data`
/// exists it scans `data/**/*.json` (the 5e.tools clone layout);
/// otherwise it scans the provider directory itself `**/*.json` (the
/// homebrew drop-folder layout, M6). Symlinks are skipped; the scan is
/// depth-, entry-, and file-count-bounded; files over
/// [`MAX_FILE_BYTES`] fail the provider (CWE-94: size limits).
pub async fn scan_provider(provider: &SourceProvider) -> Result<ScannedProvider, ScanError> {
    if !provider.dir.is_dir() {
        return Err(ScanError::Missing(provider.dir.clone()));
    }
    let data_dir = provider.dir.join("data");
    let root: PathBuf = if data_dir.is_dir() {
        data_dir
    } else {
        provider.dir.clone()
    };
    let mut files: Vec<SourceFile> = Vec::new();
    // Iterative walk (async recursion needs boxing; a worklist is simpler).
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.clone(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if depth > MAX_SCAN_DEPTH || files.len() >= MAX_FILES_PER_PROVIDER {
            continue;
        }
        let mut entries = match tokio::fs::read_dir(&dir).await {
            Ok(entries) => entries,
            Err(source) => return Err(ScanError::Io { path: dir, source }),
        };
        let mut seen = 0usize;
        loop {
            seen += 1;
            if seen > MAX_DIR_ENTRIES {
                break;
            }
            let entry = match entries.next_entry().await {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(source) => {
                    return Err(ScanError::Io { path: dir, source });
                }
            };
            let Ok(file_type) = entry.file_type().await else {
                continue;
            };
            // Never follow symlinks: a link escaping the provider root
            // is skipped, not read (CWE-22).
            if file_type.is_symlink() {
                continue;
            }
            let path = entry.path();
            if file_type.is_dir() {
                stack.push((path, depth + 1));
            } else if file_type.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                let Ok(meta) = entry.metadata().await else {
                    continue;
                };
                if meta.len() > MAX_FILE_BYTES {
                    return Err(ScanError::TooLarge {
                        path,
                        limit: MAX_FILE_BYTES,
                    });
                }
                let bytes = match tokio::fs::read(&path).await {
                    Ok(bytes) => bytes,
                    Err(source) => {
                        return Err(ScanError::Io { path, source });
                    }
                };
                let rel_path = path
                    .strip_prefix(&root)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_default();
                let sha256 = crate::sha256_hex(&bytes);
                files.push(SourceFile { rel_path, sha256 });
            }
        }
    }
    files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(ScannedProvider {
        tag: provider.tag.clone(),
        ruleset: provider.ruleset,
        dir_display: provider.dir.display().to_string(),
        root,
        files,
    })
}
