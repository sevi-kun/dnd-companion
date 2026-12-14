//! Rules index for dnd-companion (spec §5.3, ARCHITECTURE §3,
//! ADR-003/ADR-007): 5e.tools JSON ingestion through the source-provider
//! abstraction, entity-level indexing keyed `name|source`, `{@…}` tag
//! stripping to display text, deep-link hash generation
//! (`spells.html#fireball_phb`), FTS5 search, and the re-index command
//! with content fingerprint and status.
//!
//! Crate boundaries: this crate does its own I/O (provider-directory
//! reads, its SQLite tables) but makes **no network calls** (CWE-918)
//! and never shells out (CWE-78). It stays independent of `http`,
//! which consumes the typed query API ([`store::search`],
//! [`store::get_by_ref`], [`store::status`]). Homebrew providers extend
//! the provider list in M6 (ADR-007).
//!
//! Optional embeddings (ADR-003) are an M4 consumer of the
//! `rules_embeddings` table; with the flag off the index is FTS5-only
//! and degrades gracefully (the table simply stays empty).

pub mod ai_port;
pub mod embed;
pub mod entity;
pub mod hash;
pub mod provider;
pub mod store;
pub mod tags;

use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes` (fingerprints and file hashes).
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

pub use ai_port::{AI_SEARCH_LIMIT, EmbeddingSearch, IndexRulesSearch};
pub use embed::{DEFAULT_BATCH, EmbedError, EmbedReport, EmbeddingWriter, MAX_DIMS};
pub use entity::{ExtractedEntity, MAX_ENTITY_NAME, MAX_ENTITY_SOURCE};
pub use provider::{ProviderError, SourceProvider};
pub use store::{
    IndexedEntity, ReindexReport, RulesetReport, RulesetStatus, RunRow, SearchHit, StoreError,
    VectorHit, get_by_ref_ci, vector_search,
};

/// Re-export of the one-call re-index (the manual command the app CLI,
/// the owner-only endpoint, and `deploy/update.sh` all drive).
pub use store::reindex;
