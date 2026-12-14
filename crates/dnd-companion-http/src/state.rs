//! Shared application state for the HTTP layer.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use dnd_companion_index::SourceProvider;
use url::Url;

use crate::auth::LoginRateLimiter;

/// HTTP-layer settings, derived by the app crate from its `Config`.
#[derive(Debug, Clone)]
pub struct HttpSettings {
    /// Absolute public base URL (no trailing slash, no path).
    pub public_base_url: Url,
    /// Trust `X-Forwarded-*` headers (behind the reverse proxy).
    pub trusted_proxy: bool,
    /// Set the `Secure` flag on cookies (public https deployment).
    pub cookie_secure: bool,
    /// Upstream for the 2014-edition docs proxy (`/docs/2014/`).
    pub docs_2014_url: Url,
    /// Upstream for the 2024-edition docs proxy (`/docs/2024/`).
    pub docs_2024_url: Url,
    /// Upstream for the notes proxy (`/notes/`).
    pub notes_url: Url,
}

/// Rules-index settings injected by the app (M3): the source-provider
/// list (ADR-007) for the re-index command, the embeddings seam flag,
/// and the in-memory rebuild-in-progress marker (the transactional
/// rebuild is all-or-nothing; this flag is presentation state only).
#[derive(Debug)]
pub struct IndexSettings {
    pub providers: Vec<SourceProvider>,
    pub embeddings_enabled: bool,
}

impl IndexSettings {
    /// Test default: no providers (empty index), embeddings off.
    pub fn empty() -> Self {
        IndexSettings {
            providers: Vec::new(),
            embeddings_enabled: false,
        }
    }
}

impl HttpSettings {
    /// Maps a proxy path prefix to its configured upstream.
    pub fn upstream_for(&self, prefix: &str) -> Option<&Url> {
        match prefix {
            "/docs/2014" => Some(&self.docs_2014_url),
            "/docs/2024" => Some(&self.docs_2024_url),
            "/notes" => Some(&self.notes_url),
            _ => None,
        }
    }
}

struct Inner {
    pool: sqlx::SqlitePool,
    settings: HttpSettings,
    client: reqwest::Client,
    rate_limiter: LoginRateLimiter,
    index: IndexSettings,
    /// True while an owner-triggered background re-index runs.
    index_running: AtomicBool,
}

/// Cloneable shared state.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    pub fn new(
        pool: sqlx::SqlitePool,
        settings: HttpSettings,
        rate_limiter: LoginRateLimiter,
        index: IndexSettings,
    ) -> anyhow::Result<Self> {
        // Plain-http internal client only (no TLS features): every upstream
        // (5e.tools static servers, SilverBullet, MCP, Ollama) is LAN-internal
        // by design; endpoints come from configuration only (CWE-918).
        // Upstream redirects are handled by the browser inside the iframe,
        // not silently followed by the proxy.
        let client = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(5))
            .timeout(std::time::Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self(Arc::new(Inner {
            pool,
            settings,
            client,
            rate_limiter,
            index,
            index_running: AtomicBool::new(false),
        })))
    }

    pub fn pool(&self) -> &sqlx::SqlitePool {
        &self.0.pool
    }

    pub fn settings(&self) -> &HttpSettings {
        &self.0.settings
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.0.client
    }

    pub fn rate_limiter(&self) -> &LoginRateLimiter {
        &self.0.rate_limiter
    }

    pub fn index(&self) -> &IndexSettings {
        &self.0.index
    }

    /// Tries to mark a re-index as running; `false` means one is already
    /// in progress (the endpoint answers 409).
    pub fn begin_index_run(&self) -> bool {
        self.0
            .index_running
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn end_index_run(&self) {
        self.0.index_running.store(false, Ordering::Release);
    }

    pub fn index_running(&self) -> bool {
        self.0.index_running.load(Ordering::Acquire)
    }
}
