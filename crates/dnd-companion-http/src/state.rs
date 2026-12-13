//! Shared application state for the HTTP layer.

use std::sync::Arc;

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
}

/// Cloneable shared state.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    pub fn new(
        pool: sqlx::SqlitePool,
        settings: HttpSettings,
        rate_limiter: LoginRateLimiter,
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
}
