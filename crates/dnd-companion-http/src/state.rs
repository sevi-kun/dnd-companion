//! Shared application state for the HTTP layer.

use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use dnd_companion_ai::ports::{NotesAccess, RulesSearch, ToolError};
use dnd_companion_ai::{BoxFuture, LlmClient, UnreachableClient};
use dnd_companion_index::SourceProvider;
use dnd_companion_notes::rest::NotesClient;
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

/// The AI runtime's probed status (spec §5.5): refreshed at startup and
/// lazily on `/chat/status` / send when the endpoint was down.
#[derive(Debug, Clone)]
pub struct AiStatus {
    /// Whether the LLM endpoint answered its capability probe.
    pub available: bool,
    /// Whether the model advertises tool calling (no-tools degradation
    /// otherwise).
    pub tools: bool,
    pub model: String,
}

/// The notes-stack wiring injected by the app (M5): the `NotesClient`
/// port — the only seam through which the approval gate, the journal
/// command, and the sheet mirror write to the SilverBullet space. The
/// tokens live in the client impl's environment, never here in a
/// response.
#[derive(Clone)]
pub struct NotesSettings {
    pub client: Arc<dyn NotesClient>,
}

impl NotesSettings {
    /// Wiring default for tests: a client that fails closed (no
    /// configured SilverBullet). Routes surface this as "notes backend
    /// not reachable".
    pub fn unconfigured() -> Self {
        struct UnconfiguredNotes;
        impl NotesClient for UnconfiguredNotes {
            fn read_page(
                &self,
                _path: &str,
            ) -> BoxFuture<
                '_,
                Result<
                    Option<dnd_companion_notes::rest::NoteSnapshot>,
                    dnd_companion_notes::error::NotesError,
                >,
            > {
                Box::pin(async {
                    Err(dnd_companion_notes::error::NotesError::Auth { status: 401 })
                })
            }
            fn write_page(
                &self,
                _path: &str,
                _content: &str,
                _precondition: dnd_companion_notes::rest::WritePrecondition,
            ) -> BoxFuture<'_, Result<Option<String>, dnd_companion_notes::error::NotesError>>
            {
                Box::pin(async {
                    Err(dnd_companion_notes::error::NotesError::Auth { status: 401 })
                })
            }
        }
        NotesSettings {
            client: Arc::new(UnconfiguredNotes),
        }
    }
}

/// The AI wiring injected by the app (ADR-006): the `LlmClient` (the only
/// seam to the LLM), the tool-executor ports, and the probed status.
/// `dnd-companion-http` never talks to Ollama directly.
#[derive(Clone)]
pub struct AiSettings {
    pub client: Arc<dyn LlmClient>,
    pub rules: Arc<dyn RulesSearch>,
    pub notes: Arc<dyn NotesAccess>,
    pub status: Arc<Mutex<AiStatus>>,
    /// Per-LLM-call timeout (whole stream consumption of one call).
    pub call_timeout: Duration,
    /// Overall per-turn deadline for the tool loop (all AI calls have
    /// timeouts; the turn gets a bounded multiple of the per-call one).
    pub turn_timeout: Duration,
}

impl AiSettings {
    pub fn new(
        client: Arc<dyn LlmClient>,
        rules: Arc<dyn RulesSearch>,
        notes: Arc<dyn NotesAccess>,
        status: AiStatus,
        call_timeout: Duration,
        turn_timeout: Duration,
    ) -> Self {
        AiSettings {
            client,
            rules,
            notes,
            status: Arc::new(Mutex::new(status)),
            call_timeout,
            turn_timeout,
        }
    }

    /// Test/wiring default: an unreachable client and empty executors —
    /// the chat shows its offline state.
    pub fn offline(model: &str) -> Self {
        AiSettings::new(
            Arc::new(UnreachableClient),
            Arc::new(dnd_companion_ai::ports::NoRules),
            Arc::new(NoNotes),
            AiStatus {
                available: false,
                tools: false,
                model: model.to_string(),
            },
            Duration::from_secs(30),
            Duration::from_secs(300),
        )
    }

    /// Locks the status mutex (a poisoned lock means a thread panicked
    /// while holding it; the status is plain data, so recover it).
    fn lock_status(&self) -> std::sync::MutexGuard<'_, AiStatus> {
        match self.status.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn status(&self) -> AiStatus {
        self.lock_status().clone()
    }

    /// Marks the endpoint unavailable (called when a send fails with an
    /// unreachable/timeout error, so the chat flips to its offline state).
    pub fn set_available(&self, available: bool) {
        self.lock_status().available = available;
    }

    /// Re-probes the endpoint (bounded) and updates the status.
    pub async fn probe(&self, timeout: Duration) {
        let res = tokio::time::timeout(timeout, self.client.capabilities()).await;
        let mut status = self.lock_status();
        match res {
            Ok(Ok(caps)) => {
                status.available = true;
                status.tools = caps.tools;
            }
            Ok(Err(e)) => {
                tracing::warn!(%e, "LLM capability probe failed");
                status.available = false;
            }
            Err(_) => {
                tracing::warn!("LLM capability probe timed out");
                status.available = false;
            }
        }
    }
}

/// Notes stub for the offline/test wiring (the real one is
/// `dnd-companion-notes`, injected by the app in production).
struct NoNotes;

impl NotesAccess for NoNotes {
    fn search_notes(
        &self,
        _query: &str,
        _limit: u8,
    ) -> BoxFuture<'_, Result<Vec<dnd_companion_ai::NoteHit>, ToolError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn read_note(
        &self,
        _path: &str,
    ) -> BoxFuture<'_, Result<dnd_companion_ai::NoteExcerpt, ToolError>> {
        Box::pin(async {
            Ok(dnd_companion_ai::NoteExcerpt {
                path: String::new(),
                content: String::new(),
            })
        })
    }
}

struct Inner {
    pool: sqlx::SqlitePool,
    settings: HttpSettings,
    client: reqwest::Client,
    rate_limiter: LoginRateLimiter,
    index: IndexSettings,
    ai: AiSettings,
    notes: NotesSettings,
    /// True while an owner-triggered background re-index runs.
    index_running: AtomicBool,
}

/// Cloneable shared state.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

impl AppState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        pool: sqlx::SqlitePool,
        settings: HttpSettings,
        rate_limiter: LoginRateLimiter,
        index: IndexSettings,
        ai: AiSettings,
        notes: NotesSettings,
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
            ai,
            notes,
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

    pub fn ai(&self) -> &AiSettings {
        &self.0.ai
    }

    /// The notes-stack wiring (M5): the write seam for the approval gate.
    pub fn notes(&self) -> &NotesSettings {
        &self.0.notes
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
