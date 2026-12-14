//! Thin binary for dnd-companion: configuration, tracing, dependency
//! injection, migrations, and the invite-only account CLI — business logic
//! lives in the library crates (docs/ARCHITECTURE.md §4).
//!
//! Usage:
//!   dnd-companion [serve]          start the HTTP server (default)
//!   dnd-companion create-owner NAME   create the first owner on a fresh database (password on stdin)
//!   dnd-companion create-user NAME [--role friend|owner]
//!   dnd-companion reindex          rebuild the rules index from the source providers
//!   dnd-companion healthcheck      GET /healthz on the bound port (exit 0/1)

mod config;
mod db;

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use config::Config;
use dnd_companion_ai::ollama::OllamaClient;
use dnd_companion_ai::ports::{NotesAccess, RulesSearch};
use dnd_companion_ai::tool_loop::MAX_ITERATIONS;
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::state::{
    AiSettings, AiStatus, AppState, HttpSettings, IndexSettings, NotesSettings,
};
use dnd_companion_index::{EmbeddingSearch, EmbeddingWriter, IndexRulesSearch};
use dnd_companion_notes::access::McpNotes;
use dnd_companion_notes::mcp::SilverBulletMcp;
use dnd_companion_notes::rest::SilverBulletClient;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    match args.first().map(String::as_str) {
        None | Some("serve") => runtime.block_on(serve()),
        Some("create-owner") => runtime.block_on(create_account(&args[1..], "owner", true)),
        Some("create-user") => runtime.block_on(create_account(&args[1..], "", false)),
        Some("reindex") => runtime.block_on(reindex(&args[1..])),
        Some("embed") => runtime.block_on(embed(&args[1..])),
        Some("healthcheck") => runtime.block_on(healthcheck()),
        Some("help") | Some("--help") | Some("-h") => {
            print_usage();
            Ok(())
        }
        Some(other) => {
            print_usage();
            bail!("unknown command: {other}")
        }
    }
}

fn print_usage() {
    println!("dnd-companion {}", env!("CARGO_PKG_VERSION"));
    println!("  serve                 start the HTTP server (default)");
    println!(
        "  create-owner NAME     create the first owner on a fresh database (password on stdin)"
    );
    println!("  create-user NAME [--role friend|owner]  invite a user (or add another owner)");
    println!("  reindex [--force]     rebuild the rules index (run after updating 5e.tools;");
    println!("                        --force rebuilds even when the content fingerprint matches)");
    println!(
        "  embed                 write missing rules embeddings (only with DND_LLM_EMBEDDINGS_ENABLED=true)"
    );
    println!("  healthcheck           probe GET /healthz and exit 0/1");
}

async fn serve() -> Result<()> {
    init_tracing();

    let cfg = Config::load()?;
    // Non-secret configuration at startup for operators (never tokens).
    tracing::info!(
        addr = %cfg.http_addr,
        public = %cfg.public_base_url,
        trusted_proxy = cfg.trusted_proxy,
        "starting dnd-companion"
    );
    tracing::debug!(
        llm_endpoint = %cfg.llm.endpoint,
        llm_model = %cfg.llm.model,
        llm_timeout_secs = cfg.llm.timeout_secs,
        llm_embeddings = cfg.llm.embeddings_enabled,
        silverbullet = %cfg.notes.silverbullet_url,
        silverbullet_mcp = %cfg.notes.silverbullet_mcp_url,
        docs_2014 = %cfg.docs.url_2014,
        docs_2024 = %cfg.docs.url_2024,
        providers = cfg
            .rules_sources
            .providers
            .iter()
            .map(|p| format!("{}={}({})", p.tag, p.ruleset, p.dir.display()))
            .collect::<Vec<_>>()
            .join(", "),
        data_dir = %cfg.data_dir.display(),
        sb_token_set = cfg.notes.silverbullet_auth_token.is_some(),
        sb_mcp_token_set = cfg.notes.silverbullet_mcp_token.is_some(),
        "configuration"
    );

    let pool = db::connect(&cfg.database_url).await?;
    db::migrate(&pool).await?;

    // Startup housekeeping: drop expired sessions.
    let removed = auth::delete_expired_sessions(&pool).await?;
    if removed > 0 {
        tracing::info!(removed, "expired sessions removed");
    }

    let settings = HttpSettings {
        public_base_url: cfg.public_base_url.clone(),
        trusted_proxy: cfg.trusted_proxy,
        cookie_secure: cfg.cookie_secure(),
        docs_2014_url: cfg.docs.url_2014.clone(),
        docs_2024_url: cfg.docs.url_2024.clone(),
        notes_url: cfg.notes.silverbullet_url.clone(),
    };
    let index = IndexSettings {
        providers: cfg.rules_sources.providers.clone(),
        embeddings_enabled: cfg.llm.embeddings_enabled,
    };

    // M4 AI wiring (ADR-006): the Ollama client is the only LLM seam; the
    // capability is probed at startup (non-fatal — the chat starts in its
    // offline state and re-probes lazily on /chat/status and on send).
    let call_timeout = Duration::from_secs(cfg.llm.timeout_secs.max(1));
    let llm: Arc<dyn dnd_companion_ai::LlmClient> = Arc::new(
        OllamaClient::new(
            cfg.llm.endpoint.clone(),
            cfg.llm.model.clone(),
            cfg.llm.embed_model.clone(),
            Duration::from_secs(5),
            call_timeout,
        )
        .context("could not build the LLM client")?,
    );
    let probed = tokio::time::timeout(Duration::from_secs(10), llm.capabilities()).await;
    let ai_status = match probed {
        Ok(Ok(caps)) => {
            tracing::info!(tools = caps.tools, model = %cfg.llm.model, "LLM capability probed");
            AiStatus {
                available: true,
                tools: caps.tools,
                model: cfg.llm.model.clone(),
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(%e, "LLM capability probe failed; chat starts offline");
            AiStatus {
                available: false,
                tools: false,
                model: cfg.llm.model.clone(),
            }
        }
        Err(_) => {
            tracing::warn!("LLM capability probe timed out; chat starts offline");
            AiStatus {
                available: false,
                tools: false,
                model: cfg.llm.model.clone(),
            }
        }
    };
    let rules_search: Arc<dyn RulesSearch> = if cfg.llm.embeddings_enabled {
        Arc::new(IndexRulesSearch::with_embeddings(
            pool.clone(),
            EmbeddingSearch {
                client: llm.clone(),
                model: cfg.llm.embed_model.clone(),
            },
        ))
    } else {
        Arc::new(IndexRulesSearch::fts_only(pool.clone()))
    };
    // M5 notes wiring: the tool loop's read-only NotesAccess runs over
    // silverbullet-mcp; the write seam (approval gate, journal, sheet
    // mirror) is the SilverBullet file-CRUD client. Both take their
    // endpoint and token from configuration only; the browser never sees
    // a token. Unconfigured tokens keep the app running (note tools answer
    // a clear "not configured" error; writes fail closed at the gate).
    let notes: Arc<dyn NotesAccess> = Arc::new(McpNotes::new(Arc::new(
        SilverBulletMcp::new(
            cfg.notes.silverbullet_mcp_url.clone(),
            cfg.notes.silverbullet_mcp_token.clone(),
        )
        .context("could not build the silverbullet-mcp client")?,
    )));
    let notes_write = NotesSettings {
        client: Arc::new(
            SilverBulletClient::new(
                cfg.notes.silverbullet_url.clone(),
                cfg.notes.silverbullet_auth_token.clone(),
            )
            .context("could not build the SilverBullet client")?,
        ),
    };
    let turn_timeout = call_timeout * (MAX_ITERATIONS as u32 + 2);
    let ai = AiSettings::new(
        llm.clone(),
        rules_search,
        notes,
        ai_status,
        call_timeout,
        turn_timeout,
    );
    let state = AppState::new(
        pool.clone(),
        settings,
        LoginRateLimiter::new(),
        index,
        ai,
        notes_write,
    )?;

    // Embeddings writer (M4 seam): when enabled, keep the vectors filled in
    // the background; a re-index clears stale vectors and this refills them.
    if cfg.llm.embeddings_enabled {
        let pool_bg = pool.clone();
        let client_bg = llm.clone();
        let model_bg = cfg.llm.embed_model.clone();
        tokio::spawn(async move {
            loop {
                let report = {
                    let writer = EmbeddingWriter::new(&pool_bg, &*client_bg, &model_bg);
                    writer.embed_missing(None, 100).await
                };
                match report {
                    Ok(rep) if rep.embedded > 0 => {
                        tracing::info!(
                            embedded = rep.embedded,
                            batches = rep.batches,
                            "rules embeddings written"
                        );
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    Ok(_) => {
                        // Nothing missing: re-check periodically (a re-index
                        // clears vectors and this refills them).
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    Err(e) => {
                        tracing::warn!(%e, "embeddings writer run failed (will retry)");
                        tokio::time::sleep(Duration::from_secs(30)).await;
                    }
                }
            }
        });
    }

    let app = dnd_companion_http::router(state);

    let listener = tokio::net::TcpListener::bind(cfg.http_addr)
        .await
        .with_context(|| "could not bind the HTTP address")?;
    tracing::info!(addr = %cfg.http_addr, "listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

/// Shared by `create-owner` / `create-user`: reads the password from stdin
/// (no echo prompts, no arguments — keeps secrets out of shell history).
///
/// `enforce_single_owner` distinguishes the two subcommands (finding #82):
/// only `create-owner` — the fresh-database bootstrap — refuses when any
/// account exists; `create-user --role owner` is the documented way to
/// add further owners and must succeed on a non-empty database (the
/// pre-fix guard made it fail with a message pointing at itself).
async fn create_account(
    args: &[String],
    default_role: &str,
    enforce_single_owner: bool,
) -> Result<()> {
    init_tracing();
    let Some(username) = args.first() else {
        bail!("usage: create-user NAME [--role friend|owner]");
    };
    let mut role = if default_role.is_empty() {
        "friend"
    } else {
        default_role
    };
    let mut it = args[1..].iter();
    while let Some(arg) = it.next() {
        if arg == "--role" {
            let Some(value) = it.next() else {
                bail!("--role needs a value (friend|owner)");
            };
            role = value;
        } else {
            bail!("unexpected argument: {arg}");
        }
    }

    let password = read_password()?;
    if password != read_password_confirm()? {
        bail!("passwords do not match");
    }

    let cfg = Config::load()?;
    let pool = db::connect(&cfg.database_url).await?;
    db::migrate(&pool).await?;

    insert_account(&pool, username, &password, role, enforce_single_owner).await?;
    println!("Account '{username}' created with role '{role}'.");
    Ok(())
}

/// The DB half of account creation, unit-testable: the single-owner guard
/// (bootstrap only) plus the insert. The role is validated by
/// `auth::create_user` (owner|friend only).
async fn insert_account(
    pool: &sqlx::SqlitePool,
    username: &str,
    password: &str,
    role: &str,
    enforce_single_owner: bool,
) -> Result<()> {
    if enforce_single_owner && role == "owner" && auth::user_count(pool).await? > 0 {
        // `create-owner` is the FIRST-owner bootstrap: on a fresh database.
        // Additional owners are a deliberate `create-user NAME --role
        // owner` — that path no longer carries this guard (#82).
        bail!(
            "an owner account already exists; the first owner comes from create-owner on a fresh database"
        );
    }
    auth::create_user(pool, username, password, role).await?;
    tracing::info!(username = username.to_lowercase(), role, "account created");
    Ok(())
}

/// Reads a password from stdin. On a terminal the input is hidden (no echo,
/// M1 deferred item, via `rpassword`); when stdin is piped (scripts,
/// containers) a plain line is read instead so automation keeps working.
fn read_password() -> Result<String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        eprint!("Password: ");
        let pw = rpassword::read_password().context("could not read the password")?;
        eprintln!();
        return Ok(pw);
    }
    eprint!("Password (piped stdin; pipe it in): ");
    read_line_stdin()
}

fn read_password_confirm() -> Result<String> {
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() {
        eprint!("Confirm password: ");
        let pw = rpassword::read_password().context("could not read the password confirmation")?;
        eprintln!();
        return Ok(pw);
    }
    eprint!("Confirm password: ");
    read_line_stdin()
}

fn read_line_stdin() -> Result<String> {
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("could not read from stdin")?;
    eprintln!();
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// Rebuilds the rules index from the configured source providers
/// (spec §5.3): the manual re-index command run after updating the
/// 5e.tools clones (`deploy/update.sh` drives it). Idempotent — an
/// unchanged content fingerprint is a reported no-op. `--force` skips
/// that detection (the escape hatch after an extraction-code change).
/// The embeddings seam stays off unless the config flag enables it
/// (M4 consumer).
async fn reindex(args: &[String]) -> Result<()> {
    let mut force = false;
    for arg in args {
        if arg == "--force" {
            force = true;
        } else {
            bail!("unexpected argument: {arg} (usage: reindex [--force])");
        }
    }
    init_tracing();
    let cfg = Config::load()?;
    let pool = db::connect(&cfg.database_url).await?;
    db::migrate(&pool).await?;
    let report = dnd_companion_index::reindex(&pool, &cfg.rules_sources.providers, force).await?;
    for r in &report.rulesets {
        if r.unchanged {
            println!(
                "[reindex] {}: unchanged (fingerprint {}), nothing to do",
                r.ruleset, r.fingerprint
            );
        } else {
            println!(
                "[reindex] {}: {} entities indexed, {} skipped (fingerprint {})",
                r.ruleset, r.entity_count, r.skipped_entities, r.fingerprint
            );
        }
    }
    for ruleset in &report.purged {
        println!("[reindex] {ruleset}: purged (no provider configured for this ruleset any more)");
    }
    Ok(())
}

/// Writes missing rules embeddings via the configured Ollama endpoint
/// (the M4 embeddings seam; a no-op suggestion when the flag is off — the
/// vectors are only used when `DND_LLM_EMBEDDINGS_ENABLED=true`).
async fn embed(args: &[String]) -> Result<()> {
    if let Some(arg) = args.first() {
        bail!("unexpected argument: {arg} (usage: embed)");
    }
    init_tracing();
    let cfg = Config::load()?;
    if !cfg.llm.embeddings_enabled {
        println!("[embed] DND_LLM_EMBEDDINGS_ENABLED is off — nothing to do (FTS5-only mode)");
        return Ok(());
    }
    let pool = db::connect(&cfg.database_url).await?;
    db::migrate(&pool).await?;
    let call_timeout = Duration::from_secs(cfg.llm.timeout_secs.max(1));
    let client = OllamaClient::new(
        cfg.llm.endpoint.clone(),
        cfg.llm.model.clone(),
        cfg.llm.embed_model.clone(),
        Duration::from_secs(5),
        call_timeout,
    )?;
    let writer = EmbeddingWriter::new(&pool, &client, &cfg.llm.embed_model);
    let report = writer.embed_missing(None, 1000).await?;
    println!(
        "[embed] embedded {} entities in {} batches ({} skipped bad vectors)",
        report.embedded, report.batches, report.skipped_bad_vectors
    );
    Ok(())
}

/// Probes the health endpoint on the bound port (used as the container
/// healthcheck; the image has no shell or curl).
async fn healthcheck() -> Result<()> {
    let cfg = Config::load()?;
    let port = cfg.http_addr.port();
    let url = format!("http://127.0.0.1:{port}/healthz");
    let response = reqwest::get(&url)
        .await
        .with_context(|| "health probe failed")?;
    if response.status().is_success() {
        Ok(())
    } else {
        bail!("healthcheck failed: {} returned {}", url, response.status())
    }
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

#[cfg(test)]
mod account_tests {
    use super::*;
    use std::str::FromStr;

    /// Finding #82's pin: `create-owner` keeps its fresh-database
    /// bootstrap requirement, `create-user --role owner` succeeds on a
    /// non-empty database (the documented way to add owners — the
    /// pre-fix guard made it fail with a message pointing at itself),
    /// and plain `create-user` (friend) is unchanged.
    #[tokio::test]
    async fn owner_creation_paths_follow_the_documented_intent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("t.db");
        let options = sqlx::sqlite::SqliteConnectOptions::from_str(&format!(
            "sqlite://{}?mode=rwc",
            db_path.display()
        ))
        .expect("db url")
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .expect("pool");
        db::migrate(&pool).await.expect("migrations");

        // Fresh database: create-owner (bootstrap) succeeds.
        insert_account(&pool, "bootstrap", "correct-horse-battery-1", "owner", true)
            .await
            .expect("create-owner on a fresh database");

        // Non-empty database: create-owner refuses (the bootstrap is
        // over — the message now says so honestly).
        let refused =
            insert_account(&pool, "second", "correct-horse-battery-2", "owner", true).await;
        assert!(
            refused.is_err(),
            "create-owner must refuse on a non-empty DB"
        );

        // Non-empty database: create-user --role owner SUCCEEDS (the
        // deliberate act the comment always described; pre-fix this was
        // the failing path the error message recommended).
        insert_account(&pool, "second", "correct-horse-battery-2", "owner", false)
            .await
            .expect("create-user --role owner on a non-empty database");
        let row: (String,) = sqlx::query_as("SELECT role FROM users WHERE username = 'second'")
            .fetch_one(&pool)
            .await
            .expect("row");
        assert_eq!(row.0, "owner");

        // Plain create-user (friend) is unchanged and still works.
        insert_account(&pool, "pal", "correct-horse-battery-3", "friend", false)
            .await
            .expect("create-user friend on a non-empty database");
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
            .fetch_one(&pool)
            .await
            .expect("count");
        assert_eq!(count, 3);
    }
}
