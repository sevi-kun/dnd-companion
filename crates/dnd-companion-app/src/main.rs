//! Thin binary for dnd-companion: configuration, tracing, dependency
//! injection, migrations, and the invite-only account CLI — business logic
//! lives in the library crates (docs/ARCHITECTURE.md §4).
//!
//! Usage:
//!   dnd-companion [serve]          start the HTTP server (default)
//!   dnd-companion create-owner NAME   create the first owner (password on stdin)
//!   dnd-companion create-user NAME [--role friend|owner]
//!   dnd-companion reindex          rebuild the rules index from the source providers
//!   dnd-companion healthcheck      GET /healthz on the bound port (exit 0/1)

mod config;
mod db;

use anyhow::{Context, Result, bail};
use config::Config;
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::state::{AppState, HttpSettings, IndexSettings};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    match args.first().map(String::as_str) {
        None | Some("serve") => runtime.block_on(serve()),
        Some("create-owner") => runtime.block_on(create_account(&args[1..], "owner")),
        Some("create-user") => runtime.block_on(create_account(&args[1..], "")),
        Some("reindex") => runtime.block_on(reindex(&args[1..])),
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
    println!("  create-owner NAME     create the first owner (password on stdin)");
    println!("  create-user NAME [--role friend|owner]  invite a user");
    println!("  reindex [--force]     rebuild the rules index (run after updating 5e.tools;");
    println!("                        --force rebuilds even when the content fingerprint matches)");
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
    let state = AppState::new(pool, settings, LoginRateLimiter::new(), index)?;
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
async fn create_account(args: &[String], default_role: &str) -> Result<()> {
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

    if role == "owner" && auth::user_count(&pool).await? > 0 {
        // The first owner comes from `create-owner` on a fresh database;
        // additional owners are a deliberate `create-user --role owner`.
        bail!("an account already exists; use create-user NAME --role owner");
    }
    auth::create_user(&pool, username, &password, role).await?;
    tracing::info!(username = username.to_lowercase(), role, "account created");
    println!("Account '{username}' created with role '{role}'.");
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
