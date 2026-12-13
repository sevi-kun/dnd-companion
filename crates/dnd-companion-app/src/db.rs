//! SQLite pool bootstrap: WAL mode, foreign keys, migrations at startup
//! (docs/ARCHITECTURE.md §3 — migrations live in this crate).

use std::str::FromStr;
use std::time::Duration;

use anyhow::{Context, Result};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

/// Connects (creating the database file when missing) with the pragmas the
/// architecture requires: WAL journal mode and enforced foreign keys.
pub async fn connect(database_url: &str) -> Result<sqlx::SqlitePool> {
    let options = SqliteConnectOptions::from_str(database_url)
        .with_context(|| format!("invalid database URL: {database_url}"))?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5));

    let pool = SqlitePoolOptions::new()
        .max_connections(5)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .with_context(|| "could not open the SQLite database (is the data dir writable?)")?;
    Ok(pool)
}

/// Runs the embedded migrations (crates/dnd-companion-app/migrations).
pub async fn migrate(pool: &sqlx::SqlitePool) -> Result<()> {
    sqlx::migrate!()
        .run(pool)
        .await
        .with_context(|| "database migrations failed")?;
    Ok(())
}
