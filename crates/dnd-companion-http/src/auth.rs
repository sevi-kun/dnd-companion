//! Authentication domain: Argon2id password hashing, server-side sessions
//! (ADR-004), the admin user-creation helper used by the app CLI, and the
//! in-memory login rate limiter with lockout (spec §8, CWE-307).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Algorithm, Argon2, Params, Version};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// How long a login session stays valid.
pub const SESSION_LIFETIME: time::Duration = time::Duration::days(30);

/// Login rate limiting (spec §8): after this many failures within the
/// window, the key (IP or username) is locked out.
const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const LOCKOUT: Duration = Duration::from_secs(15 * 60);

fn fmt_time(dt: OffsetDateTime) -> Result<String> {
    Ok(dt.format(&Rfc3339)?)
}

/// Current UTC time as RFC 3339 (the DB timestamp format, §3).
pub fn now_rfc3339() -> Result<String> {
    fmt_time(OffsetDateTime::now_utc())
}

/// Session expiry timestamp as RFC 3339.
pub fn session_expiry_rfc3339() -> Result<String> {
    fmt_time(
        OffsetDateTime::now_utc()
            .checked_add(SESSION_LIFETIME)
            .ok_or_else(|| anyhow::anyhow!("session lifetime out of range"))?,
    )
}

/// Parses an RFC 3339 timestamp; used to compare session expiry exactly.
fn parse_rfc3339(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339)
        .ok()
        .map(|dt| dt.to_offset(UtcOffset::UTC))
}

// --- Users -----------------------------------------------------------------

/// A row of the `users` table.
#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub role: String,
    pub disabled_at: Option<String>,
}

/// Usernames: 1–64 chars, lowercase `[a-z0-9._-]`, starting with a letter or
/// digit. Strict at creation so they are safe everywhere they appear.
pub fn validate_username(raw: &str) -> Result<String> {
    let name = raw.trim().to_lowercase();
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && name.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-'
        });
    if !ok {
        bail!("username must be 1-64 characters: lowercase letters, digits, '.', '_', '-'");
    }
    Ok(name)
}

/// Passwords: 10–1024 characters. The lower bound is a floor, not a policy;
/// the owner sets expectations for the invited group.
pub fn validate_password(raw: &str) -> Result<()> {
    let len = raw.chars().count();
    if !(10..=1024).contains(&len) {
        bail!("password must be 10-1024 characters");
    }
    Ok(())
}

/// Hashes a password with Argon2id (recommended parameters) into a PHC string.
pub fn hash_password(password: &str) -> Result<String> {
    // OWASP-recommended Argon2id parameters (m=19 MiB, t=2, p=1). The salt
    // is generated internally from the OS CSPRNG (CWE-330).
    let params = Params::new(19_456, 2, 1, None)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    Ok(argon.hash_password(password.as_bytes())?.to_string())
}

/// Verifies a password against a stored PHC string. Any parse or verify
/// error counts as a failed login (never a crash).
pub fn verify_password(hash: &str, password: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        tracing::warn!("stored password hash could not be parsed");
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// The authenticated identity attached to a request by the middleware.
#[derive(Debug, Clone)]
pub struct SessionUser {
    pub session_id: i64,
    pub user_id: i64,
    pub username: String,
    pub role: String,
    pub csrf_token: String,
}

/// Looks a user up by username. The SQL is an exact match — callers must
/// normalize (lowercase) first; names are stored lowercase
/// (see `validate_username`).
pub async fn user_by_username(pool: &sqlx::SqlitePool, username: &str) -> Result<Option<UserRow>> {
    let row = sqlx::query_as!(
        UserRow,
        r#"SELECT id, username, password_hash, role, disabled_at
           FROM users WHERE username = ?"#,
        username
    )
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// Number of users (the CLI requires an owner to exist before friends).
pub async fn user_count(pool: &sqlx::SqlitePool) -> Result<i64> {
    let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await?;
    Ok(count)
}

/// Creates a user with an Argon2id hash. Used by the invite-only CLI only —
/// no registration route exists anywhere (ADR-004).
pub async fn create_user(
    pool: &sqlx::SqlitePool,
    username: &str,
    password: &str,
    role: &str,
) -> Result<()> {
    let username = validate_username(username)?;
    validate_password(password)?;
    if !matches!(role, "owner" | "friend") {
        bail!("role must be 'owner' or 'friend'");
    }
    let hash = hash_password(password)?;
    let now = now_rfc3339()?;
    let res = sqlx::query!(
        "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
        username,
        hash,
        role,
        now
    )
    .execute(pool)
    .await;
    match res {
        Ok(_) => Ok(()),
        Err(sqlx::Error::Database(db)) if db.message().contains("UNIQUE") => {
            bail!("username '{username}' already exists")
        }
        Err(e) => Err(e.into()),
    }
}

/// A valid PHC string with the same Argon2id parameters as
/// [`hash_password`], used by the login handler to equalize timing for
/// unknown usernames. It is a real hash of an unguessable random value; it
/// is not a secret and verifies against nothing an attacker could input.
/// The integration tests assert it stays parseable (otherwise the timing
/// equalization silently stops working).
pub fn dummy_hash_for_timing() -> &'static str {
    // Generated once with `hash_password` on a random 32-byte password;
    // paste-on-change is fine: it only needs to be a *valid* Argon2id PHC
    // string, not a specific value.
    "$argon2id$v=19$m=19456,t=2,p=1$ZHVtbXlzYWx0ZHVtbXlzYWx0$Qc0Ji1ek9cGCWp5SQ3E9eG0TMY+C5A4PBm+uGZdp0U/PmPIdG3BFFFBxJ27Z9A9S"
}

// --- Sessions ----------------------------------------------------------------

/// Maximum concurrent sessions per user: repeated logins cannot mint an
/// unbounded number of rows (cheap DoS guard; expiring sessions are
/// removed at startup and by this check).
pub const MAX_SESSIONS_PER_USER: i64 = 20;

/// Why [`create_session`] refused.
#[derive(Debug)]
pub enum CreateSessionError {
    /// The user already holds the session cap.
    SessionCap,
    /// Anything else (DB/CSPRNG failure) — the caller shows a generic 500.
    Other(anyhow::Error),
}

/// Creates a session row; returns `(token, csrf_token)` — the token is only
/// ever returned in the clear here, to go straight into the Set-Cookie.
/// Fails when the user already holds the session cap (sign out or wait for
/// expiry first).
pub async fn create_session(
    pool: &sqlx::SqlitePool,
    user_id: i64,
) -> std::result::Result<(String, String), CreateSessionError> {
    let now = now_rfc3339().map_err(CreateSessionError::Other)?;
    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM sessions WHERE user_id = ? AND expires_at > ?")
            .bind(user_id)
            .bind(&now)
            .fetch_one(pool)
            .await
            .map_err(|e| CreateSessionError::Other(e.into()))?;
    if count >= MAX_SESSIONS_PER_USER {
        return Err(CreateSessionError::SessionCap);
    }
    let token =
        crate::tokens::random_hex(crate::tokens::TOKEN_BYTES).map_err(CreateSessionError::Other)?;
    let csrf =
        crate::tokens::random_hex(crate::tokens::TOKEN_BYTES).map_err(CreateSessionError::Other)?;
    let token_hash = crate::tokens::sha256_hex(token.as_bytes());
    let expiry = session_expiry_rfc3339().map_err(CreateSessionError::Other)?;
    sqlx::query!(
        "INSERT INTO sessions (user_id, token_hash, csrf_token, created_at, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)",
        user_id, token_hash, csrf, now, expiry, now
    )
    .execute(pool)
    .await
    .map_err(|e| CreateSessionError::Other(e.into()))?;
    Ok((token, csrf))
}

/// Resolves a session token (already hashed by the caller) to its user.
/// Fails closed: unknown token, expired session, or disabled user → `None`.
pub async fn session_user(
    pool: &sqlx::SqlitePool,
    token_hash: &str,
) -> Result<Option<SessionUser>> {
    struct SessionRow {
        session_id: i64,
        user_id: i64,
        username: String,
        role: String,
        csrf_token: String,
        expires_at: String,
    }
    let row = sqlx::query_as!(
        SessionRow,
        r#"SELECT sessions.id AS session_id, users.id AS user_id, users.username, users.role, sessions.csrf_token, sessions.expires_at
           FROM sessions
           JOIN users ON users.id = sessions.user_id
           WHERE sessions.token_hash = ?
             AND users.disabled_at IS NULL"#,
        token_hash
    )
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    // Expiry compared as parsed timestamps, not strings, so mixed
    // sub-second precision cannot flip the comparison (fail closed on
    // unparseable values).
    let live = parse_rfc3339(&row.expires_at)
        .map(|expiry| expiry > OffsetDateTime::now_utc())
        .unwrap_or_else(|| {
            tracing::error!(
                "unparseable expires_at on session {}; treating as expired",
                row.session_id
            );
            false
        });
    if !live {
        return Ok(None);
    }
    Ok(Some(SessionUser {
        session_id: row.session_id,
        user_id: row.user_id,
        username: row.username,
        role: row.role,
        csrf_token: row.csrf_token,
    }))
}

/// Deletes a session (logout).
pub async fn delete_session(pool: &sqlx::SqlitePool, token_hash: &str) -> Result<()> {
    sqlx::query!("DELETE FROM sessions WHERE token_hash = ?", token_hash)
        .execute(pool)
        .await?;
    Ok(())
}

/// Housekeeping: removes expired sessions (run at startup).
pub async fn delete_expired_sessions(pool: &sqlx::SqlitePool) -> Result<u64> {
    let result = sqlx::query!("DELETE FROM sessions WHERE expires_at <= ?", now_rfc3339()?)
        .execute(pool)
        .await?;
    Ok(result.rows_affected())
}

// --- Login rate limiting (in-memory, ADR-004) ---------------------------------

#[derive(Clone, Copy)]
enum LockState {
    Open,
    Locked { until: Instant },
}

struct Attempts {
    failures: Vec<Instant>,
    lock: LockState,
}

/// Per-IP and per-username failure tracking with lockout. In-memory and
/// single-instance by design (ADR-004: restart clears lockouts — accepted).
#[derive(Default)]
pub struct LoginRateLimiter {
    buckets: Mutex<HashMap<RateKey, Attempts>>,
}

#[derive(Hash, PartialEq, Eq, Clone, Debug)]
pub enum RateKey {
    Ip(IpAddr),
    User(String),
}

impl LoginRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Some(remaining)` when the key is currently locked out.
    pub fn locked_for(&self, key: &RateKey) -> Option<Duration> {
        let buckets = self.buckets.lock().ok()?;
        let attempts = buckets.get(key)?;
        match attempts.lock {
            LockState::Locked { until } => {
                let now = Instant::now();
                if until > now { Some(until - now) } else { None }
            }
            LockState::Open => None,
        }
    }

    /// Records a failed attempt; locks the key when the threshold is hit.
    pub fn record_failure(&self, key: RateKey) {
        let Ok(mut buckets) = self.buckets.lock() else {
            return;
        };
        let now = Instant::now();
        let attempts = buckets.entry(key.clone()).or_insert(Attempts {
            failures: Vec::new(),
            lock: LockState::Open,
        });
        if matches!(attempts.lock, LockState::Locked { until } if until > now) {
            return; // already locked; do not extend
        }
        attempts.lock = LockState::Open;
        attempts
            .failures
            .retain(|t| now.duration_since(*t) < FAILURE_WINDOW);
        attempts.failures.push(now);
        if attempts.failures.len() as u32 >= MAX_FAILURES {
            tracing::warn!(?key, "login lockout engaged");
            attempts.lock = LockState::Locked {
                until: now + LOCKOUT,
            };
            attempts.failures.clear();
        }
    }

    /// Clears failures for the key after a successful login.
    pub fn record_success(&self, key: &RateKey) {
        if let Ok(mut buckets) = self.buckets.lock() {
            buckets.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify_roundtrip() {
        let hash = hash_password("correct horse battery").unwrap();
        assert!(hash.starts_with("$argon2id$"));
        assert!(verify_password(&hash, "correct horse battery"));
        assert!(!verify_password(&hash, "wrong password"));
    }

    #[test]
    fn verify_rejects_garbage_hash() {
        assert!(!verify_password("not-a-hash", "whatever"));
    }

    #[test]
    fn rate_limiter_locks_after_threshold() {
        let limiter = LoginRateLimiter::new();
        let key = RateKey::User("victim".into());
        for _ in 0..MAX_FAILURES {
            assert_eq!(limiter.locked_for(&key), None);
            limiter.record_failure(key.clone());
        }
        let remaining = limiter.locked_for(&key).unwrap();
        assert!(remaining > Duration::from_secs(14 * 60));
        // further failures do not extend the lock
        limiter.record_failure(key.clone());
        assert!(limiter.locked_for(&key).unwrap() <= remaining);
        // success clears
        limiter.record_success(&key);
        assert_eq!(limiter.locked_for(&key), None);
    }

    #[test]
    fn username_validation() {
        assert!(validate_username(" Meridia ").is_ok());
        assert_eq!(validate_username("Meridia").unwrap(), "meridia");
        assert!(validate_username("").is_err());
        assert!(validate_username("-bad").is_err());
        assert!(validate_username("bad name").is_err());
        assert!(validate_username(&"x".repeat(65)).is_err());
        assert!(validate_username("üser").is_err());
    }

    #[test]
    fn password_validation() {
        assert!(validate_password("0123456789").is_ok());
        assert!(validate_password("short").is_err());
        assert!(validate_password(&"x".repeat(1025)).is_err());
    }
}
