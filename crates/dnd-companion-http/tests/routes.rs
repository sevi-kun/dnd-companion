//! Route-level integration tests for the M1 skeleton: auth allowlist, the
//! full login flow, CSRF enforcement, login lockout, and the reverse-proxy
//! path guards. The real SQLite pool runs against a tempdir; the proxy is
//! exercised against a canned upstream server.
//!
//! clippy's `allow-unwrap-in-tests` only covers `#[cfg(test)]` code, not
//! integration-test crates; the spec's "no unwrap/expect outside tests"
//! rule covers this file, so the lints are allowed here explicitly.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::str::FromStr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::state::{AiSettings, AppState, HttpSettings, IndexSettings, NotesSettings};
use dnd_companion_http::{CSRF_HEADER, LOGIN_CSRF_COOKIE, SESSION_COOKIE, router};
use tower::ServiceExt;
use url::Url;

const STRONG_PASSWORD: &str = "correct-horse-battery";

struct TestApp {
    app: axum::Router,
    _dir: tempfile::TempDir,
    pool: sqlx::SqlitePool,
}

fn base_settings() -> HttpSettings {
    HttpSettings {
        public_base_url: Url::parse("https://dnd.example.com").unwrap(),
        trusted_proxy: true,
        cookie_secure: true,
        docs_2014_url: Url::parse("http://127.0.0.1:9").unwrap(),
        docs_2024_url: Url::parse("http://127.0.0.1:9").unwrap(),
        notes_url: Url::parse("http://127.0.0.1:9").unwrap(),
    }
}

async fn test_app_with(settings: HttpSettings) -> TestApp {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("test.db");
    let url = format!("sqlite://{}?mode=rwc", db_path.display());
    let options = sqlx::sqlite::SqliteConnectOptions::from_str(&url)
        .expect("db url")
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(options)
        .await
        .expect("pool");
    sqlx::migrate!("../dnd-companion-app/migrations")
        .run(&pool)
        .await
        .expect("migrations");
    let state = AppState::new(
        pool.clone(),
        settings,
        LoginRateLimiter::new(),
        IndexSettings::empty(),
        AiSettings::offline("test-model"),
        NotesSettings::unconfigured(),
    )
    .unwrap();
    TestApp {
        app: router(state),
        _dir: dir,
        pool,
    }
}

async fn test_app() -> TestApp {
    test_app_with(base_settings()).await
}

/// Sends a request through the router (ConnectInfo provided like the real
/// server does via `into_make_service_with_connect_info`).
async fn send(
    app: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(Body::empty()).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

async fn post_login(
    app: &TestApp,
    cookie: &str,
    token: &str,
    username: &str,
    password: &str,
) -> (StatusCode, HeaderMap, String) {
    let form = format!("csrf_token={token}&username={username}&password={password}");
    let mut request = Request::builder()
        .method("POST")
        .uri("/login")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .body(Body::from(form))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (status, headers, String::from_utf8_lossy(&body).into_owned())
}

/// Extracts the hidden CSRF field and the matching cookie from a login page.
fn login_form_values(headers: &HeaderMap, body: &str) -> (String, String) {
    let cookie = headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap_or_default()
        .to_string();
    let token = body
        .split("name=\"csrf_token\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string();
    (cookie, token)
}

async fn login(app: &TestApp, username: &str, password: &str) -> String {
    let (_, headers, body) = send(app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, headers, _) = post_login(app, &cookie, &token, username, password).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "login should succeed");
    headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string()
}

/// The CSRF token embedded in the dashboard body (hx-headers).
fn csrf_from_dashboard(body: &str) -> String {
    body.split(r#"X-CSRF-Token": ""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string()
}

async fn create_owner(app: &TestApp, name: &str) {
    auth::create_user(&app.pool, name, STRONG_PASSWORD, "owner")
        .await
        .unwrap();
}

#[tokio::test]
async fn unauthenticated_routes_redirect_or_401() {
    let app = test_app().await;
    let (status, headers, _) = send(&app, "GET", "/", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers.get("location").unwrap(), "/login");

    // Non-HTML methods get 401, not a redirect.
    let (status, _, _) = send(&app, "POST", "/logout", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Public allowlist.
    let (status, _, body) = send(&app, "GET", "/healthz", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"status\":\"ok\""));
    // #64 pin: chat.js must be served (it was missing from ASSETS → 404).
    for path in ["/static/style.css", "/static/chat.js", "/sw.js", "/login"] {
        let (status, _, _) = send(&app, "GET", path, &[]).await;
        assert_eq!(status, StatusCode::OK, "public path {path}");
    }

    // Security headers are present on app responses.
    let (_, headers, _) = send(&app, "GET", "/login", &[]).await;
    assert!(headers.contains_key("content-security-policy"));
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
    assert_eq!(headers.get("x-frame-options").unwrap(), "SAMEORIGIN");
}

#[tokio::test]
async fn static_assets_reject_unknown_paths() {
    let app = test_app().await;
    // Traversal attempts can only ever miss the fixed asset table
    // (assets are compiled in; there is no filesystem to escape).
    for path in [
        "/static/../Cargo.toml",
        "/static/..%2fcargo",
        "/static/nope.js",
    ] {
        let (status, _, _) = send(&app, "GET", path, &[]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "path {path}");
    }
}

#[tokio::test]
async fn login_requires_matching_double_submit_pair() {
    let app = test_app().await;
    create_owner(&app, "meridia").await;

    // Cookie present but mismatching form token → rejected.
    let (_, headers, _) = send(&app, "GET", "/login", &[]).await;
    let (cookie, _) = login_form_values(&headers, "");
    let (status, _, _) =
        post_login(&app, &cookie, "not-the-token", "meridia", STRONG_PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Matching pair on an unknown user also fails (with the dummy-hash
    // timing equalization path).
    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, _, _) = post_login(&app, &cookie, &token, "ghost", STRONG_PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Missing cookie entirely → rejected.
    let (status, _, _) = post_login(&app, "", &token, "meridia", STRONG_PASSWORD).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn full_login_flow_and_session() {
    let app = test_app().await;
    create_owner(&app, "meridia").await;

    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;
    assert!(session_cookie.starts_with(SESSION_COOKIE));

    // Wrong password does not grant a session.
    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, _, _) = post_login(&app, &cookie, &token, "meridia", "wrong-password-123").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Authenticated dashboard shows the user, the sheet pane (M2 empty state),
    // and embeds the CSRF token.
    let (status, _, body) = send(&app, "GET", "/", &[("cookie", &session_cookie)]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("meridia"));
    assert!(body.contains("No character yet"));
    let csrf = csrf_from_dashboard(&body);
    assert_eq!(csrf.len(), 64, "csrf token embedded");

    // Logout without CSRF header → 403 (CWE-352).
    let (status, _, _) = send(&app, "POST", "/logout", &[("cookie", &session_cookie)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Logout with the header → session cleared.
    let (status, headers, _) = send(
        &app,
        "POST",
        "/logout",
        &[("cookie", &session_cookie), (CSRF_HEADER, &csrf)],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(
        headers
            .get("set-cookie")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // The session no longer authorizes requests.
    let (status, _, _) = send(&app, "GET", "/", &[("cookie", &session_cookie)]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn direct_connect_cannot_rotate_ip_lockout_with_forged_xff() {
    // Finding #21: with trusted_proxy=true, a direct-connect client forging
    // a different X-Forwarded-For per attempt must still fill the socket
    // peer's per-IP bucket — the per-IP lockout engages even though every
    // XFF-derived key saw only one failure.
    let app = test_app().await;
    create_owner(&app, "victim").await;

    for i in 1..=5 {
        let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
        let (cookie, token) = login_form_values(&headers, &body);
        let forged_xff = format!("10.0.{i}.1");
        let form = format!("csrf_token={token}&username=victim&password=wrong-password-123");
        let mut request = Request::builder()
            .method("POST")
            .uri("/login")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("cookie", cookie)
            .header("x-forwarded-for", forged_xff)
            .body(Body::from(form))
            .unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
        let response = app.app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "attempt {i}");
    }

    // 6th attempt, yet another fresh forged XFF, correct password: the
    // socket-IP bucket (127.0.0.1) is locked → 429.
    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let form = format!("csrf_token={token}&username=victim&password={STRONG_PASSWORD}");
    let mut request = Request::builder()
        .method("POST")
        .uri("/login")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("cookie", cookie)
        .header("x-forwarded-for", "10.0.99.1")
        .body(Body::from(form))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "forged XFF must not unlock the socket bucket"
    );
}

#[tokio::test]
async fn session_cap_returns_429_and_grants_no_session() {
    // Finding #22: the 20-session cap must refuse the 21st concurrent
    // session with the distinct 429 message and no session cookie.
    let app = test_app().await;
    create_owner(&app, "collector").await;
    let (user_id,): (i64,) = sqlx::query_as("SELECT id FROM users WHERE username = 'collector'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    // Fill the cap directly (create_session is token generation + INSERT,
    // no argon2; fast).
    for _ in 0..auth::MAX_SESSIONS_PER_USER {
        auth::create_session(&app.pool, user_id)
            .await
            .expect("session under the cap");
    }
    // The 21st login (correct password) hits the cap → 429, no cookie.
    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, headers, err_body) =
        post_login(&app, &cookie, &token, "collector", STRONG_PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "body: {err_body}");
    assert!(err_body.contains("Too many active sessions"));
    assert!(
        headers
            .get("set-cookie")
            .map(|v| v.to_str().unwrap())
            .map(|v| v.contains(SESSION_COOKIE))
            != Some(true)
    );
}

#[tokio::test]
async fn lockout_bucket_is_shared_across_username_case() {
    // Finding #22: the username key relies on the login handler
    // lowercasing first; "Alice" and "alice" must share one lockout
    // bucket (a regression would allow lockout evasion by case rotation).
    let app = test_app().await;
    create_owner(&app, "alice").await;

    for _ in 0..5 {
        let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
        let (cookie, token) = login_form_values(&headers, &body);
        let (status, _, _) = post_login(&app, &cookie, &token, "Alice", "wrong-password-123").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // 6th attempt, lowercased name, correct password: same bucket → 429.
    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, _, _) = post_login(&app, &cookie, &token, "alice", STRONG_PASSWORD).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "mixed-case and lowercase usernames must share the lockout bucket"
    );
}

#[tokio::test]
async fn disabled_user_cannot_log_in_and_gets_no_session() {
    // Findings #20/#22: the disabled-user branch must run the Argon2
    // verify before deciding (no timing oracle) and must refuse login
    // even with the correct password.
    let app = test_app().await;
    create_owner(&app, "gone").await;
    // No disable CLI exists in M1; set the flag directly like an admin
    // tool would.
    sqlx::query("UPDATE users SET disabled_at = ? WHERE username = ?")
        .bind("2026-12-13T00:00:00Z")
        .bind("gone")
        .execute(&app.pool)
        .await
        .unwrap();

    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, headers, err_body) =
        post_login(&app, &cookie, &token, "gone", STRONG_PASSWORD).await;
    // Correct password, disabled account → 401 with the generic message.
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(err_body.contains("Invalid username or password."));
    // No session cookie was issued.
    assert!(
        headers
            .get("set-cookie")
            .map(|v| v.to_str().unwrap())
            .map(|v| v.contains(SESSION_COOKIE))
            != Some(true)
    );
}

#[tokio::test]
async fn login_lockout_engages() {
    let app = test_app().await;
    create_owner(&app, "victim").await;

    for _ in 0..5 {
        let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
        let (cookie, token) = login_form_values(&headers, &body);
        let (status, _, _) =
            post_login(&app, &cookie, &token, "victim", "wrong-password-123").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // 6th attempt is locked out even with the right password.
    let (_, headers, body) = send(&app, "GET", "/login", &[]).await;
    let (cookie, token) = login_form_values(&headers, &body);
    let (status, headers, _) = post_login(&app, &cookie, &token, "victim", STRONG_PASSWORD).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(headers.contains_key("retry-after"));
}

#[tokio::test]
async fn proxy_rejects_traversal_and_escapes() {
    let app = test_app().await;
    create_owner(&app, "meridia").await;
    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;

    // Traversal attempts are rejected with 400 before any upstream call.
    for path in [
        "/docs/2024/..",
        "/docs/2024/../secrets",
        "/docs/2024/a/../b",
        "/docs/2024/%2e%2e",
        "/docs/2024/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/docs/2024/%00",
        "/docs/2024/a%00b",
    ] {
        let (status, _, _) = send(&app, "GET", path, &[("cookie", &session_cookie)]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "path {path}");
    }

    // Unauthenticated proxy access is blocked by the auth middleware.
    let (status, _, _) = send(&app, "GET", "/docs/2024/", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

/// Spawns a canned upstream that serves one request and reports what it saw.
async fn spawn_upstream(
    body: &'static str,
) -> (tokio::sync::oneshot::Receiver<String>, SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 16384];
        let n = socket.read(&mut buf).await.unwrap_or(0);
        let request = String::from_utf8_lossy(&buf[..n]).into_owned();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nX-Upstream: yes\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = tx.send(request);
    });
    (rx, addr)
}

#[tokio::test]
async fn proxy_forwards_to_upstream_and_strips_session_cookie() {
    let (upstream_rx, upstream_addr) = spawn_upstream("hello from upstream").await;
    let mut settings = base_settings();
    settings.notes_url = Url::parse(&format!("http://{upstream_addr}")).unwrap();
    let app = test_app_with(settings).await;
    create_owner(&app, "meridia").await;
    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;

    let (status, headers, body) = send(
        &app,
        "GET",
        "/notes/index.md?x=1",
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "proxy should forward");
    assert_eq!(body, "hello from upstream");
    assert_eq!(headers.get("x-upstream").unwrap(), "yes");

    let upstream = upstream_rx.await.unwrap();
    assert!(
        upstream.starts_with("GET /index.md?x=1 "),
        "upstream saw: {upstream}"
    );
    // The app's own cookies must not be forwarded to internal services.
    assert!(!upstream.contains(SESSION_COOKIE));
    assert!(!upstream.contains(LOGIN_CSRF_COOKIE));
    assert!(
        upstream
            .to_ascii_lowercase()
            .contains("x-forwarded-proto: https")
    );
    // No security-header CSP was added to the proxied response (upstream
    // owns its headers; see middleware).
    assert!(!headers.contains_key("content-security-policy"));
}

/// Issue #63: a down proxied backend renders the friendly "backend not
/// running — see `just dev`" page instead of a raw 502 inside the iframe.
#[tokio::test]
async fn proxy_downstream_failure_is_friendly() {
    let mut settings = base_settings();
    // 127.0.0.1:9 is a closed port in this environment (the tests'
    // "unreachable upstream" convention).
    settings.notes_url = Url::parse("http://127.0.0.1:9").unwrap();
    let app = test_app_with(settings).await;
    create_owner(&app, "meridia").await;
    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;

    let (status, headers, body) =
        send(&app, "GET", "/notes/", &[("cookie", &session_cookie)]).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY);
    assert!(body.contains("Backend not running"), "{body}");
    assert!(body.contains("just dev"), "{body}");
    assert!(body.contains("SilverBullet notes backend"), "{body}");
    assert_eq!(
        headers.get("content-type").unwrap(),
        "text/html; charset=utf-8"
    );
}

#[tokio::test]
async fn proxy_mutating_request_without_csrf_header_is_forwarded() {
    // Finding #17: the embedded apps (e.g. SilverBullet's save API) send
    // their own mutating requests and cannot know the per-session CSRF
    // token. With a valid session and NO X-CSRF-Token, a PUT through the
    // notes proxy must be forwarded (SameSite=Lax + cookie stripping are
    // the CSRF defense for the neighbor prefixes); unauthenticated it
    // must still be rejected.
    let (upstream_rx, upstream_addr) = spawn_upstream_put().await;
    let mut settings = base_settings();
    // Deployment contract: the notes URL carries the SilverBullet space
    // prefix path (deploy/.env.example).
    settings.notes_url = Url::parse(&format!("http://{upstream_addr}/notes")).unwrap();
    let app = test_app_with(settings).await;
    create_owner(&app, "meridia").await;
    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;

    // PUT with a session but NO CSRF header → forwarded to the upstream.
    let mut request = Request::builder()
        .method("PUT")
        .uri("/notes/journal/session.md")
        .header("content-type", "text/markdown")
        .header("cookie", &session_cookie)
        .body(Body::from("# Session\nhello"))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "mutating proxied request with a session must be forwarded"
    );
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert_eq!(&body[..], b"saved");
    let upstream = upstream_rx.await.unwrap();
    assert!(
        upstream.starts_with("PUT /notes/journal/session.md "),
        "upstream saw: {upstream}"
    );
    assert!(upstream.contains("# Session"), "body forwarded");
    assert!(
        !upstream.to_ascii_lowercase().contains("x-csrf-token"),
        "CSRF header must not leak to the neighbor"
    );

    // The same PUT unauthenticated is still blocked by the auth gate.
    let mut request = Request::builder()
        .method("PUT")
        .uri("/notes/journal/session.md")
        .header("content-type", "text/markdown")
        .body(Body::from("# Session\nhello"))
        .unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    assert_eq!(
        response.status(),
        StatusCode::UNAUTHORIZED,
        "non-HTML mutating methods get 401 without a session"
    );
}

/// Spawns a canned upstream that accepts one PUT request, records what it
/// saw, and replies "saved".
async fn spawn_upstream_put() -> (tokio::sync::oneshot::Receiver<String>, SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        // Read until the short body is complete: parse Content-Length from
        // the head and stop once that many body bytes arrived.
        let mut buf = vec![0u8; 16384];
        let mut total = 0;
        let mut head_end = usize::MAX;
        let mut content_length = 0usize;
        loop {
            let n = socket.read(&mut buf[total..]).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            total += n;
            let text = String::from_utf8_lossy(&buf[..total]);
            if head_end == usize::MAX
                && let Some(pos) = text.find("\r\n\r\n")
            {
                head_end = pos + 4;
                let head = &text[..pos];
                for line in head.split("\r\n") {
                    if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_length = rest.trim().parse().unwrap_or(0);
                    }
                }
            }
            if head_end != usize::MAX && total - head_end >= content_length {
                break;
            }
        }
        let request = String::from_utf8_lossy(&buf[..total]).into_owned();
        let response =
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nsaved"
                .to_string();
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = tx.send(request);
    });
    (rx, addr)
}

#[tokio::test]
async fn dummy_hash_is_parseable_phc_string() {
    // Timing equalization only works if the dummy hash actually runs the
    // argon2 verifier; assert it parses.
    use argon2::password_hash::phc::PasswordHash;
    assert!(PasswordHash::new(dnd_companion_http::auth::dummy_hash_for_timing()).is_ok());
    // And it rejects every input password.
    assert!(!auth::verify_password(
        dnd_companion_http::auth::dummy_hash_for_timing(),
        "anything"
    ));
}

/// #59 control audit pin: every interactive control the dashboard renders
/// has its handler wired (app.js/chat.js id or an hx-post/href route) —
/// new M5 controls included (side toggles, drag handles, journal, mirror).
#[tokio::test]
async fn dashboard_controls_are_wired() {
    let app = test_app_with(base_settings()).await;
    create_owner(&app, "meridia").await;
    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;

    let (status, _, body) = send(&app, "GET", "/", &[("cookie", &session_cookie)]).await;
    assert_eq!(status, StatusCode::OK);

    // Panel controls handled by app.js (each has an addEventListener id).
    for id in [
        "toggle-docs",
        "toggle-notes",
        "toggle-chat",
        "logout",
        "docs-ed-2024",
        "docs-ed-2014",
        "docs-search",
        "docs-search-go",
        "docs-close",
        "notes-close",
        "docs-side",
        "notes-side",
        "docs-drag-handle",
        "notes-drag-handle",
        "offline-status",
    ] {
        assert!(body.contains(&format!("id=\"{id}\"")), "{id} missing");
    }
    // Server-side routes for the link/button controls.
    for route in ["/characters/new", "/characters/import", "/logout"] {
        assert!(body.contains(route), "{route} missing");
    }
    // No dead placeholder buttons: every <button has type= and either an
    // id, an hx-*, or a form context.
    assert!(!body.contains("disabled>M5"), "labeled-deferral leftovers");
    // (Finding #69: the stronger half of the #59 pin is
    // `every_hx_control_target_is_a_registered_route` below — it
    // enumerates every hx-verb target in every template against the
    // router. This test keeps the rendered-dashboard ID checks.)
}

// Finding #66: the raw-backslash prefix escape (live-proven by the review
// against the real SilverBullet 3.0.1 — `GET /notes/..\..\.instance`
// returned SB's root instance JSON). Pinned here against a wiremock
// upstream: the jail must fail closed BEFORE any request leaves, for the
// raw form, the %5C form, and the plain ../ control.
#[tokio::test]
async fn proxy_backslash_escape_never_reaches_upstream() {
    use wiremock::matchers::any;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    Mock::given(any())
        .respond_with(ResponseTemplate::new(200).set_body_string("upstream reached"))
        .mount(&server)
        .await;

    let mut settings = base_settings();
    settings.notes_url = Url::parse(&format!("{}/notes", server.uri())).unwrap();
    let app = test_app_with(settings).await;
    create_owner(&app, "meridia").await;
    let session_cookie = login(&app, "meridia", STRONG_PASSWORD).await;

    // The reviewer's live proof, verbatim (raw backslashes in the URI).
    let (status, _, body) = send(
        &app,
        "GET",
        "/notes/..\\..\\.instance",
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "raw-backslash escape must fail closed, got body: {body}"
    );
    // The percent-encoded variant must land in the same rejection — the
    // jail must not lean on the upstream's own parsing.
    let (status, _, _) = send(
        &app,
        "GET",
        "/notes/..%5C..%5C.instance",
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "%5C variant");
    // The plain ../ control.
    let (status, _, _) = send(
        &app,
        "GET",
        "/notes/../../.instance",
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "../ control");

    // No request may have left for the upstream (count = 0).
    let received = server.received_requests().await.unwrap_or_default();
    assert!(
        received.is_empty(),
        "no upstream request expected, got {} ({received:?})",
        received.len()
    );

    // Control: normal panel traffic through the proxy still works.
    let (status, _, body) = send(
        &app,
        "GET",
        "/notes/.instance",
        &[("cookie", &session_cookie)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "normal proxy traffic must still work"
    );
    assert_eq!(body, "upstream reached");
}

// Finding #69: the #59 pin now does what its claim says. The old test
// asserted a hardcoded ID list and three route strings; a newly added
// dead `hx-post` button would NOT have failed it. This pin enumerates
// every `hx-(get|post|put|patch|delete)="…"` target across ALL templates
// and asserts each matches a route registered in the router — so any
// control whose target is not a real route fails the suite.
//
// axum offers no route introspection, so the registered patterns are
// collected from the router's registration literals (`include_str!` of
// routes/mod.rs): remove a route there and the pattern disappears here
// too — the check cannot drift from the actual router.

/// Every template (the four without hx-verb attributes today are scanned
/// too, so a new control added to ANY template is covered).
const HX_TEMPLATES: &[(&str, &str)] = &[
    (
        "assist_result.html",
        include_str!("../templates/assist_result.html"),
    ),
    (
        "character_form.html",
        include_str!("../templates/character_form.html"),
    ),
    (
        "chat_messages.html",
        include_str!("../templates/chat_messages.html"),
    ),
    (
        "chat_panel.html",
        include_str!("../templates/chat_panel.html"),
    ),
    (
        "dashboard.html",
        include_str!("../templates/dashboard.html"),
    ),
    (
        "encounter.html",
        include_str!("../templates/encounter.html"),
    ),
    (
        "field_row.html",
        include_str!("../templates/field_row.html"),
    ),
    (
        "import_page.html",
        include_str!("../templates/import_page.html"),
    ),
    (
        "import_preview.html",
        include_str!("../templates/import_preview.html"),
    ),
    (
        "index_status.html",
        include_str!("../templates/index_status.html"),
    ),
    ("login.html", include_str!("../templates/login.html")),
    (
        "note_proposal_card.html",
        include_str!("../templates/note_proposal_card.html"),
    ),
    ("print.html", include_str!("../templates/print.html")),
    (
        "proposal_card.html",
        include_str!("../templates/proposal_card.html"),
    ),
    (
        "sheet_pane.html",
        include_str!("../templates/sheet_pane.html"),
    ),
];

/// Collects the `"/…"` path literals of every `.route("…", …)` call in the
/// router source (single- and multi-line forms).
fn collect_route_literals(src: &str) -> Vec<String> {
    let mut routes = Vec::new();
    let mut rest = src;
    while let Some(pos) = rest.find(".route(") {
        rest = &rest[pos + ".route(".len()..];
        let Some(open) = rest.find('"') else { break };
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else { break };
        routes.push(after[..close].to_string());
        rest = &after[close + 1..];
    }
    routes
}

/// Normalizes a template target or a route pattern for comparison:
/// askama interpolations (`{{ x }}`) and axum params (`{id}`) both become
/// `{}`; query strings are stripped.
fn normalize_target(raw: &str) -> String {
    let path = raw.split('?').next().unwrap_or(raw).to_string();
    let mut out = String::new();
    let mut rest = path.as_str();
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        // Askama interpolation: {{ … }}; axum param: {name}.
        if rest[open..].starts_with("{{") {
            let Some(close) = rest[open + 2..].find("}}") else {
                out.push('{');
                rest = &rest[open + 1..];
                continue;
            };
            out.push_str("{}");
            rest = &rest[open + 2 + close + 2..];
        } else {
            let Some(close) = rest[open + 1..].find('}') else {
                out.push('{');
                rest = &rest[open + 1..];
                continue;
            };
            out.push_str("{}");
            rest = &rest[open + 1 + close + 1..];
        }
    }
    out.push_str(rest);
    out
}

#[test]
fn every_hx_control_target_is_a_registered_route() {
    let router_src = include_str!("../src/routes/mod.rs");
    let registered: Vec<String> = collect_route_literals(router_src)
        .iter()
        .map(|r| normalize_target(r))
        .collect();
    assert!(
        !registered.is_empty(),
        "no route literals found — router source moved?"
    );
    // Sanity: the dynamic patterns normalize correctly.
    assert!(registered.contains(&"/chat/conversations/{}/proposals/{}/approve".to_string()));
    assert!(registered.contains(&"/notes-proposals/{}/reject".to_string()));

    for (name, src) in HX_TEMPLATES {
        let mut rest = *src;
        while let Some(pos) = rest.find("hx-") {
            rest = &rest[pos..];
            // Only the verb attributes carry route targets.
            let verb = if rest.starts_with("hx-get=\"") {
                "hx-get=\""
            } else if rest.starts_with("hx-post=\"") {
                "hx-post=\""
            } else if rest.starts_with("hx-put=\"") {
                "hx-put=\""
            } else if rest.starts_with("hx-patch=\"") {
                "hx-patch=\""
            } else if rest.starts_with("hx-delete=\"") {
                "hx-delete=\""
            } else {
                // Skip this (non-verb) attribute occurrence.
                rest = &rest[3..];
                continue;
            };
            let after = &rest[verb.len()..];
            let Some(close) = after.find('"') else { break };
            let target = &after[..close];
            rest = &after[close + 1..];
            if target == "{{ action }}" {
                // Server-injected action (character_form): both possible
                // actions must be registered routes.
                for action in ["/characters", "/characters/{id}"] {
                    let norm = normalize_target(action);
                    assert!(
                        registered.contains(&norm),
                        "{name}: injected action {action} is not a registered route"
                    );
                }
                continue;
            }
            let norm = normalize_target(target);
            assert!(
                registered.contains(&norm),
                "{name}: hx target {target:?} matches no route registered in router()"
            );
        }
    }
}
