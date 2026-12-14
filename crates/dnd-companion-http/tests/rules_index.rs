//! Route-level integration tests for the M3 rules index: the quick-search
//! endpoint (auth required, ruleset-filtered results with deep links), and
//! the owner-only admin status/re-index views (authZ + CSRF).
//!
//! The index is loaded from the index crate's synthetic fixture (the same
//! trimmed, invented-content fixture as its golden tests — never real
//! 5etools data).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::str::FromStr;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use dnd_companion_core::Ruleset;
use dnd_companion_http::auth::{self, LoginRateLimiter};
use dnd_companion_http::state::{AiSettings, AppState, HttpSettings, IndexSettings, NotesSettings};
use dnd_companion_http::{CSRF_HEADER, router};
use dnd_companion_index::SourceProvider;
use sqlx::Row;
use tower::ServiceExt;
use url::Url;

const STRONG_PASSWORD: &str = "correct-horse-battery";

struct TestApp {
    app: axum::Router,
    _dir: tempfile::TempDir,
    pool: sqlx::SqlitePool,
}

fn fixture_providers() -> Vec<SourceProvider> {
    let base = env!("CARGO_MANIFEST_DIR");
    vec![
        SourceProvider::new(
            format!("{base}/../dnd-companion-index/tests/fixtures/rules-2014"),
            Ruleset::V2014,
            "test-2014",
        )
        .unwrap(),
        SourceProvider::new(
            format!("{base}/../dnd-companion-index/tests/fixtures/rules-2024"),
            Ruleset::V2024,
            "test-2024",
        )
        .unwrap(),
    ]
}

async fn test_app() -> TestApp {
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
    let settings = HttpSettings {
        public_base_url: Url::parse("https://dnd.example.com").unwrap(),
        trusted_proxy: true,
        cookie_secure: true,
        docs_2014_url: Url::parse("http://127.0.0.1:9").unwrap(),
        docs_2024_url: Url::parse("http://127.0.0.1:9").unwrap(),
        notes_url: Url::parse("http://127.0.0.1:9").unwrap(),
    };
    let index = IndexSettings {
        providers: fixture_providers(),
        embeddings_enabled: false,
    };
    let state = AppState::new(
        pool.clone(),
        settings,
        LoginRateLimiter::new(),
        index,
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

async fn send(
    app: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, HeaderMap, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut request = builder.body(body).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn send_empty(
    app: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    send(app, method, uri, headers, Body::empty()).await
}

async fn login(app: &TestApp, username: &str, password: &str) -> String {
    let (_, headers, body) = send_empty(app, "GET", "/login", &[]).await;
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
    let form = format!("csrf_token={token}&username={username}&password={password}");
    let (_, headers, _) = send(
        app,
        "POST",
        "/login",
        &[
            ("content-type", "application/x-www-form-urlencoded"),
            ("cookie", &cookie),
        ],
        Body::from(form),
    )
    .await;
    headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string()
}

/// The per-session CSRF token, scraped from the dashboard's hx-headers.
async fn csrf_of(app: &TestApp, cookie: &str) -> String {
    let (_, _, body) = send_empty(app, "GET", "/", &[("cookie", cookie)]).await;
    body.split(r#"X-CSRF-Token": ""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string()
}

async fn create_user(app: &TestApp, name: &str, role: &str) {
    auth::create_user(&app.pool, name, STRONG_PASSWORD, role)
        .await
        .unwrap();
}

async fn index_fixture(app: &TestApp) {
    dnd_companion_index::reindex(&app.pool, &fixture_providers(), false)
        .await
        .unwrap();
}

#[tokio::test]
async fn rules_search_requires_authentication() {
    let app = test_app().await;
    let (status, _, _) = send_empty(&app, "GET", "/rules/search?q=zephyr&ruleset=2014", &[]).await;
    // GET without a session redirects to the login page (central middleware).
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn rules_search_returns_deep_links_and_filters_by_ruleset() {
    let app = test_app().await;
    index_fixture(&app).await;
    create_user(&app, "player", "friend").await;
    let cookie = login(&app, "player", STRONG_PASSWORD).await;

    // A friend can search (search is not owner-only).
    let (status, _, body) = send_empty(
        &app,
        "GET",
        "/rules/search?q=zephyr&ruleset=2014",
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("\"name\":\"Zephyr Bolt\""), "got: {body}");
    assert!(
        body.contains("\"hashPath\":\"spells.html#zephyr%20bolt_test\""),
        "got: {body}"
    );

    // Ruleset filter: 2024 does not return 2014 entities.
    let (status, _, body) = send_empty(
        &app,
        "GET",
        "/rules/search?q=zephyr&ruleset=2024",
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "[]");

    // Strict ruleset parsing (input handling on every route).
    let (status, _, _) = send_empty(
        &app,
        "GET",
        "/rules/search?q=zephyr&ruleset=1999",
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Empty query → empty result, not an error.
    let (status, _, body) = send_empty(
        &app,
        "GET",
        "/rules/search?q=&ruleset=2014",
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "[]");

    // Hostile FTS input is sanitized, never a 500 (CWE-94).
    let (status, _, _) = send_empty(
        &app,
        "GET",
        "/rules/search?q=%22%22%22%20OR%20NEAR(a%20b)%20AND%20*&ruleset=2014",
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn admin_index_is_owner_only() {
    let app = test_app().await;
    index_fixture(&app).await;
    create_user(&app, "friend", "friend").await;
    create_user(&app, "owner", "owner").await;
    let friend = login(&app, "friend", STRONG_PASSWORD).await;
    let owner = login(&app, "owner", STRONG_PASSWORD).await;

    // Friend → 403 on both the status view and the rebuild.
    let (status, _, body) = send_empty(&app, "GET", "/admin/index", &[("cookie", &friend)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "got: {body}");
    let friend_csrf = csrf_of(&app, &friend).await;
    let (status, _, _) = send(
        &app,
        "POST",
        "/admin/index/rebuild",
        &[
            ("cookie", &friend),
            (CSRF_HEADER, &friend_csrf),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(""),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Owner → 200 with counts and fingerprint.
    let (status, _, body) = send_empty(&app, "GET", "/admin/index", &[("cookie", &owner)]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        body.contains("spell: "),
        "entity-type counts missing: {body}"
    );
    assert!(body.contains("2014"));

    // Unauthenticated → redirect (central middleware).
    let (status, _, _) = send_empty(&app, "GET", "/admin/index", &[]).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn rebuild_is_csrf_protected_and_triggers_reindex() {
    let app = test_app().await;
    create_user(&app, "owner", "owner").await;
    let owner = login(&app, "owner", STRONG_PASSWORD).await;
    let csrf = csrf_of(&app, &owner).await;

    // Missing CSRF header → 403 (central middleware; CWE-352).
    let (status, _, _) =
        send_empty(&app, "POST", "/admin/index/rebuild", &[("cookie", &owner)]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // With CSRF → 202, and the background rebuild populates the index
    // (the admin form posts urlencoded; an empty body = no force).
    let (status, headers, _) = send(
        &app,
        "POST",
        "/admin/index/rebuild",
        &[
            ("cookie", &owner),
            (CSRF_HEADER, &csrf),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(""),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(headers.get("hx-refresh").unwrap(), "true");

    // The spawned task runs concurrently with the test; poll the index
    // until the fixture entities appear (bounded wait).
    let mut found = false;
    for _ in 0..100 {
        let hits = dnd_companion_index::store::search(&app.pool, Ruleset::V2014, "zephyr", 5)
            .await
            .unwrap();
        if !hits.is_empty() {
            found = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(found, "background re-index should have populated the index");
}

#[tokio::test]
async fn rebuild_force_flag_skips_the_noop_detection() {
    let app = test_app().await;
    index_fixture(&app).await;
    create_user(&app, "owner", "owner").await;
    let owner = login(&app, "owner", STRONG_PASSWORD).await;
    let csrf = csrf_of(&app, &owner).await;

    // The index is up to date (a normal reindex is a no-op); the force
    // checkbox (review finding #41) must still rebuild: post force=yes
    // and confirm a fresh ok run row lands for each ruleset.
    let before: i64 = sqlx::query("SELECT COUNT(*) AS n FROM index_runs WHERE status = 'ok'")
        .fetch_one(&app.pool)
        .await
        .unwrap()
        .get("n");
    let (status, _, _) = send(
        &app,
        "POST",
        "/admin/index/rebuild",
        &[
            ("cookie", &owner),
            (CSRF_HEADER, &csrf),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from("force=yes"),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    // Wait for the forced background rebuild to record its run rows.
    let mut new_runs = 0;
    for _ in 0..100 {
        let after: i64 = sqlx::query("SELECT COUNT(*) AS n FROM index_runs WHERE status = 'ok'")
            .fetch_one(&app.pool)
            .await
            .unwrap()
            .get("n");
        if after >= before + 2 {
            new_runs = after - before;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        new_runs, 2,
        "forced rebuild must write a run row per ruleset"
    );
}

#[tokio::test]
async fn rules_search_worst_case_single_letter_query_is_cheap() {
    let app = test_app().await;
    index_fixture(&app).await;
    create_user(&app, "player", "friend").await;
    let cookie = login(&app, "player", STRONG_PASSWORD).await;

    // A padded query of single letters sanitizes to zero terms (every
    // token under 2 characters is dropped), so the route answers from an
    // empty match set without ever reaching FTS5 — the cost is
    // eliminated by construction, not merely bounded.
    let (status, _, body) = send_empty(
        &app,
        "GET",
        "/rules/search?q=a+a+a+a+a+a+a+a+a+a+a&ruleset=2014",
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "[]");
}
