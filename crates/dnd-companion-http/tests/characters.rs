//! Route-level integration tests for the M2 character domain: creation
//! (ruleset immutable), per-user isolation, CSRF on mutations, overrides,
//! export → import → export byte-identity, import rejection/quarantine,
//! revision-based sync, sanitized export filenames, the sheet.json snapshot,
//! print page, docs-edition default, favicon.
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
use dnd_companion_http::{CSRF_HEADER, router};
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
    let state = AppState::new(
        pool.clone(),
        base_settings(),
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

async fn request(
    app: &TestApp,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let mut req = builder.body(body).unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 44444))));
    let response = app.app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    (status, headers, bytes.to_vec())
}

async fn get(
    app: &TestApp,
    uri: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, HeaderMap, String) {
    let (status, headers, bytes) = request(app, "GET", uri, headers, Body::empty()).await;
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn post_form(
    app: &TestApp,
    uri: &str,
    cookie: &str,
    csrf: &str,
    form: &str,
) -> (StatusCode, HeaderMap, String) {
    let (status, headers, bytes) = request(
        app,
        "POST",
        uri,
        &[
            ("cookie", cookie),
            (CSRF_HEADER, csrf),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(form.to_string()),
    )
    .await;
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn post_json(
    app: &TestApp,
    uri: &str,
    cookie: &str,
    csrf: &str,
    json: &str,
) -> (StatusCode, HeaderMap, String) {
    let (status, headers, bytes) = request(
        app,
        "POST",
        uri,
        &[
            ("cookie", cookie),
            (CSRF_HEADER, csrf),
            ("content-type", "application/json"),
        ],
        Body::from(json.to_string()),
    )
    .await;
    (
        status,
        headers,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

async fn login(app: &TestApp, username: &str) -> (String, String) {
    let (_, headers, body) = get(app, "/login", &[]).await;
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
    let form = format!("csrf_token={token}&username={username}&password={STRONG_PASSWORD}");
    let (status, headers, _) = request(
        app,
        "POST",
        "/login",
        &[
            ("cookie", &cookie),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(form),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "login should succeed");
    let session_cookie = headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|c| c.split(';').next())
        .unwrap()
        .to_string();
    // CSRF token from the dashboard.
    let (_, _, dash) = get(app, "/", &[("cookie", &session_cookie)]).await;
    let csrf = dash
        .split(r#"X-CSRF-Token": ""#)
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap_or_default()
        .to_string();
    (session_cookie, csrf)
}

async fn create_user(app: &TestApp, name: &str) {
    auth::create_user(&app.pool, name, STRONG_PASSWORD, "friend")
        .await
        .unwrap();
}

/// A minimal valid create-form body.
fn char_form(name: &str, ruleset: &str) -> String {
    format!(
        "name={name}&ruleset={ruleset}&ability_method=manual&\
         score_str=10&score_dex=14&score_con=12&score_int=10&score_wis=10&score_cha=8&\
         class_ref=wizard%7Cphb&class_level=3&class_subclass=&\
         skill_arcana=proficient&spells=fireball%7Cphb&features=&\
         hp_max=20&hp_current=20&speed=30&notes=hello"
    )
}

/// Creates a character and returns its id (parsed from the DB).
async fn create_character(
    app: &TestApp,
    cookie: &str,
    csrf: &str,
    name: &str,
    ruleset: &str,
) -> i64 {
    let (status, _, _) =
        post_form(app, "/characters", cookie, csrf, &char_form(name, ruleset)).await;
    assert_eq!(status, StatusCode::SEE_OTHER, "create should redirect");
    let row = sqlx::query("SELECT id FROM characters WHERE name = ? ORDER BY id DESC LIMIT 1")
        .bind(name)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    use sqlx::Row;
    row.get::<i64, _>("id")
}

#[tokio::test]
async fn create_renders_sheet_with_computed_values_and_ruleset_default() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;

    let id = create_character(&app, &cookie, &csrf, "Aria", "2024").await;

    // Dashboard shows the sheet; docs edition defaults to the character's ruleset.
    let (status, _, body) = get(&app, "/", &[("cookie", &cookie)]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Aria"));
    assert!(body.contains("data-docs-edition=\"2024\""));
    assert!(body.contains("data-ruleset=\"2024\""));
    // Computed values rendered: PB +2 at level 3, DEX mod +2, AC 12, spell DC 13.
    assert!(body.contains("+2"), "computed modifier present");
    assert!(body.contains(">12<"), "computed AC present");
    // Computed styling class is applied to computed cells.
    assert!(body.contains("stat-value computed"));

    // A 2014 character flips the docs default.
    let id14 = create_character(&app, &cookie, &csrf, "Bram", "2014").await;
    let (status, _, _) = post_form(
        &app,
        &format!("/characters/{id14}/activate"),
        &cookie,
        &csrf,
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, _, body) = get(&app, "/", &[("cookie", &cookie)]).await;
    assert!(body.contains("data-docs-edition=\"2014\""));

    // Print page renders.
    let (status, _, body) = get(
        &app,
        &format!("/characters/{id}/print"),
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("Aria"));
}

#[tokio::test]
async fn mutations_require_csrf_and_are_user_scoped() {
    let app = test_app().await;
    auth::create_user(&app.pool, "alice", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    create_user(&app, "bob").await;
    let (alice_cookie, alice_csrf) = login(&app, "alice").await;
    let (bob_cookie, bob_csrf) = login(&app, "bob").await;

    // POST without the CSRF header → 403 (central middleware).
    let (status, _, _) = request(
        &app,
        "POST",
        "/characters",
        &[
            ("cookie", &alice_cookie),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(char_form("NoCsrf", "2024")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let id = create_character(&app, &alice_cookie, &alice_csrf, "Secret", "2024").await;

    // Bob cannot see or touch Alice's character (ADR-004: 404, no leak).
    for uri in [
        format!("/characters/{id}/export.json"),
        format!("/characters/{id}/export.md"),
        format!("/characters/{id}/sheet.json"),
        format!("/characters/{id}/print"),
        format!("/characters/{id}/edit"),
    ] {
        let (status, _, _) = get(&app, &uri, &[("cookie", &bob_cookie)]).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "bob must not read {uri}");
    }
    let (status, _, _) = post_form(
        &app,
        &format!("/characters/{id}/override"),
        &bob_cookie,
        &bob_csrf,
        "path=armor_class&op=set&value=99",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, body) = get(&app, "/", &[("cookie", &bob_cookie)]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body.contains("Secret"),
        "bob's dashboard must not list alice's character"
    );
}

#[tokio::test]
async fn ruleset_is_immutable_after_creation() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "Locked", "2014").await;

    // Try to change the ruleset via the update form — must be ignored.
    let mut form = char_form("Locked", "2024");
    form.push_str("&ruleset=2024");
    let (status, _, _) = post_form(&app, &format!("/characters/{id}"), &cookie, &csrf, &form).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let (_, _, body) = get(
        &app,
        &format!("/characters/{id}/sheet.json"),
        &[("cookie", &cookie)],
    )
    .await;
    assert!(
        body.contains("\"ruleset\":\"2014\""),
        "ruleset must stay 2014: {body}"
    );
}

#[tokio::test]
async fn export_import_round_trip_is_byte_identical_over_http() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "Roundtrip", "2024").await;

    // Set an override so the export contains overrides too.
    let (status, _, _) = post_form(
        &app,
        &format!("/characters/{id}/override"),
        &cookie,
        &csrf,
        "path=armor_class&op=set&value=17",
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, headers, bytes) = request(
        &app,
        "GET",
        &format!("/characters/{id}/export.json"),
        &[("cookie", &cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cd = headers
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        cd.contains("attachment; filename=\"dnd-Roundtrip-sheet.json\""),
        "sanitized filename: {cd}"
    );
    assert_eq!(
        headers.get("content-type").unwrap(),
        "application/json; charset=utf-8"
    );
    let export1 = bytes;

    // Import it as a new character (preview → commit).
    let payload = String::from_utf8_lossy(&export1)
        .replace('&', "%26")
        .replace('+', "%2B")
        .replace('%', "%25");
    // careful: encode properly instead — build the form body with percent-encoding of the payload only
    let encoded: String = String::from_utf8_lossy(&export1)
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect();
    let _ = payload;
    let preview_form = format!("payload={encoded}&target=");
    let (status, _, body) = post_form(
        &app,
        "/characters/import/preview",
        &cookie,
        &csrf,
        &preview_form,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "preview should render: {body}");
    assert!(body.contains("Roundtrip"));
    let commit_form = preview_form.clone();
    let (status, _, _) = post_form(
        &app,
        "/characters/import/commit",
        &cookie,
        &csrf,
        &commit_form,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "commit should redirect");

    // Find the new character and export it: byte-identical.
    use sqlx::Row;
    let row =
        sqlx::query("SELECT id FROM characters WHERE name = 'Roundtrip' ORDER BY id DESC LIMIT 1")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    let new_id: i64 = row.get("id");
    assert_ne!(new_id, id);
    let (status, _, bytes2) = request(
        &app,
        "GET",
        &format!("/characters/{new_id}/export.json"),
        &[("cookie", &cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        export1, bytes2,
        "export → import → export must be byte-identical"
    );
}

#[tokio::test]
async fn import_rejects_garbage_and_quarantines_unknown_fields() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;

    // Malformed JSON → 400 with the error in the preview partial.
    let (status, _, body) = post_form(
        &app,
        "/characters/import/preview",
        &cookie,
        &csrf,
        "payload=%7Bnot-json&target=",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("Import rejected"));

    // Valid JSON with an unknown field → preview 200 with a quarantine warning.
    let payload = r#"{"schemaVersion":1,"ruleset":"2024","name":"Quar","abilities":{"str":{"score":10},"dex":{"score":10},"con":{"score":10},"int":{"score":10},"wis":{"score":10},"cha":{"score":10}},"surprise":true}"#;
    let encoded: String = payload
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect();
    let (status, _, body) = post_form(
        &app,
        "/characters/import/preview",
        &cookie,
        &csrf,
        &format!("payload={encoded}&target="),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("quarantined"), "warning shown: {body}");
    assert!(body.contains("surprise"));

    // Commit it; the stored sheet must NOT contain the unknown field.
    let (status, _, _) = post_form(
        &app,
        "/characters/import/commit",
        &cookie,
        &csrf,
        &format!("payload={encoded}&target="),
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    use sqlx::Row;
    let row = sqlx::query("SELECT sheet_json FROM characters WHERE name = 'Quar'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let json: String = row.get("sheet_json");
    assert!(!json.contains("surprise"));

    // Oversized payload → 413 from the route body limit.
    let big = "x".repeat(1024 * 1024 + 64);
    let (status, _, _) = request(
        &app,
        "POST",
        "/characters/import/preview",
        &[
            ("cookie", &cookie),
            (CSRF_HEADER, &csrf),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        Body::from(format!("payload={big}&target=")),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn import_over_existing_requires_matching_ruleset() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "Target", "2024").await;

    // A 2014 sheet aimed at the 2024 character → rejected.
    let payload = r#"{"schemaVersion":1,"ruleset":"2014","name":"Other","abilities":{"str":{"score":10},"dex":{"score":10},"con":{"score":10},"int":{"score":10},"wis":{"score":10},"cha":{"score":10}}}"#;
    let encoded: String = payload
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect();
    let (status, _, body) = post_form(
        &app,
        "/characters/import/preview",
        &cookie,
        &csrf,
        &format!("payload={encoded}&target={id}"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.contains("ruleset"),
        "ruleset mismatch reported: {body}"
    );
}

#[tokio::test]
async fn override_set_clear_and_reject() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "Ovr", "2024").await;

    // Set AC override → row re-rendered with the value + edited flag.
    let (status, _, body) = post_form(
        &app,
        &format!("/characters/{id}/override"),
        &cookie,
        &csrf,
        "path=armor_class&op=set&value=18",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains(">18<"));
    assert!(body.contains("edited"));
    assert!(
        body.contains("computed: 12"),
        "tooltip shows computed value: {body}"
    );

    // Persisted in sheet.json overrides; revision bumped.
    let (_, _, snap) = get(
        &app,
        &format!("/characters/{id}/sheet.json"),
        &[("cookie", &cookie)],
    )
    .await;
    assert!(
        snap.contains("\"armor_class\":18"),
        "override stored: {snap}"
    );
    assert!(snap.contains("\"revision\":2"), "revision bumped: {snap}");

    // Out-of-range value → 422, not applied.
    let (status, _, _) = post_form(
        &app,
        &format!("/characters/{id}/override"),
        &cookie,
        &csrf,
        "path=armor_class&op=set&value=9999",
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Unknown path → 422.
    let (status, _, _) = post_form(
        &app,
        &format!("/characters/{id}/override"),
        &cookie,
        &csrf,
        "path=../etc/passwd&op=set&value=1",
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    // Clear → back to computed.
    let (status, _, body) = post_form(
        &app,
        &format!("/characters/{id}/override"),
        &cookie,
        &csrf,
        "path=armor_class&op=clear",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!body.contains("edited"));
}

#[tokio::test]
async fn sync_applies_on_matching_revision_and_conflicts_otherwise() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "SyncMe", "2024").await;

    // Matching base revision → applied, revision bumped once.
    let (status, _, body) = post_json(
        &app,
        &format!("/characters/{id}/sync"),
        &cookie,
        &csrf,
        r#"{"base_revision":1,"patches":[{"path":"hit_points.current","op":"set","value":17},{"path":"armor_class","op":"set","value":15}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "sync should apply: {body}");
    assert!(body.contains("\"revision\":2"));

    // Stale base revision → 409 with the current sheet.
    let (status, _, body) = post_json(
        &app,
        &format!("/characters/{id}/sync"),
        &cookie,
        &csrf,
        r#"{"base_revision":1,"patches":[{"path":"name","op":"set","value":"X"}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(body.contains("\"revision\":2"));
    assert!(body.contains("SyncMe"), "409 returns the current sheet");

    // Unknown patch path → 422.
    let (status, _, _) = post_json(
        &app,
        &format!("/characters/{id}/sync"),
        &cookie,
        &csrf,
        r#"{"base_revision":2,"patches":[{"path":"overrides.x","op":"set","value":1}]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn export_filename_is_sanitized_against_traversal() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    // A hostile sheet name (form value is urlencoded by the test helper below).
    let name = "..%2F..%2Fevil%3Cscript%3E";
    let form = format!(
        "name={name}&ruleset=2024&ability_method=manual&\
         score_str=10&score_dex=10&score_con=10&score_int=10&score_wis=10&score_cha=10"
    );
    let (status, _, _) = post_form(&app, "/characters", &cookie, &csrf, &form).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    use sqlx::Row;
    let row = sqlx::query("SELECT id FROM characters ORDER BY id DESC LIMIT 1")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let id: i64 = row.get("id");
    let (status, headers, _) = request(
        &app,
        "GET",
        &format!("/characters/{id}/export.json"),
        &[("cookie", &cookie)],
        Body::empty(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let cd = headers
        .get("content-disposition")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(!cd.contains("../"), "no traversal in {cd}");
    assert!(!cd.contains('<'), "no markup in {cd}");
    assert!(
        cd.contains("filename=\"dnd-"),
        "sanitized filename present: {cd}"
    );
}

#[tokio::test]
async fn favicon_is_public() {
    let app = test_app().await;
    let (status, headers, body) = get(&app, "/favicon.ico", &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("content-type").unwrap(), "image/svg+xml");
    assert!(body.contains("<svg"));
    let (status, _, _) = get(&app, "/static/favicon.svg", &[]).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn markdown_export_renders() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "MdSheet", "2014").await;
    let (status, headers, bytes) = request(
        &app,
        "GET",
        &format!("/characters/{id}/export.md"),
        &[("cookie", &cookie)],
        Body::empty(),
    )
    .await;
    let body = String::from_utf8_lossy(&bytes).into_owned();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers.get("content-type").unwrap(),
        "text/markdown; charset=utf-8"
    );
    assert!(body.contains("# MdSheet"));
    assert!(body.contains("**2014**"));
    assert!(body.contains("wizard|phb"));
    // 2014 sheet: encumbrance note present in markdown? (carrying note is UI-only;
    // the markdown always lists carrying capacity)
    assert!(body.contains("Carrying capacity: 150 lb"));
}

#[tokio::test]
async fn sync_conflict_arm_returns_fresh_revision_greater_than_base() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "RaceMe", "2024").await;

    // Two concurrent syncs with the same base revision: one wins the atomic
    // update, the other hits the Conflict arm. Both 409 paths must answer
    // with a revision strictly greater than the requested base.
    let body_a =
        r#"{"base_revision":1,"patches":[{"path":"hit_points.current","op":"set","value":11}]}"#;
    let body_b =
        r#"{"base_revision":1,"patches":[{"path":"hit_points.current","op":"set","value":12}]}"#;
    let uri = format!("/characters/{id}/sync");
    let (ra, rb) = tokio::join!(
        post_json(&app, &uri, &cookie, &csrf, body_a),
        post_json(&app, &uri, &cookie, &csrf, body_b),
    );
    let statuses = [ra.0, rb.0];
    assert!(
        statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::CONFLICT),
        "one sync wins, one conflicts: {statuses:?}"
    );
    for (status, _, body) in [ra, rb] {
        if status == StatusCode::CONFLICT {
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            let rev = v["revision"].as_i64().unwrap();
            assert!(
                rev > 1,
                "conflict response revision {rev} must exceed the requested base 1"
            );
            assert!(
                v["sheet"].is_object(),
                "conflict response carries the current sheet"
            );
        }
    }
    // The winner's revision is now 2; a stale base-1 sync 409s with revision 2 > 1.
    let (status, _, body) = post_json(
        &app,
        &format!("/characters/{id}/sync"),
        &cookie,
        &csrf,
        r#"{"base_revision":1,"patches":[]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(v["revision"].as_i64().unwrap() > 1);
}

#[tokio::test]
async fn corrupt_ruleset_row_surfaces_as_500_not_relabeled() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "Corrupt", "2024").await;

    // Simulate a corrupt row (manual DB edit / partial restore): bypass the
    // CHECK constraint and write an invalid ruleset value.
    let mut conn = app.pool.acquire().await.unwrap();
    sqlx::query("PRAGMA ignore_check_constraints=ON")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("UPDATE characters SET ruleset = '1999' WHERE id = ?")
        .bind(id)
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("PRAGMA ignore_check_constraints=OFF")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    // Reading it must fail loudly (500), never silently treat it as 2024.
    let (status, _, body) = get(
        &app,
        &format!("/characters/{id}/sheet.json"),
        &[("cookie", &cookie)],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "corrupt ruleset must error, got body: {body}"
    );
    let (status, _, _) = get(&app, "/", &[("cookie", &cookie)]).await;
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "dashboard list must error too"
    );
}

#[tokio::test]
async fn cross_user_post_matrix_and_import_targets_answer_404() {
    let app = test_app().await;
    auth::create_user(&app.pool, "alice", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    create_user(&app, "bob").await;
    let (alice_cookie, alice_csrf) = login(&app, "alice").await;
    let (bob_cookie, bob_csrf) = login(&app, "bob").await;
    let id = create_character(&app, &alice_cookie, &alice_csrf, "AliceChar", "2024").await;

    // Cross-user mutations (bob has a valid session + CSRF, so the 404 comes
    // from ownership, not the CSRF gate): update, delete, activate, override,
    // sync.
    let posts: Vec<(String, String)> = vec![
        (format!("/characters/{id}"), char_form("Hacked", "2024")),
        (format!("/characters/{id}/delete"), String::new()),
        (format!("/characters/{id}/activate"), String::new()),
        (
            format!("/characters/{id}/override"),
            "path=armor_class&op=set&value=99".to_string(),
        ),
    ];
    for (uri, form) in &posts {
        let (status, _, _) = post_form(&app, uri, &bob_cookie, &bob_csrf, form).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "bob POST {uri} must 404");
    }
    let (status, _, _) = post_json(
        &app,
        &format!("/characters/{id}/sync"),
        &bob_cookie,
        &bob_csrf,
        r#"{"base_revision":1,"patches":[]}"#,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "bob sync must 404");

    // Alice's character is unchanged.
    let (_, _, snap) = get(
        &app,
        &format!("/characters/{id}/sheet.json"),
        &[("cookie", &alice_cookie)],
    )
    .await;
    assert!(snap.contains("AliceChar"));
    assert!(snap.contains("\"revision\":1"));

    // Import preview/commit with a foreign or nonexistent target → 404
    // (review #35: same not-found response as every other cross-user path).
    let payload = String::from_utf8_lossy(
        &request(
            &app,
            "GET",
            &format!("/characters/{id}/export.json"),
            &[("cookie", &alice_cookie)],
            Body::empty(),
        )
        .await
        .2,
    )
    .into_owned();
    let encoded: String = payload
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect();
    for target in [id.to_string(), "999999".to_string()] {
        for route in ["/characters/import/preview", "/characters/import/commit"] {
            let (status, _, _) = post_form(
                &app,
                route,
                &bob_cookie,
                &bob_csrf,
                &format!("payload={encoded}&target={target}"),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::NOT_FOUND,
                "bob import {route} target={target} must 404"
            );
        }
    }
    // Sanity: alice herself targeting her own character gets a 200 preview.
    let (status, _, _) = post_form(
        &app,
        "/characters/import/preview",
        &alice_cookie,
        &alice_csrf,
        &format!("payload={encoded}&target={id}"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn sync_form_update_replays_a_whole_edit_form() {
    let app = test_app().await;
    auth::create_user(&app.pool, "meridia", STRONG_PASSWORD, "owner")
        .await
        .unwrap();
    let (cookie, csrf) = login(&app, "meridia").await;
    let id = create_character(&app, &cookie, &csrf, "FormReplay", "2024").await;

    // The browser's offline whole-form queue posts one form:update patch whose
    // value is field -> [values]; it must replay through parse_sheet_form.
    let value = serde_json::json!({
        "name": ["Renamed"],
        "score_str": ["12"],
        "score_dex": ["14"],
        "score_con": ["12"],
        "score_int": ["10"],
        "score_wis": ["10"],
        "score_cha": ["8"],
        "class_ref": ["wizard|phb"],
        "class_level": ["3"],
        "class_subclass": [""],
        "notes": ["replayed offline"],
    });
    let body = serde_json::json!({
        "base_revision": 1,
        "patches": [{ "path": "form:update", "op": "set", "value": value }],
    });
    let (status, _, resp) = post_json(
        &app,
        &format!("/characters/{id}/sync"),
        &cookie,
        &csrf,
        &body.to_string(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "form:update sync should apply: {resp}"
    );
    assert!(resp.contains("\"revision\":2"));

    let (_, _, snap) = get(
        &app,
        &format!("/characters/{id}/sheet.json"),
        &[("cookie", &cookie)],
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&snap).unwrap();
    assert_eq!(v["sheet"]["name"], "Renamed");
    assert_eq!(v["sheet"]["abilities"]["str"]["score"], 12);
    assert_eq!(v["sheet"]["notes"], "replayed offline");
    assert_eq!(v["sheet"]["classes"][0]["ref"], "wizard|phb");
    // ruleset preserved from the stored row (immutable)
    assert_eq!(v["sheet"]["ruleset"], "2024");
}
