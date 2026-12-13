//! Login and logout.
//!
//! - `GET /login` renders the form with a pre-session double-submit CSRF
//!   token (random value in an `HttpOnly` cookie **and** a hidden form
//!   field; the POST must echo the field while the cookie matches).
//! - `POST /login` is rate-limited per client IP *and* per username with
//!   lockout (spec §8, CWE-307); on success it creates a server-side
//!   session row and sets the `HttpOnly` + `Secure` + `SameSite=Lax`
//!   session cookie.
//! - `POST /logout` (authenticated; CSRF-checked by the middleware) deletes
//!   the session row and clears the cookie.
//!
//! The form works without JavaScript (progressive enhancement); HTMX-driven
//! requests carry the per-session CSRF header instead (middleware).

use std::net::SocketAddr;

use askama::Template;
use axum::extract::{ConnectInfo, Form, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::auth::{self, RateKey};
use crate::middleware::CurrentUser;
use crate::state::AppState;
use crate::{LOGIN_CSRF_COOKIE, SESSION_COOKIE, client_ip, cookies, templates, tokens};

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    csrf_token: String,
    error: Option<String>,
}

/// `GET /login`: signed-in users go straight to the dashboard.
pub async fn login_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let session = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| cookies::get_cookie(c, SESSION_COOKIE));
    if let Some(token) = session {
        let hash = tokens::sha256_hex(token.as_bytes());
        if let Ok(Some(_)) = auth::session_user(state.pool(), &hash).await {
            return Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, "/")
                .body(axum::body::Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }
    login_page(state.settings().cookie_secure, None, StatusCode::OK)
}

#[derive(Deserialize)]
pub struct LoginForm {
    csrf_token: String,
    username: String,
    password: String,
}

/// `POST /login`.
pub async fn login_submit(
    State(state): State<AppState>,
    ConnectInfo(socket): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    // 1. Double-submit CSRF: the hidden field must match the pre-session
    //    cookie (protects login CSRF before any session exists).
    let cookie_token = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|c| cookies::get_cookie(c, LOGIN_CSRF_COOKIE));
    let csrf_ok = cookie_token
        .as_ref()
        .is_some_and(|ct| tokens::constant_time_eq(ct, &form.csrf_token));
    if !csrf_ok {
        return login_page(
            state.settings().cookie_secure,
            Some("Your login form expired — please try again."),
            StatusCode::UNAUTHORIZED,
        );
    }

    // 2. Input validation (strict; login is the public input surface).
    let username = form.username.trim().to_lowercase();
    let valid_username = !username.is_empty()
        && username.len() <= 64
        && username.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_' || c == '-'
        });
    if !valid_username || form.password.len() > 1024 {
        return login_page(
            state.settings().cookie_secure,
            Some(INVALID_CREDENTIALS),
            StatusCode::UNAUTHORIZED,
        );
    }

    // 3. Rate limit with lockout, keyed on the username, the trusted-proxy
    //    client IP (XFF-derived), AND the socket peer address. The socket
    //    key closes the XFF-rotation gap (finding #21): a direct-connect
    //    attacker cannot rotate the per-IP bucket by forging
    //    X-Forwarded-For, because the TCP peer address is recorded
    //    regardless of any header. Residual risk (documented in
    //    deploy/.env.example): when traffic arrives through the reverse
    //    proxy, the proxy's own address is the socket peer, so proxied
    //    failures also accumulate there — ≥5 failed logins through the
    //    proxy within the window lock proxied logins briefly. The
    //    per-username buckets remain the primary protection.
    let user_key = RateKey::User(username.clone());
    let xff_key = RateKey::Ip(client_ip(
        &headers,
        state.settings().trusted_proxy,
        socket.ip(),
    ));
    let socket_key = RateKey::Ip(socket.ip());
    let mut keys: Vec<RateKey> = vec![user_key.clone()];
    if !keys.contains(&socket_key) {
        keys.push(socket_key.clone());
    }
    if !keys.contains(&xff_key) {
        keys.push(xff_key.clone());
    }
    let limiter = state.rate_limiter();
    let locked = keys.iter().find_map(|key| limiter.locked_for(key));
    if let Some(remaining) = locked {
        let retry = remaining.as_secs().max(1);
        return Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("Retry-After", retry)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(axum::body::Body::from(format!(
                "Too many failed attempts. Try again in {retry} seconds."
            )))
            .unwrap_or_else(|_| StatusCode::TOO_MANY_REQUESTS.into_response());
    }

    // 4. Verify credentials (single constant failure message; no user
    //    enumeration via message or timing — see DUMMY_HASH).
    let fail_login = |state: &AppState| {
        for key in &keys {
            state.rate_limiter().record_failure(key.clone());
        }
        login_page(
            state.settings().cookie_secure,
            Some(INVALID_CREDENTIALS),
            StatusCode::UNAUTHORIZED,
        )
    };
    let user = match auth::user_by_username(state.pool(), &username).await {
        Ok(Some(u)) => u,
        Ok(None) => {
            // Burn comparable time to a real hash verification so the
            // response timing cannot reveal whether the user exists.
            let _ = auth::verify_password(auth::dummy_hash_for_timing(), &form.password);
            return fail_login(&state);
        }
        Err(err) => {
            tracing::error!(%err, "user lookup failed");
            return fail_login(&state);
        }
    };
    // Verify always, then check the disabled flag: `||` short-circuits, so
    // testing disabled first would answer measurably faster than a wrong
    // password on a live account (CWE-208 timing oracle, finding #20).
    let ok = auth::verify_password(&user.password_hash, &form.password);
    if user.disabled_at.is_some() || !ok {
        return fail_login(&state);
    }

    // 5. Success: session row + cookie.
    let (token, _csrf) = match auth::create_session(state.pool(), user.id).await {
        Ok(v) => v,
        Err(auth::CreateSessionError::SessionCap) => {
            return login_page(
                state.settings().cookie_secure,
                Some(
                    "Too many active sessions — sign out on other devices or wait for them to expire.",
                ),
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        Err(auth::CreateSessionError::Other(err)) => {
            tracing::error!(%err, "session creation failed");
            return login_page(
                state.settings().cookie_secure,
                Some("Sign-in failed — please try again."),
                StatusCode::INTERNAL_SERVER_ERROR,
            );
        }
    };
    for key in &keys {
        state.rate_limiter().record_success(key);
    }

    let set_cookie =
        cookies::session_cookie(SESSION_COOKIE, &token, state.settings().cookie_secure);
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, "/")
        .header(header::SET_COOKIE, set_cookie)
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

/// `POST /logout`: requires an authenticated session (middleware); the CSRF
/// header was validated centrally. HTMX clients follow `HX-Redirect`, plain
/// agents follow the 303.
pub async fn logout(
    State(state): State<AppState>,
    axum::Extension(CurrentUser(user)): axum::Extension<CurrentUser>,
) -> Response {
    if let Err(err) = delete_session_by_id(state.pool(), user.session_id).await {
        // Not fatal: the cookie is cleared regardless; the row expires on
        // its own. Logged for the owner.
        tracing::warn!(%err, "failed to delete session row on logout");
    }
    let clear = cookies::clear_session_cookie(SESSION_COOKIE, state.settings().cookie_secure);
    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(header::LOCATION, "/login")
        .header("HX-Redirect", "/login")
        .header(header::SET_COOKIE, clear)
        .body(axum::body::Body::empty())
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn delete_session_by_id(pool: &sqlx::SqlitePool, session_id: i64) -> anyhow::Result<()> {
    sqlx::query!("DELETE FROM sessions WHERE id = ?", session_id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Renders the login page with a fresh double-submit token (cookie + field),
/// with the given response status.
fn login_page(cookie_secure: bool, error: Option<&str>, status: StatusCode) -> Response {
    let token = match tokens::random_hex(tokens::TOKEN_BYTES) {
        Ok(t) => t,
        Err(err) => {
            tracing::error!(%err, "CSPRNG unavailable; refusing to render login");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    let set_cookie = cookies::login_csrf_cookie(LOGIN_CSRF_COOKIE, &token, cookie_secure);
    let body = LoginTemplate {
        csrf_token: token,
        error: error.map(str::to_string),
    };
    let mut response = templates::render(body);
    *response.status_mut() = status;
    match header::HeaderValue::from_str(&set_cookie) {
        Ok(value) => {
            response.headers_mut().insert(header::SET_COOKIE, value);
        }
        Err(err) => {
            // The cookie value is generated (hex + fixed attributes); a
            // parse failure is a bug. Without the cookie the form cannot
            // round-trip, so fail closed with a plain 500.
            tracing::error!(%err, "could not build Set-Cookie for the login form");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    response
}

/// Single failure message for every bad-credential path.
const INVALID_CREDENTIALS: &str = "Invalid username or password.";
