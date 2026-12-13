//! Minimal cookie handling: parse one name from a `Cookie` header and build
//! `Set-Cookie` values with the security attributes the spec requires
//! (`HttpOnly` + `Secure` + `SameSite=Lax`, spec §8). Deliberately tiny —
//! no cookie-jar dependency.

/// Extracts the value of `name` from a raw `Cookie` header value.
pub fn get_cookie(header_value: &str, name: &str) -> Option<String> {
    header_value
        .split(';')
        .filter_map(|pair| pair.split_once('='))
        .find(|(k, _)| k.trim() == name)
        .map(|(_, v)| v.trim().to_string())
}

/// The security attributes shared by all cookies we set.
struct CookieAttrs<'a> {
    name: &'a str,
    value: &'a str,
    secure: bool,
    http_only: bool,
    /// `None` = session cookie; `Some(0)` = delete.
    max_age: Option<i64>,
    path: &'a str,
}

fn render(attrs: CookieAttrs<'_>) -> String {
    let mut s = format!("{}={}", attrs.name, attrs.value);
    s.push_str("; SameSite=Lax");
    if attrs.http_only {
        s.push_str("; HttpOnly");
    }
    if attrs.secure {
        s.push_str("; Secure");
    }
    s.push_str("; Path=");
    s.push_str(attrs.path);
    if let Some(max_age) = attrs.max_age {
        s.push_str("; Max-Age=");
        s.push_str(&max_age.to_string());
    }
    s
}

/// Builds the `Set-Cookie` header for the session cookie.
pub fn session_cookie(name: &str, token: &str, secure: bool) -> String {
    render(CookieAttrs {
        name,
        value: token,
        secure,
        http_only: true,
        max_age: None,
        path: "/",
    })
}

/// Builds the `Set-Cookie` header that clears the session cookie.
pub fn clear_session_cookie(name: &str, secure: bool) -> String {
    render(CookieAttrs {
        name,
        value: "",
        secure,
        http_only: true,
        max_age: Some(0),
        path: "/",
    })
}

/// Builds the pre-session double-submit CSRF cookie for the login form.
/// `HttpOnly` is fine (the token travels in the form, not in JS).
pub fn login_csrf_cookie(name: &str, token: &str, secure: bool) -> String {
    render(CookieAttrs {
        name,
        value: token,
        secure,
        http_only: true,
        max_age: Some(600),
        path: "/login",
    })
}

/// Removes the given cookie names from a raw `Cookie` header value,
/// preserving the rest (used by the reverse proxy so the app's session
/// cookie is never forwarded to the internal services).
pub fn strip_cookies(header_value: &str, drop: &[&str]) -> Option<String> {
    let kept: Vec<String> = header_value
        .split(';')
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .filter(|pair| {
            let key = pair.split('=').next().unwrap_or("").trim();
            !drop.contains(&key)
        })
        .map(str::to_string)
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cookie_from_header() {
        let header = "a=1; dnd_session=abc; b=2";
        assert_eq!(get_cookie(header, "dnd_session").as_deref(), Some("abc"));
        assert_eq!(get_cookie(header, "missing"), None);
    }

    #[test]
    fn session_cookie_has_required_attributes() {
        let c = session_cookie("dnd_session", "tok", true);
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("Secure"));
        assert!(c.contains("SameSite=Lax"));
        assert!(c.contains("Path=/"));
        assert!(!c.contains("Max-Age"));
        assert!(c.starts_with("dnd_session=tok"));
    }

    #[test]
    fn clear_cookie_expires_immediately() {
        let c = clear_session_cookie("dnd_session", false);
        assert!(c.contains("Max-Age=0"));
        assert!(c.contains("dnd_session="));
    }

    #[test]
    fn login_csrf_cookie_scoped_to_login_path() {
        let c = login_csrf_cookie("dnd_csrf_login", "tok", false);
        assert!(c.contains("Path=/login"));
        assert!(c.contains("HttpOnly"));
        assert!(c.contains("SameSite=Lax"));
    }

    #[test]
    fn strip_cookies_removes_only_named_cookies() {
        let out = strip_cookies(
            "dnd_session=x; sb-session=y; dnd_csrf_login=z",
            &["dnd_session", "dnd_csrf_login"],
        );
        assert_eq!(out.as_deref(), Some("sb-session=y"));
        assert_eq!(strip_cookies("dnd_session=x", &["dnd_session"]), None);
    }
}
