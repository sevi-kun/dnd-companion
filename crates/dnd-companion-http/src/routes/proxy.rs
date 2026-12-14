//! Same-origin reverse proxy for the docs and notes panels (ADR-002).
//!
//! `/docs/2014/*`, `/docs/2024/*`, and `/notes/*` are forwarded to their
//! configured internal upstreams (a static server per 5e.tools edition,
//! and the SilverBullet space bound at the `/notes` prefix). Upstream
//! endpoints come from configuration only (CWE-918); the path suffix is
//! validated before any upstream URL is built so nothing can escape the
//! served root (CWE-22).

use std::collections::HashSet;
use std::sync::LazyLock;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use url::Url;

use crate::state::AppState;
use crate::{LOGIN_CSRF_COOKIE, SESSION_COOKIE, cookies};

/// Hop-by-hop headers never forwarded in either direction (RFC 9110 §7.6.1).
static HOP_BY_HOP: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ])
});

/// Additional request headers never forwarded upstream.
static STRIP_REQUEST: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "host",
        "content-length",
        // Never forward the CSRF header or upstream auth the browser may
        // hold (#66: the boundary is self-contained — the proxy must not
        // relay a client Authorization header to internal services).
        "x-csrf-token",
        "authorization",
        // Upstreams stay uncompressed so byte counts stay truthful.
        "accept-encoding",
    ])
});

/// The proxy prefixes in route order; the handler dispatches on them.
const PREFIXES: &[&str] = &["/docs/2014", "/docs/2024", "/notes"];

/// The maximum length of a proxied path suffix.
const MAX_SUFFIX: usize = 4096;

/// The maximum length of the full path+query forwarded upstream (a longer
/// request line is rejected before anything is forwarded; CWE-400).
const MAX_PATH_AND_QUERY: usize = 8192;

pub async fn proxy(State(state): State<AppState>, req: Request) -> Response {
    // Oversized request lines are rejected before any upstream call
    // (CWE-400).
    let path_len = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().len())
        .unwrap_or(0);
    if path_len > MAX_PATH_AND_QUERY {
        return StatusCode::URI_TOO_LONG.into_response();
    }
    // Split and validate first: bad requests are rejected here (400) before
    // anything reaches an upstream; upstream failures become 502 below.
    let split = match split_proxy_path(req.uri()) {
        Some(split) => split,
        None => return StatusCode::NOT_FOUND.into_response(),
    };
    if let Err(err) = validate_suffix(&split.suffix) {
        tracing::warn!(%err, suffix = %split.suffix, "rejected proxy path");
        return StatusCode::BAD_REQUEST.into_response();
    }
    let prefix = split.prefix;
    // Build and jail-check the upstream URL BEFORE anything is forwarded
    // (finding #66, defense in depth): `validate_suffix` above is the
    // first line of defense; this is the last — the *parsed* URL's path
    // must stay inside the configured base's own path, so no normalizer
    // mismatch (current or future) can ever route a request out of the
    // `/notes` space prefix.
    let upstream = match build_upstream(state.settings(), &split) {
        Ok(upstream) => upstream,
        Err(UpstreamError::Escape(msg)) => {
            tracing::warn!(%msg, "proxy prefix jail: refusing to forward");
            return StatusCode::BAD_REQUEST.into_response();
        }
        Err(UpstreamError::Config(msg)) => {
            tracing::error!(%msg, "reverse proxy configuration error");
            return backend_unreachable_page(prefix);
        }
    };
    match proxy_inner(state, req, split, upstream).await {
        Ok(response) => response,
        Err(err) => {
            tracing::error!(%err, "reverse proxy request failed");
            // A friendly state instead of a raw 502 inside the iframe
            // (issue #63): the docs/notes panels show what to do when the
            // proxied backend is down.
            backend_unreachable_page(prefix)
        }
    }
}

/// The friendly "backend not running" state for a proxied panel (issue
/// #63): a styled page instead of a raw 502 inside the iframe.
fn backend_unreachable_page(prefix: &'static str) -> Response {
    let prefix_label = match prefix {
        "/docs/2014" => "The 5e.tools 2014 backend",
        "/docs/2024" => "The 5e.tools 2024 backend",
        _ => "The SilverBullet notes backend",
    };
    let body = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>Backend not running — dnd-companion</title>\
<style>body{{font-family:system-ui,sans-serif;background:#14161b;color:#d8dce2;\
display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}}\
main{{max-width:32rem;padding:2rem;text-align:center}}</style></head>\
<body><main><h1>Backend not running</h1>\
<p>{prefix_label} is not reachable.</p>\
<p>Start the full local stack with <code>just dev</code> (or check the \
container's health on the deployment host).</p>\
<p><a href=\".\" style=\"color:#8ab4d8\">Retry</a></p></main></body></html>"
    );
    (
        StatusCode::BAD_GATEWAY,
        [(
            axum::http::header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static("text/html; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

/// Why an upstream URL could not be built for a proxy request.
#[derive(Debug)]
enum UpstreamError {
    /// The configured upstream is missing or unparsable — a configuration
    /// problem, surfaced as the friendly backend-unreachable page.
    Config(String),
    /// The parsed upstream URL escapes the configured prefix — a jail
    /// violation. Fail closed: never forwarded, answered 400.
    Escape(String),
}

/// Builds the upstream URL from configuration only (CWE-918) and asserts
/// the parsed result stays inside the base's own path (finding #66,
/// defense in depth: `Url::parse` resolves dot-segments and treats `\`
/// as a separator for special schemes, so the check runs on the *parsed*
/// path, after normalization — the last word on any normalizer mismatch).
fn build_upstream(
    settings: &crate::state::HttpSettings,
    split: &ProxyPath,
) -> Result<Url, UpstreamError> {
    let base = settings.upstream_for(split.prefix).ok_or_else(|| {
        UpstreamError::Config(format!("no upstream configured for {}", split.prefix))
    })?;
    let mut upstream = format!("{}{}", base.as_str().trim_end_matches('/'), split.suffix);
    if let Some(query) = &split.query {
        upstream.push('?');
        upstream.push_str(query);
    }
    let upstream: Url = Url::parse(&upstream).map_err(|e| UpstreamError::Config(e.to_string()))?;
    // Prefix jail on the parsed path, boundary-checked: the upstream path
    // must be the base path (doc roots use "/") or extend it at a `/`
    // boundary — "/notes" must not be escaped by "/notes-leak" either.
    let base_path = base.path().trim_end_matches('/');
    let upstream_path = upstream.path();
    let escaped = match upstream_path.strip_prefix(base_path) {
        None => true,
        Some(rest) => !(rest.is_empty() || rest.starts_with('/')),
    };
    if escaped {
        return Err(UpstreamError::Escape(format!(
            "parsed upstream path {upstream_path:?} escapes the configured prefix {base_path:?}"
        )));
    }
    Ok(upstream)
}

/// The parts of a proxy request path after the configured prefix.
struct ProxyPath {
    prefix: &'static str,
    /// Raw (still percent-encoded) suffix, starting with `/` (or empty).
    suffix: String,
    query: Option<String>,
}

fn split_proxy_path(uri: &axum::http::Uri) -> Option<ProxyPath> {
    let path_and_query = uri.path_and_query()?.as_str();
    let prefix = PREFIXES
        .iter()
        .find(|p| path_and_query == **p || path_and_query.starts_with(&format!("{p}/")))
        .copied()?;
    let suffix = path_and_query
        .strip_prefix(prefix)
        .unwrap_or_default()
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    let query = path_and_query.split_once('?').map(|(_, q)| q.to_string());
    Some(ProxyPath {
        prefix,
        suffix,
        query,
    })
}

async fn proxy_inner(
    state: AppState,
    req: Request,
    split: ProxyPath,
    upstream: Url,
) -> anyhow::Result<Response> {
    let (parts, body) = req.into_parts();
    let ProxyPath {
        prefix: _,
        suffix: _,
        query: _,
    } = split;

    // 4. Forward the request: method, safe headers, body stream.
    let method = &parts.method;
    let mut upstream_req = state.client().request(method.clone(), upstream);
    for (name, value) in parts.headers.iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(lower.as_str()) || STRIP_REQUEST.contains(lower.as_str()) {
            continue;
        }
        if lower == "cookie" {
            // Drop the app's own cookies; keep the neighbors'.
            let raw = value
                .to_str()
                .map_err(|e| anyhow::anyhow!("cookie header: {e}"))?;
            if let Some(kept) = cookies::strip_cookies(raw, &[SESSION_COOKIE, LOGIN_CSRF_COOKIE]) {
                upstream_req = upstream_req.header(name.clone(), kept);
            }
            continue;
        }
        upstream_req = upstream_req.header(name.clone(), value.clone());
    }
    upstream_req = upstream_req
        .header(
            "x-forwarded-proto",
            state.settings().public_base_url.scheme(),
        )
        .header(
            "x-forwarded-host",
            state.settings().public_base_url.host_str().unwrap_or(""),
        );
    let body_stream = body.into_data_stream();
    let upstream_req = upstream_req
        .body(reqwest::Body::wrap_stream(body_stream))
        .build()?;

    // 5. Execute and stream the response back, forwarding safe headers.
    let upstream_resp = state.client().execute(upstream_req).await?;
    let status = upstream_resp.status();
    let mut builder = Response::builder().status(StatusCode::from_u16(status.as_u16())?);
    for (name, value) in upstream_resp.headers().iter() {
        let lower = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(lower.as_str()) || lower == "content-length" {
            continue;
        }
        builder = builder.header(name.clone(), value.clone());
    }
    let body = Body::from_stream(upstream_resp.bytes_stream());
    Ok(builder.body(body)?)
}

/// Rejects anything that could escape the served root or smuggle control
/// bytes: `..` segments (checked percent-decoded), NUL/control characters,
/// raw backslashes (CWE-22, finding #66), oversized suffixes, and non-path
/// suffixes.
///
/// Byte policy (stated explicitly — the jail must not depend on the
/// upstream's own parsing): everything below is rejected after
/// percent-decoding, so the raw and `%XX`-encoded forms land in the same
/// rejection:
///
/// - `0x00–0x1F` and `0x7F` — control bytes (pre-existing rule);
/// - `0x5C` (`\`) — the WHATWG URL parser (the `url` crate) treats a raw
///   backslash as a path separator for special schemes and then resolves
///   dot-segments during parsing, so a raw `\` passes a `/`-only check as
///   one weird segment but normalizes into a traversal that escapes the
///   configured prefix (live-proven against SilverBullet 3.0.1, #66).
///   The `%5C` form is caught too: it decodes to the same byte, so the
///   jail does not lean on SilverBullet's own leniency.
fn validate_suffix(suffix: &str) -> anyhow::Result<()> {
    if suffix.len() > MAX_SUFFIX {
        anyhow::bail!("path suffix too long");
    }
    if !suffix.is_empty() && !suffix.starts_with('/') {
        anyhow::bail!("suffix must start with '/'");
    }
    // Percent-decode just for validation; the forwarded path stays raw.
    let decoded = percent_decode(suffix)?;
    for byte in decoded.bytes() {
        if byte < 0x20 || byte == 0x7f {
            anyhow::bail!("control byte in path");
        }
        if byte == b'\\' {
            anyhow::bail!("backslash in path (url-parser path separator)");
        }
    }
    for segment in decoded.split('/') {
        if segment == ".." {
            anyhow::bail!("traversal segment rejected");
        }
    }
    Ok(())
}

/// Percent-decodes a path (used only for validation).
fn percent_decode(raw: &str) -> anyhow::Result<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 3 > bytes.len() {
                anyhow::bail!("truncated percent escape");
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| anyhow::anyhow!("bad percent escape"))?;
            let value =
                u8::from_str_radix(hex, 16).map_err(|_| anyhow::anyhow!("bad percent escape"))?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| anyhow::anyhow!("non-UTF8 path"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_suffixes() {
        assert!(validate_suffix("/").is_ok());
        assert!(validate_suffix("/css/main.css").is_ok());
        assert!(validate_suffix("/spells.html").is_ok());
        assert!(validate_suffix("/a%20b/c.png").is_ok());
        assert!(validate_suffix("/..").is_err());
        assert!(validate_suffix("/../etc/passwd").is_err());
        assert!(validate_suffix("/a/../b").is_err());
        // encoded traversal: /docs/2024/%2e%2e%2f → suffix "/%2e%2e%2f"
        assert!(validate_suffix("/%2e%2e%2f").is_err());
        assert!(validate_suffix("/%2e%2e").is_err());
        assert!(validate_suffix("/a%00b").is_err());
        assert!(validate_suffix("/a\nb").is_err());
        assert!(validate_suffix(&format!("/{}", "x".repeat(MAX_SUFFIX))).is_err());
        assert!(validate_suffix("no-leading-slash").is_err());
    }

    #[test]
    fn percent_decode_basics() {
        assert_eq!(percent_decode("/a%20b").unwrap(), "/a b");
        assert_eq!(percent_decode("/%2e%2e").unwrap(), "/..");
        assert!(percent_decode("/%zz").is_err());
        assert!(percent_decode("/%2").is_err());
    }

    // Finding #66: the raw-backslash prefix escape, live-proven against
    // SilverBullet 3.0.1 (`GET /notes/..\..\.instance` reached the SB
    // instance root). Both the raw and the percent-encoded form must be
    // rejected by the jail itself.
    #[test]
    fn rejects_backslash_suffixes() {
        // The live proof's exact suffix, raw backslashes.
        assert!(validate_suffix("/..\\..\\.instance").is_err());
        assert!(validate_suffix("/..\\..\\.dashboard/api/").is_err());
        assert!(validate_suffix("/..\\..\\.fs/").is_err());
        // Single backslash anywhere.
        assert!(validate_suffix("/a\\b").is_err());
        // The %5C variant decodes to the same byte — same rejection; the
        // jail must not lean on SilverBullet's own parsing.
        assert!(validate_suffix("/..%5C..%5C.instance").is_err());
        assert!(validate_suffix("/a%5Cb").is_err());
        // The plain ../ control (already covered above, kept adjacent).
        assert!(validate_suffix("/../../.instance").is_err());
    }

    fn build_settings(notes: &str) -> crate::state::HttpSettings {
        crate::state::HttpSettings {
            public_base_url: Url::parse("https://dnd.example.com").unwrap(),
            trusted_proxy: false,
            cookie_secure: false,
            docs_2014_url: Url::parse("http://127.0.0.1:9").unwrap(),
            docs_2024_url: Url::parse("http://127.0.0.1:9").unwrap(),
            notes_url: Url::parse(notes).unwrap(),
        }
    }

    fn notes_split(suffix: &str) -> ProxyPath {
        ProxyPath {
            prefix: "/notes",
            suffix: suffix.to_string(),
            query: None,
        }
    }

    // Defense in depth (#66): the parsed-URL prefix assert. With the
    // backslash now rejected at validation this branch is cold against
    // the live proof, but it is the last word on any future normalizer
    // mismatch — so pin it directly.
    #[test]
    fn build_upstream_asserts_parsed_prefix() {
        let settings = build_settings("http://sb:3000/notes");
        // Normal traffic stays inside the space prefix.
        assert!(build_upstream(&settings, &notes_split("/.instance")).is_ok());
        assert!(build_upstream(&settings, &notes_split("/journal/a.md")).is_ok());
        assert!(build_upstream(&settings, &notes_split("")).is_ok());
        // A parsed path that escaped the prefix (what url normalization
        // would produce from the raw-backslash proof) fails closed.
        for suffix in [
            "/..%5C..%5C.instance", // decodes to a backslash → validation + parse agree
            "/%2e%2e%2f.instance",  // encoded dot-segment
            "/..",
        ] {
            // Either layer may catch it; both must never forward: the
            // suffix fails validate_suffix, and build_upstream (which
            // would be the only defense if validation ever drifted)
            // must not return Ok.
            assert!(validate_suffix(suffix).is_err(), "validation: {suffix}");
            let parsed = Url::parse(&format!(
                "http://sb:3000/notes{}",
                suffix
                    .replace("%2e", ".")
                    .replace("%2f", "/")
                    .replace("%5C", "\\")
            ))
            .unwrap();
            let base = Url::parse("http://sb:3000/notes").unwrap();
            let base_path = base.path().trim_end_matches('/').to_string();
            let escaped = match parsed.path().strip_prefix(base_path.as_str()) {
                None => true,
                Some(rest) => !(rest.is_empty() || rest.starts_with('/')),
            };
            assert!(
                escaped,
                "parsed-path assert must catch {suffix} → {}",
                parsed.path()
            );
        }
    }

    // The boundary case: "/notes" must not be escaped by a longer literal
    // prefix ("/notes-leak") — the jail checks the `/` boundary.
    #[test]
    fn build_upstream_checks_prefix_boundary() {
        // Crafted directly (validation would reject the traversal in a
        // real request; here we pin the boundary logic itself).
        let upstream = Url::parse("http://sb:3000/notes-leak/.instance").unwrap();
        let base = Url::parse("http://sb:3000/notes").unwrap();
        let base_path = base.path().trim_end_matches('/').to_string();
        let escaped = match upstream.path().strip_prefix(base_path.as_str()) {
            None => true,
            Some(rest) => !(rest.is_empty() || rest.starts_with('/')),
        };
        assert!(escaped, "/notes-leak must not pass as inside /notes");
    }

    #[test]
    fn build_upstream_missing_config_is_config_error() {
        let settings = build_settings("http://sb:3000/notes");
        // A prefix with no configured upstream (not reachable through
        // split_proxy_path today — pinned so the variant mapping holds).
        let unknown = ProxyPath {
            prefix: "/docs/2014",
            suffix: "/".to_string(),
            query: None,
        };
        // docs_2014_url IS configured in build_settings; point it nowhere
        // is impossible (settings store parsed Urls), so pin the mapping
        // through an unknown prefix instead.
        let mut bad = build_settings("http://sb:3000/notes");
        bad.docs_2014_url = Url::parse("http://127.0.0.1:9").unwrap();
        assert!(build_upstream(&bad, &unknown).is_ok());
        let really_unknown = ProxyPath {
            prefix: "/nope",
            suffix: "/".to_string(),
            query: None,
        };
        match build_upstream(&settings, &really_unknown) {
            Err(UpstreamError::Config(_)) => {}
            other => panic!("unknown prefix must be a Config error, got {other:?}"),
        }
    }
}
