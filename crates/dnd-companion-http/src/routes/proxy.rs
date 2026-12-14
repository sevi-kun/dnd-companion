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
        // Never forward the CSRF header or upstream auth the browser may hold.
        "x-csrf-token",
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
    match proxy_inner(state, req, split).await {
        Ok(response) => response,
        Err(err) => {
            tracing::error!(%err, "reverse proxy request failed");
            // A friendly state instead of a raw 502 inside the iframe
            // (issue #63): the docs/notes panels show what to do when the
            // proxied backend is down.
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
    }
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

async fn proxy_inner(state: AppState, req: Request, split: ProxyPath) -> anyhow::Result<Response> {
    let (parts, body) = req.into_parts();
    let ProxyPath {
        prefix,
        suffix,
        query,
    } = split;

    // Build the upstream URL from configuration only (CWE-918).
    let base = state
        .settings()
        .upstream_for(prefix)
        .ok_or_else(|| anyhow::anyhow!("no upstream configured for {prefix}"))?;
    let mut upstream = format!("{}{}", base.as_str().trim_end_matches('/'), suffix);
    if let Some(query) = query {
        upstream.push('?');
        upstream.push_str(&query);
    }
    let upstream: Url = Url::parse(&upstream)?;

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
/// oversized suffixes, and non-path suffixes.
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
}
