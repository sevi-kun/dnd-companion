//! Vendored static assets, embedded into the binary at compile time.
//! No filesystem serving and no CDN (spec §2): a fixed table of
//! `(path, mime, bytes)` — a request can only ever match one of these exact
//! entries, so path traversal is impossible by construction (CWE-22).
//! The service worker is served at the origin root so its scope covers the
//! app shell (ADR-005).

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// One embedded asset. `path` is the request suffix after `/static/`.
struct Asset {
    path: &'static str,
    mime: &'static str,
    body: &'static [u8],
}

static ASSETS: &[Asset] = &[
    Asset {
        path: "style.css",
        mime: "text/css; charset=utf-8",
        body: include_bytes!("../../static/style.css"),
    },
    Asset {
        path: "app.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../static/app.js"),
    },
    Asset {
        path: "htmx.min.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../static/htmx.min.js"),
    },
    Asset {
        path: "LICENSE-htmx.txt",
        mime: "text/plain; charset=utf-8",
        body: include_bytes!("../../static/LICENSE-htmx.txt"),
    },
    Asset {
        path: "favicon.svg",
        mime: "image/svg+xml",
        body: include_bytes!("../../static/favicon.svg"),
    },
];

/// `GET /favicon.ico`: the M1-deferred favicon route. Modern browsers accept
/// SVG content at this path; the same bytes are also linked explicitly as
/// `/static/favicon.svg` in the templates.
pub async fn favicon() -> Response {
    serve("image/svg+xml", include_bytes!("../../static/favicon.svg"))
}

/// The service worker, served at `/sw.js` (root scope).
pub async fn service_worker() -> Response {
    serve(
        "text/javascript; charset=utf-8",
        include_bytes!("../../static/sw.js"),
    )
}

/// `GET /static/{path}`.
pub async fn asset(Path(path): Path<String>) -> Response {
    let Some(asset) = ASSETS.iter().find(|a| a.path == path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve(asset.mime, asset.body)
}

fn serve(mime: &'static str, body: &'static [u8]) -> Response {
    let mut headers = HeaderMap::new();
    // The service worker caches assets; `no-cache` lets the browser confirm
    // freshness per load while offline reads come from the SW cache.
    // Both values are valid header values, so `from_static` cannot fail.
    headers.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static(mime));
    (StatusCode::OK, headers, body).into_response()
}
