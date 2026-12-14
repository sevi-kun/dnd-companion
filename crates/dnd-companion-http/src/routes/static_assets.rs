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
        path: "chat.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../static/chat.js"),
    },
    Asset {
        path: "picker.js",
        mime: "text/javascript; charset=utf-8",
        body: include_bytes!("../../static/picker.js"),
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
    Asset {
        path: "offline.html",
        mime: "text/html; charset=utf-8",
        body: include_bytes!("../../static/offline.html"),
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Files in `static/` that are intentionally NOT in `ASSETS`, with the
    /// route that serves them instead. Keep this list explicit: a new file
    /// that is neither in `ASSETS` nor here fails the test below (#64).
    const EXCLUDED_FROM_ASSETS: &[(&str, &str)] = &[
        // Served at the origin root so its scope covers the app shell.
        ("sw.js", "GET /sw.js (static_assets::service_worker)"),
    ];

    /// Root routes outside `/static/` that a precache entry may reference.
    const ROOT_ROUTES: &[&str] = &["/sw.js", "/favicon.ico"];

    /// Pin #64 direction 1: every file in `static/` is either served via
    /// `ASSETS` (as `/static/<name>`) or explicitly excluded with a reason.
    #[test]
    fn every_static_file_is_served_or_excluded_with_reason() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/static");
        let mut files: Vec<String> = std::fs::read_dir(dir)
            .expect("static dir readable")
            .map(|e| {
                e.expect("dir entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        files.sort();
        assert!(!files.is_empty(), "static dir must not be empty");
        for f in &files {
            let in_assets = ASSETS.iter().any(|a| a.path == f.as_str());
            let excluded = EXCLUDED_FROM_ASSETS.iter().find(|(name, _)| name == f);
            assert!(
                in_assets || excluded.is_some(),
                "static/{f} is neither in ASSETS nor excluded with a reason \
                 (ASSETS paths: {:?})",
                ASSETS.iter().map(|a| a.path).collect::<Vec<_>>()
            );
        }
    }

    /// Pin #64 direction 2: every entry in `sw.js`'s PRECACHE list is
    /// servable — `/static/<p>` must exist in `ASSETS`, anything else must
    /// be a known root route. Reads sw.js from disk so the list cannot drift.
    #[test]
    fn every_precache_entry_is_servable() {
        let sw = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/static/sw.js"))
            .expect("sw.js readable");
        let start = sw.find("const PRECACHE = [").expect("PRECACHE list");
        let end = sw[start..].find("];").expect("PRECACHE end") + start;
        let list = &sw[start..end];
        let entries: Vec<&str> = list
            .split('"')
            .enumerate()
            .filter(|(i, _)| i % 2 == 1)
            .map(|(_, s)| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        assert!(!entries.is_empty(), "PRECACHE must not be empty");
        for entry in entries {
            if let Some(suffix) = entry.strip_prefix("/static/") {
                assert!(
                    ASSETS.iter().any(|a| a.path == suffix),
                    "sw.js precaches {entry} but ASSETS has no {suffix:?} — \
                     the service worker would cache.addAll a 404 (#64)"
                );
            } else {
                assert!(
                    ROOT_ROUTES.contains(&entry),
                    "sw.js precaches {entry} which is not /static/* nor a root route"
                );
            }
        }
    }

    /// Pin the route itself: `GET /static/chat.js` must be 200 with a JS
    /// mime (#64 — the chat panel's script tag 404'd before).
    #[tokio::test]
    async fn chat_js_is_served() {
        let resp = asset(Path("chat.js".to_string())).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let mime = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        assert!(mime.starts_with("text/javascript"), "mime: {mime}");
    }
}
