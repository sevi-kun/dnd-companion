// dnd-companion service worker — M1 skeleton (ADR-005 foundation).
// Caches the versioned static assets only. HTML documents are deliberately
// NOT cached in M1: the dashboard embeds the session's CSRF token, and the
// service-worker cache is shared per origin — caching session-bound pages
// would leak them across users on a shared device. The M5 offline pass
// designs session-aware shell caching (spec §7.1 acceptance) on top of this
// foundation. The proxied docs/notes panels are never intercepted (they are
// neighbors' traffic; SilverBullet ships its own worker scoped to /notes/).
"use strict";

const CACHE = "dnd-static-v3";
const PRECACHE = [
    "/static/style.css",
    "/static/app.js",
    "/static/chat.js",
    "/static/htmx.min.js",
];

self.addEventListener("install", (event) => {
    event.waitUntil((async () => {
        const cache = await caches.open(CACHE);
        await cache.addAll(PRECACHE).catch(() => {
            // Partial network failure: keep what succeeded; the next
            // activation completes the precache.
        });
        await self.skipWaiting();
    })());
});

self.addEventListener("activate", (event) => {
    event.waitUntil((async () => {
        const names = await caches.keys();
        for (const name of names) {
            if (name !== CACHE) await caches.delete(name);
        }
        await self.clients.claim();
    })());
});

self.addEventListener("fetch", (event) => {
    const request = event.request;
    if (request.method !== "GET") return;
    const url = new URL(request.url);
    if (url.origin !== self.location.origin) return;
    // Never intercept the proxied neighbors, the health endpoint, or
    // session-bound documents (see the header comment).
    if (url.pathname.startsWith("/docs/") || url.pathname.startsWith("/notes/")) return;
    if (url.pathname.startsWith("/healthz") || url.pathname === "/" || url.pathname === "/login") return;

    if (url.pathname.startsWith("/static/")) {
        // Static assets: cache-first, refresh in the background.
        event.respondWith(cacheFirst(request));
    }
    // Everything else: plain network (the SW does not stand in the way).
});

async function cacheFirst(request) {
    const cached = await caches.match(request);
    if (cached) {
        // Refresh in the background for the next load.
        const cache = await caches.open(CACHE);
        fetch(request).then((response) => {
            if (response && response.ok) cache.put(request, response.clone());
        }).catch(() => {});
        return cached;
    }
    const response = await fetch(request);
    if (response && response.ok) {
        const cache = await caches.open(CACHE);
        cache.put(request, response.clone());
    }
    return response;
}
