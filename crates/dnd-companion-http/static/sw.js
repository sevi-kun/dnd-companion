// dnd-companion service worker — M1 skeleton (ADR-005 foundation).
// Precaches the app shell with a versioned cache; grows in M2/M5 (offline
// sheet snapshot + edit queue). Never caches the proxied docs/notes panels:
// those belong to their own services (and SilverBullet ships its own worker
// scoped to /notes/).
"use strict";

const CACHE = "dnd-shell-v1";
const PRECACHE = [
    "/",
    "/login",
    "/static/style.css",
    "/static/app.js",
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
    // Never intercept the proxied neighbors or the app's own data routes.
    if (url.pathname.startsWith("/docs/") || url.pathname.startsWith("/notes/")) return;
    if (url.pathname.startsWith("/healthz")) return;

    if (url.pathname.startsWith("/static/")) {
        // Static assets: cache-first, refresh in the background.
        event.respondWith(cacheFirst(request));
    } else {
        // Documents (/, /login): network-first with offline fallback so
        // sign-in state changes are always fresh.
        event.respondWith(networkFirst(request));
    }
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

async function networkFirst(request) {
    const cache = await caches.open(CACHE);
    try {
        const response = await fetch(request);
        if (response && response.ok) cache.put(request, response.clone());
        return response;
    } catch (_error) {
        const cached = await cache.match(request);
        if (cached) return cached;
        return new Response(
            "Offline and this page is not cached yet — reconnect and reload.",
            { status: 503, headers: { "Content-Type": "text/plain; charset=utf-8" } }
        );
    }
}
