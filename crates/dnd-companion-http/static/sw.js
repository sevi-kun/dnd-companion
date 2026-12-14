// dnd-companion service worker — M5 offline-browser pass (spec §7.1, ADR-005).
//
// Two caching layers:
//
// 1. Static assets (vendored, versioned): cache-first with background
//    refresh, exactly as in M1 (cache "dnd-static-v5").
//
// 2. The app shell (the dashboard at "/") — SESSION-AWARE: the dashboard
//    HTML embeds the session's CSRF token and per-user data, and the SW
//    cache is shared per origin, so a plain cache would leak user A's
//    shell to user B on a shared device. The M5 scheme:
//    - while online, navigations to "/" are network-first (fresh HTML) and
//      the successful response is stored under a key derived from the
//      SHA-256 of the session cookie value of THAT request;
//    - while offline, the request still carries its cookies, so the SW
//      looks up the shell cached for THIS session's cookie — another
//      session's shell is invisible (key mismatch), and no session means
//      no cached shell at all → the offline fallback page;
//    - stored copies are rebuilt WITHOUT Set-Cookie headers (no cookie
//      resurrection) and pruned to the newest few (a "stored-at" marker).
//
// The proxied docs/notes panels are never intercepted (neighbors' traffic;
// SilverBullet ships its own worker scoped to /notes/). The offline edit
// queue and sheet snapshot live in IndexedDB (app.js), not here.
"use strict";

const CACHE = "dnd-static-v5";
const SHELL_CACHE = "dnd-shell-v1";
const PRECACHE = [
    "/static/style.css",
    "/static/app.js",
    "/static/chat.js",
    "/static/picker.js",
    "/static/htmx.min.js",
    "/static/offline.html",
];
// How many session shells to keep (newest first; one per session).
const MAX_SHELLS = 8;
// The app's session cookie (middleware.rs SESSION_COOKIE).
const SESSION_COOKIE = "dnd_session";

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
            if (name !== CACHE && name !== SHELL_CACHE) await caches.delete(name);
        }
        await pruneShells();
        await self.clients.claim();
    })());
});

self.addEventListener("fetch", (event) => {
    const request = event.request;
    if (request.method !== "GET") return;
    const url = new URL(request.url);
    if (url.origin !== self.location.origin) return;
    // Never intercept the proxied neighbors, the health endpoint, or the
    // login page (it carries its own CSRF cookie token).
    if (url.pathname.startsWith("/docs/") || url.pathname.startsWith("/notes/")) return;
    if (url.pathname.startsWith("/healthz") || url.pathname === "/login") return;

    if (request.mode === "navigate" && url.pathname === "/") {
        // The app shell: session-aware network-first with offline fallback.
        event.respondWith(shellOrOffline(request));
        return;
    }
    if (request.mode === "navigate" && url.pathname === "/sw.js") return;

    if (url.pathname.startsWith("/static/")) {
        // Static assets: cache-first, refresh in the background.
        event.respondWith(cacheFirst(request));
    }
    // Everything else: plain network (the SW does not stand in the way).
});

// --- Static assets -----------------------------------------------------------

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

// --- Session-aware app shell ---------------------------------------------------

// The shell key for a request: SHA-256 of the session cookie value. The
// cookie is read from the intercepted navigation request only (never
// stored anywhere, never logged); the hash keeps the raw token out of
// cache keys visible in DevTools.
async function shellKey(request) {
    const cookies = request.headers.get("cookie") || "";
    let value = "";
    for (const part of cookies.split(";")) {
        const idx = part.indexOf("=");
        if (idx > 0 && part.slice(0, idx).trim() === SESSION_COOKIE) {
            value = part.slice(idx + 1).trim();
        }
    }
    if (!value) return null;
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return "shell:" + Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Network-first while online; on failure serve THIS session's cached
// shell, else the offline fallback page.
async function shellOrOffline(request) {
    const key = await shellKey(request);
    try {
        const response = await fetch(request);
        if (response && response.ok && key) {
            await storeShell(key, response.clone());
        }
        return response;
    } catch (_err) {
        if (key) {
            const shell = await caches.open(SHELL_CACHE).then((cache) => cache.match(key));
            if (shell) return shell;
        }
        const fallback = await caches.match("/static/offline.html");
        return fallback || Response.error();
    }
}

// Stores a shell copy: rebuilt without Set-Cookie headers (a cached
// response must never resurrect an old session cookie) and tagged with
// a stored-at marker for pruning.
async function storeShell(key, response) {
    const body = await response.text();
    const headers = new Headers();
    for (const [name, value] of response.headers.entries()) {
        if (name.toLowerCase() !== "set-cookie") headers.set(name, value);
    }
    headers.set("x-dnd-stored-at", String(Date.now()));
    headers.set("content-type", "text/html; charset=utf-8");
    const stored = new Response(body, { status: 200, headers });
    const cache = await caches.open(SHELL_CACHE);
    await cache.put(key, stored);
    await pruneShells();
}

// Keeps at most MAX_SHELLS entries, dropping the oldest first (the
// stored-at marker lives in each entry's headers).
async function pruneShells() {
    const cache = await caches.open(SHELL_CACHE);
    const keys = await cache.keys();
    if (keys.length <= MAX_SHELLS) return;
    const entries = [];
    for (const key of keys) {
        const hit = await cache.match(key);
        const at = hit ? Number(hit.headers.get("x-dnd-stored-at") || "0") : 0;
        entries.push({ key, at });
    }
    entries.sort((a, b) => a.at - b.at);
    for (const entry of entries.slice(0, Math.max(0, entries.length - MAX_SHELLS))) {
        await cache.delete(entry.key);
    }
}
