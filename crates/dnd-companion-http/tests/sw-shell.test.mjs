// The SW session-aware shell-scheme pin (finding #72). Node-level test —
// no browser: stub `self`, `caches`, `fetch`, and `Date`, load sw.js, and
// drive its captured event handlers. Pinned:
//
//   1. a stored shell response carries no `set-cookie` header;
//   2. offline with a different session cookie returns no shell — the
//      offline.html fallback is served instead (cross-session
//      invisibility), while the SAME session still gets its own shell;
//   3. pruneShells keeps at most MAX_SHELLS newest (x-dnd-stored-at);
//   4. non-GET requests are never passed to respondWith;
//   5. /notes/, /docs/, /login, /healthz navigations are never
//      intercepted.
//
// Browser-level eyeballs (DevTools offline etc.) stay on the owner
// checklist; this is the CI-visible regression pin. The #64
// ASSETS/PRECACHE pinning tests (Rust) remain the source-of-truth for
// the asset table — this harness does not shadow them.
//
// Run: node crates/dnd-companion-http/tests/sw-shell.test.mjs
// (wired into CI's test job; run locally with any node ≥ 19 — the
// harness needs the global webcrypto).

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const SW_PATH = join(HERE, "..", "static", "sw.js");
const source = readFileSync(SW_PATH, "utf8");

// --- Parse the scheme constants out of the source (a change there must
// --- be visible here, not silently papered over).
const CACHE_NAME = /^const CACHE = "([^"]+)";$/m.exec(source)[1];
const SHELL_CACHE_NAME = /^const SHELL_CACHE = "([^"]+)";$/m.exec(source)[1];
const MAX_SHELLS = Number(/^const MAX_SHELLS = (\d+);$/m.exec(source)[1]);
const SESSION_COOKIE = /^const SESSION_COOKIE = "([^"]+)";$/m.exec(source)[1];
if (!CACHE_NAME || !SHELL_CACHE_NAME || !MAX_SHELLS || SESSION_COOKIE !== "dnd_session") {
    fail("could not parse the shell-scheme constants out of sw.js");
}

// --- The controllable clock (storeShell stamps x-dnd-stored-at with
// --- Date.now(); the harness advances it between stores so pruning is
// --- deterministic).
let now = 1_000_000;
class FakeDate {
    static now() {
        return now;
    }
    constructor(value) {
        this.value = value === undefined ? now : value;
    }
}

// --- The in-memory Cache API stub.
class FakeCache {
    constructor() {
        this.entries = new Map();
    }
    async put(key, response) {
        this.entries.set(String(key), response);
    }
    async match(key) {
        return this.entries.get(String(key)) ?? null;
    }
    async delete(key) {
        return this.entries.delete(String(key));
    }
    async keys() {
        return [...this.entries.keys()];
    }
}
const cachesByName = new Map();
const fakeCaches = {
    async open(name) {
        let cache = cachesByName.get(name);
        if (!cache) {
            cache = new FakeCache();
            cachesByName.set(name, cache);
        }
        return cache;
    },
    async match(request) {
        const url = typeof request === "string" ? request : request.url;
        for (const cache of cachesByName.values()) {
            const hit = cache.entries.get(url);
            if (hit) return hit;
            // Absolute URLs are also looked up by pathname.
            if (url.startsWith("http")) {
                const byPath = cache.entries.get(new URL(url).pathname);
                if (byPath) return byPath;
            }
        }
        return null;
    },
};

// --- The scriptable fetch (online vs offline).
let fetchBehavior = null; // (request) => Promise<Response-ish>
const fakeFetch = (request) => {
    if (!fetchBehavior) throw new Error("fetchBehavior not set");
    return fetchBehavior(request);
};

// --- The self/scope stub: captures the event handlers.
const handlers = {};
const fakeSelf = {
    location: new URL("http://app.test/"),
    skipWaiting: () => {},
    clients: { claim: () => {} },
    addEventListener: (name, handler) => {
        handlers[name] = handler;
    },
};

// --- Load sw.js with the stubs in scope. crypto.subtle, TextEncoder,
// --- URL, Response, Headers are node globals.
const loadWorker = new Function("self", "caches", "fetch", "Date", `"use strict";\n${source}`);
loadWorker(fakeSelf, fakeCaches, fakeFetch, FakeDate);
if (!handlers.fetch) fail("sw.js registered no fetch handler");

// --- Event/request helpers.
function makeRequest(path, { method = "GET", mode = "navigate", cookie = null } = {}) {
    const headers = new Map();
    if (cookie) headers.set("cookie", `${SESSION_COOKIE}=${cookie}`);
    return {
        method,
        mode,
        url: `http://app.test${path}`,
        headers: { get: (name) => headers.get(String(name).toLowerCase()) ?? null },
    };
}
async function fireFetch(request) {
    let captured = undefined;
    let responded = false;
    const event = {
        request,
        respondWith: (promise) => {
            responded = true;
            captured = promise;
        },
    };
    await handlers.fetch(event);
    return { responded, response: captured === undefined ? undefined : await captured };
}

// A source response stub with a set-cookie header that MUST NOT survive
// into the stored copy (fetch-spec Headers hide set-cookie from entries()
// in browsers and undici alike — the harness carries it explicitly so
// the strip is observable).
function sourceResponse(body, { setCookie = true } = {}) {
    const headerPairs = [["content-type", "text/html; charset=utf-8"]];
    if (setCookie) headerPairs.push(["set-cookie", "stolen=1; Path=/"]);
    return {
        ok: true,
        status: 200,
        clone() {
            return sourceResponse(body, { setCookie });
        },
        text: async () => body,
        headers: { entries: () => headerPairs },
    };
}

const shellCache = await fakeCaches.open(SHELL_CACHE_NAME);
const staticCache = await fakeCaches.open(CACHE_NAME);
const offlineStub = { url: "/static/offline.html", body: "offline fallback" };
staticCache.entries.set("/static/offline.html", offlineStub);

let passed = 0;
function ok(label) {
    passed += 1;
    console.log(`  PASS: ${label}`);
}
function fail(label) {
    console.error(`  FAIL: ${label}`);
    process.exit(1);
}
function expect(cond, label) {
    if (cond) ok(label);
    else fail(label);
}

// --- Pin 1: a stored shell carries no set-cookie header.
{
    fetchBehavior = async () => sourceResponse("<html>shell A</html>");
    const { responded } = await fireFetch(makeRequest("/", { cookie: "cookie-A" }));
    expect(responded, "navigation to / is intercepted (online)");
    const key = await shellKeyFor("cookie-A");
    const stored = await shellCache.match(key);
    if (!stored) fail("stored shell missing for the session");
    const names = [...stored.headers.keys()].map((n) => n.toLowerCase());
    expect(!names.includes("set-cookie"), "stored shell has no set-cookie header");
    expect(stored.headers.get("x-dnd-stored-at") === String(now), "stored shell carries the stored-at marker");
}

// --- Pin 2: cross-session invisibility + the same-session positive control.
{
    // Offline for a DIFFERENT session: no shell for it → offline fallback.
    fetchBehavior = async () => {
        throw new Error("offline");
    };
    const other = await fireFetch(makeRequest("/", { cookie: "cookie-B" }));
    expect(other.responded, "offline navigation still handled");
    if (other.response !== offlineStub) {
        fail(`offline with a different cookie must serve offline.html, got ${String(other.response?.url ?? other.response)}`);
    }
    ok("offline with a different session cookie serves the offline fallback, not another session's shell");

    // Offline for the SAME session: its own cached shell.
    const same = await fireFetch(makeRequest("/", { cookie: "cookie-A" }));
    const key = await shellKeyFor("cookie-A");
    const own = await shellCache.match(key);
    expect(same.responded && same.response === own, "offline with the same cookie serves this session's own shell");
}

// --- Pin 3: pruneShells keeps <= MAX_SHELLS newest by stored-at.
{
    fetchBehavior = async () => sourceResponse("<html>shell</html>");
    const storedBefore = shellCache.entries.size;
    for (let i = 0; i < MAX_SHELLS + 3; i += 1) {
        now += 10_000; // distinct stored-at values
        await fireFetch(makeRequest("/", { cookie: `prune-${i}` }));
    }
    const keys = await shellCache.keys();
    expect(keys.length <= MAX_SHELLS, `shell cache pruned to <= ${MAX_SHELLS} (have ${keys.length})`);
    expect(keys.length >= Math.min(storedBefore, MAX_SHELLS), "pruning keeps the newest shells, not none");
    // The oldest (first-stored) cookie shells must be gone.
    const oldest = await shellKeyFor("prune-0");
    expect(!shellCache.entries.has(oldest), "the oldest shell was pruned");
    const newest = await shellKeyFor(`prune-${MAX_SHELLS + 2}`);
    expect(shellCache.entries.has(newest), "the newest shell survives");
}

// --- Pin 4: non-GET requests are never passed to respondWith.
{
    fetchBehavior = async () => sourceResponse("x");
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
        const { responded } = await fireFetch(makeRequest("/", { method, cookie: "cookie-A" }));
        expect(!responded, `${method} / is never intercepted`);
        const { responded: r2 } = await fireFetch(makeRequest("/characters/1", { method }));
        expect(!r2, `${method} app route is never intercepted`);
    }
}

// --- Pin 5: /notes/, /docs/, /login, /healthz navigations are never intercepted.
{
    fetchBehavior = async () => sourceResponse("x");
    for (const path of ["/notes/x.md", "/docs/2014/", "/docs/2024/", "/login", "/healthz", "/sw.js"]) {
        const { responded } = await fireFetch(makeRequest(path));
        expect(!responded, `navigation to ${path} is never intercepted`);
    }
}

// The shell key sw.js computes for a cookie value (same algorithm,
// independent implementation: SHA-256 hex of the cookie value).
async function shellKeyFor(cookie) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(cookie));
    return "shell:" + [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

console.log(`\nsw-shell.test.mjs: ${passed} checks passed`);
