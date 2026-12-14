// The app.js standalone-page wiring pin (finding #81). Node-level test —
// no browser: stub the DOM the script touches, load app.js through the
// captured DOMContentLoaded handler, and assert:
//
//   1. on a page WITHOUT the dashboard shell (character form, import,
//      admin, encounter) the handler does NOT throw — pre-fix it threw
//      at `$("toggle-docs").addEventListener` inside wire(), silently
//      killing everything below it on those pages (the #58 standard-
//      array dropdowns and the offline queue included);
//   2. the standalone path still binds the offline-queue hooks on
//      document.body (the offline wiring is exactly what the crash
//      used to kill) and exposes the helpers other scripts call
//      (dndRuleset/dndField/dndChatGeom/dndSetPanel);
//   3. on a page WITH the dashboard shell, wire() binds the panel
//      toggles without throwing (toggle-docs gets its click listener).
//
// The remaining gaps the review recorded (docked-chat feel, the picker
// hint path, update.sh's wait, migration failure injection) stay
// owner-eyeball / live-run items per the verdict — this harness does
// not attempt a browser.
//
// Run: node crates/dnd-companion-http/tests/app-shell.test.mjs
// (wired into CI's test job next to sw-shell.test.mjs; node >= 19.)

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const HERE = dirname(fileURLToPath(import.meta.url));
const APP_JS = join(HERE, "..", "static", "app.js");
const source = readFileSync(APP_JS, "utf8");

let passed = 0;
function check(name, ok) {
    if (!ok) fail(name);
    console.log("  PASS: " + name);
    passed += 1;
}
function fail(name) {
    console.error("  FAIL: " + name);
    console.error(`\napp-shell.test.mjs: FAILED (${passed} checks passed before the failure)`);
    process.exit(1);
}

// --- The DOM stub -----------------------------------------------------------

function stubElement(id) {
    return {
        id: id || "anon",
        listeners: {},
        hidden: false,
        value: "",
        scrollTop: 0,
        scrollHeight: 0,
        tagName: "DIV",
        style: {},
        dataset: {},
        addEventListener(name, fn) {
            (this.listeners[name] = this.listeners[name] || []).push(fn);
        },
        removeEventListener() {},
        dispatchEvent() {},
        setAttribute() {},
        getAttribute() { return null; },
        classList: {
            toggle() {},
            add() {},
            remove() {},
            contains() { return false; },
        },
        focus() {},
        getBoundingClientRect() {
            return { width: 400, height: 300, left: 0, top: 0, right: 400, bottom: 300 };
        },
        append() {},
        appendChild() {},
        replaceChildren() {},
        contains() { return false; },
        closest() { return null; },
        querySelector() { return null; },
        querySelectorAll() { return []; },
        setPointerCapture() {},
        releasePointerCapture() {},
        reportValidity() {},
        setCustomValidity() {},
    };
}

function makeEnv({ shell }) {
    const domHandlers = {};
    const elements = new Map();
    const get = (id) => {
        if (!elements.has(id)) elements.set(id, stubElement(id));
        return elements.get(id);
    };
    const document = {
        addEventListener(name, fn) {
            domHandlers[name] = fn;
        },
        // Shell pages: every id resolves to a stub element. Standalone
        // pages: the dashboard shell ids do not exist (null), exactly
        // like the real character/import/admin/encounter pages.
        getElementById(id) {
            return shell ? get(id) : null;
        },
        querySelector() { return null; },
        querySelectorAll() { return []; },
        createElement() { return stubElement(); },
        body: null, // assigned below so it counts its listeners
    };
    document.body = stubElement("body");
    document.body.dataset = {};

    const window = {
        listeners: {},
        addEventListener(name, fn) {
            (this.listeners[name] = this.listeners[name] || []).push(fn);
        },
        dndRuleset: undefined, // set by app.js
    };
    const localStorage = {
        store: new Map(),
        getItem(k) { return this.store.has(k) ? this.store.get(k) : null; },
        setItem(k, v) { this.store.set(k, String(v)); },
    };
    const navigator = { onLine: false };

    const load = new Function(
        "window", "document", "localStorage", "navigator",
        `"use strict";\n${source}`
    );
    load(window, document, localStorage, navigator);
    return { domHandlers, elements, window, localStorage, document };
}

async function fireDomContentLoaded(env) {
    if (!env.domHandlers.DOMContentLoaded) fail("app.js registered no DOMContentLoaded handler");
    await env.domHandlers.DOMContentLoaded();
}

// --- 1. Standalone page: the wiring must not throw --------------------------

let standalone;
try {
    standalone = makeEnv({ shell: false });
    await fireDomContentLoaded(standalone);
    check("standalone page: DOMContentLoaded wiring does not throw", true);
} catch (err) {
    console.error("  threw: " + (err && err.message));
    check("standalone page: DOMContentLoaded wiring does not throw", false);
}

// --- 2. The standalone path binds what those pages need ---------------------

const bodyListeners = Object.keys(standalone.document.body.listeners);
const windowListeners = Object.keys(standalone.window.listeners);
check(
    "standalone page: the offline hooks are bound (online/offline on window; notesUpdated/htmx:beforeRequest/sheetChanged on body)",
    ["online", "offline"].every((n) => windowListeners.includes(n)) &&
    ["notesUpdated", "htmx:beforeRequest", "sheetChanged"].every((n) => bodyListeners.includes(n)),
);
check(
    "standalone page: the cross-script helpers are exposed (dndRuleset, dndField, dndChatGeom, dndSetPanel)",
    typeof standalone.window.dndRuleset === "function" &&
    typeof standalone.window.dndField === "function" &&
    typeof standalone.window.dndChatGeom === "function" &&
    typeof standalone.window.dndSetPanel === "function",
);
check(
    "dndRuleset defaults to 2024 with no ruleset input present",
    standalone.window.dndRuleset() === "2024",
);

// --- 3. Dashboard shell: wire() binds the panel toggles ----------------------

let dash;
try {
    dash = makeEnv({ shell: true });
    await fireDomContentLoaded(dash);
    check("dashboard shell: DOMContentLoaded wiring does not throw", true);
} catch (err) {
    console.error("  threw: " + (err && err.message));
    check("dashboard shell: DOMContentLoaded wiring does not throw", false);
}
const toggleDocs = dash.elements.get("toggle-docs");
check(
    "dashboard shell: the docs panel toggle is wired",
    toggleDocs && (toggleDocs.listeners.click || []).length > 0,
);

console.log(`\napp-shell.test.mjs: ${passed} checks passed`);
