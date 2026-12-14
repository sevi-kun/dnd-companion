// dnd-companion — dashboard shell behavior.
// Vanilla JS only (spec §2: no SPA framework, no build toolchain).
// Responsibilities:
//   - docs / notes / chat panel toggles, keyboard shortcuts
//   - panel state + sizes persisted in localStorage (spec §4.1)
//   - docs edition toggle (2014/2024) with per-edition last-URL restore;
//     defaults to the active character's ruleset (spec §4.3) unless the
//     user has manually pinned an edition
//   - docs quick-search (M3): FTS5 search over the rules index; jumps the
//     docs iframe to the true 5e.tools hash deep link (name_source form)
//   - service-worker registration (ADR-005)
//   - M2 offline foundation (ADR-005): the last-loaded sheet snapshot and the
//     field-level edit queue live in IndexedDB; queued edits sync against the
//     sheet revision on reconnect.
//   - M5 offline pass (spec §7.1): explicit offline states for the
//     server-dependent panels (docs + notes overlays), a queued-edits
//     counter in the offline badge, an online flush on load, and a
//     notes-panel refresh when an approved note write lands.
"use strict";

(function () {
    const LS_KEY = "dnd-panel-state-v1";

    const state = {
        docs: { open: false, edition: "2024", editionPinned: false, width: null, side: "right", url: {} },
        notes: { open: false, width: null, side: "right", url: null },
        // #61: `docked` renders the chat as a third side panel (sharing
        // the #62 side/width machinery); the floating overlay stays the
        // default (spec §4.1). The choice persists like the rest.
        chat: { open: false, docked: false, x: null, y: null, w: null, h: null, width: null, side: "right" },
    };

    function loadState() {
        try {
            const raw = localStorage.getItem(LS_KEY);
            if (raw) {
                const saved = JSON.parse(raw);
                if (saved && typeof saved === "object") {
                    // Shallow-merge per panel so new fields keep defaults.
                    for (const key of ["docs", "notes", "chat"]) {
                        if (saved[key] && typeof saved[key] === "object") {
                            state[key] = Object.assign(state[key], saved[key]);
                        }
                    }
                }
            }
        } catch (_e) {
            // Corrupt or unavailable storage: fall back to defaults.
        }
    }

    function saveState() {
        try {
            localStorage.setItem(LS_KEY, JSON.stringify(state));
        } catch (_e) {
            // Storage full or blocked: persistence is best-effort.
        }
    }

    const $ = (id) => document.getElementById(id);

    // --- Panels -----------------------------------------------------------

    function applyPanelState() {
        setPanel("docs", state.docs.open);
        setPanel("notes", state.notes.open);
        setPanel("chat", state.chat.open);
        setEdition(currentEdition(), false);
        applySide("docs", state.docs.side);
        applySide("notes", state.notes.side);
        if (state.docs.width) applyWidth("docs-panel", state.docs.width);
        if (state.notes.width) applyWidth("notes-panel", state.notes.width);
        applyDocked();
    }

    // --- Docked chat mode (#61) -------------------------------------------
    //
    // A toggle renders the chat as a third side panel sharing the #62
    // panel machinery (side setting, width, edge drag-resize); the
    // floating overlay stays the DEFAULT. Layout change only — the same
    // routes, SSE stream, and chat.js logic serve both. Delegated events
    // wire the buttons because the chat header HTML loads dynamically.

    function applyDocked() {
        const panel = $("chat-panel");
        if (!panel) return;
        const docked = state.chat.docked === true;
        panel.classList.toggle("docked", docked);
        if (docked) {
            applySide("chat", state.chat.side);
            if (state.chat.width) applyWidth("chat-panel", state.chat.width);
        } else {
            applyChatGeom();
        }
        saveState();
    }

    function toggleDocked() {
        state.chat.docked = !state.chat.docked;
        applyDocked();
    }

    // Per-panel left/right side (issue #62), persisted like the other
    // panel state. Panels on the same side stack side-by-side (docs keeps
    // the outer edge via DOM order).
    function applySide(name, side) {
        state[name].side = side === "left" ? "left" : "right";
        const panel = $(name + "-panel");
        if (!panel) return;
        panel.classList.toggle("pinned-left", state[name].side === "left");
        panel.classList.toggle("pinned-right", state[name].side === "right");
        saveState();
    }

    function toggleSide(name) {
        applySide(name, state[name].side === "right" ? "left" : "right");
    }

    // Floating chat window geometry (M4): persisted in the same
    // localStorage state; applied to the fixed-position panel.
    function applyChatGeom() {
        const panel = $("chat-panel");
        if (!panel) return;
        if (state.chat.w) panel.style.width = state.chat.w + "px";
        if (state.chat.h) panel.style.height = state.chat.h + "px";
        if (state.chat.x !== null && state.chat.y !== null) {
            panel.style.left = state.chat.x + "px";
            panel.style.top = state.chat.y + "px";
            panel.style.right = "auto";
            panel.style.bottom = "auto";
        }
    }

    // Called by chat.js on drag/resize; merges + saves + applies.
    window.dndChatGeom = function (patch) {
        Object.assign(state.chat, patch);
        if (patch.w === undefined && patch.h === undefined) state.chat.width = null;
        applyChatGeom();
        saveState();
    };

    // Called by chat.js to close the panel from its own header button.
    window.dndSetPanel = function (name, open) { setPanel(name, open); };

    // The docs edition: the user's pinned choice wins; otherwise the active
    // character's ruleset (body[data-docs-edition], updated on sheetChanged).
    function currentEdition() {
        if (state.docs.editionPinned) return state.docs.edition;
        const fromChar = document.body.dataset.docsEdition;
        if (fromChar === "2014" || fromChar === "2024") return fromChar;
        return state.docs.edition;
    }

    function setPanel(name, open) {
        state[name].open = open;
        const panel = $(name + "-panel");
        const toggle = $("toggle-" + name);
        if (panel) panel.hidden = !open;
        if (toggle) toggle.setAttribute("aria-pressed", String(open));
        document.body.classList.toggle(name + "-open", open);
        const layout = $("layout");
        if (layout) {
            layout.classList.toggle(name + "-open", open);
        }
        if (open && name === "docs") {
            $("docs-frame").src = docsUrl();
        }
        if (open && name === "notes") {
            $("notes-frame").src = notesUrl();
        }
        if (open && name === "chat" && window.dndChat) window.dndChat.load();
        saveState();
    }

    function applyWidth(panelId, px) {
        const panel = $(panelId);
        if (panel) panel.style.width = px + "px";
    }

    function docsUrl() {
        const ed = currentEdition();
        const saved = state.docs.url && state.docs.url[ed];
        // Restored URLs must stay inside this origin's docs proxy paths.
        if (saved && saved.startsWith("/docs/" + ed + "/")) return saved;
        return "/docs/" + ed + "/";
    }

    function notesUrl() {
        const saved = state.notes.url;
        if (saved && saved.startsWith("/notes/")) return saved;
        return "/notes/";
    }

    function setEdition(edition, focusFrame, pin) {
        state.docs.edition = edition;
        if (pin) state.docs.editionPinned = true;
        $("docs-ed-2024").setAttribute("aria-pressed", String(edition === "2024"));
        $("docs-ed-2014").setAttribute("aria-pressed", String(edition === "2014"));
        const frame = $("docs-frame");
        if (state.docs.open) frame.src = docsUrl();
        if (focusFrame) frame.focus();
        saveState();
    }

    // --- Iframe last-URL persistence (spec §6) ------------------------------

    function wireIframePersistence() {
        // Same-origin iframes: reading contentWindow.location is allowed,
        // but we only ever *read* URLs; all navigation happens via src.
        $("docs-frame").addEventListener("load", function () {
            try {
                const url = $("docs-frame").contentWindow.location.pathname +
                    ($("docs-frame").contentWindow.location.search || "") +
                    ($("docs-frame").contentWindow.location.hash || "");
                if (url.startsWith("/docs/")) {
                    const ed = currentEdition();
                    state.docs.url = state.docs.url || {};
                    state.docs.url[ed] = url;
                    saveState();
                }
            } catch (_e) {
                // Cross-origin or navigating: ignore.
            }
        });
        $("notes-frame").addEventListener("load", function () {
            try {
                const url = $("notes-frame").contentWindow.location.pathname +
                    ($("notes-frame").contentWindow.location.search || "") +
                    ($("notes-frame").contentWindow.location.hash || "");
                if (url.startsWith("/notes/")) {
                    state.notes.url = url;
                    saveState();
                }
            } catch (_e) {
                // Cross-origin or navigating: ignore.
            }
        });
    }

    // --- Docs quick-search (M3: FTS5 over the rules index) -----------------
    //
    // The input goes to GET /rules/search?q=…&ruleset=<edition>, which runs
    // SQLite FTS5 fully offline (spec §5.3) and answers with the true
    // 5e.tools deep links (hashPath, e.g. spells.html#fireball_phb —
    // the site's encodeArrayForHash form). Enter/click jumps the docs
    // iframe to the top hit; the remaining hits are shown as buttons.
    // A direct "page.html#name|source" / "name|source" input still works
    // as a fallback (re-encoded the same way the index encodes hashes),
    // covering entities the index has not seen yet.
    //
    // Offline state (spec §7.1): a failed fetch shows an explicit hint
    // instead of silently failing.

    function docsJump(hashPath) {
        // hashPath comes from our own search endpoint (or is built here
        // from validated parts); it is a relative docs-proxy path with a
        // fragment, never an external URL.
        if (!state.docs.open) setPanel("docs", true);
        const ed = currentEdition();
        $("docs-frame").src = "/docs/" + ed + "/" + hashPath;
    }

    // Mirrors the index's hash encoding (UrlUtil.encodeForHash):
    // percent-encoded lowercase parts joined by "_", so a raw name|source
    // fallback resolves on the current 5e.tools.
    function encodeForHash(s) {
        return encodeURIComponent(s.toLowerCase()).toLowerCase();
    }

    async function quickSearch() {
        const input = $("docs-search");
        const hint = $("docs-hint");
        const value = (input.value || "").trim();
        if (!value) {
            hint.textContent = "Search the rules index (e.g. fireball).";
            return;
        }
        const ed = currentEdition();
        let hits = [];
        try {
            const params = new URLSearchParams({ q: value, ruleset: ed });
            const response = await fetch("/rules/search?" + params.toString(), {
                headers: { "Accept": "application/json" },
            });
            if (!response.ok) throw new Error("search failed: " + response.status);
            hits = await response.json();
        } catch (err) {
            hint.textContent = "Docs search is unavailable (offline or server down).";
            return;
        }
        if (hits.length > 0) {
            docsJump(hits[0].hashPath);
            const extra = hits.slice(1, 6);
            hint.textContent = "";
            hint.append(document.createTextNode(hits.length === 1
                ? "1 match: " + hits[0].name
                : hits.length + " matches: " + hits[0].name));
            for (const hit of extra) {
                const btn = document.createElement("button");
                btn.type = "button";
                btn.className = "search-hit";
                btn.textContent = hit.name + " (" + hit.entityType + " · " + hit.source + ")";
                btn.addEventListener("click", () => docsJump(hit.hashPath));
                hint.append(document.createTextNode(" "), btn);
            }
            return;
        }
        // No index hit: fall back to a direct name|source (or
        // page.html#name|source) deep link, encoded like the index does.
        const direct = value.match(/^([a-z0-9_-]+\.html)#(.+)$/i);
        const ref = direct ? direct[2] : value;
        const parts = ref.split("|");
        if (parts.length === 2 && parts[0] && parts[1] &&
            !/[\/?#]/.test(parts[0]) && !/[\/?#]/.test(parts[1])) {
            const page = direct ? direct[1].toLowerCase() : "spells.html";
            const hash = encodeForHash(parts[0]) + "_" + encodeForHash(parts[1]);
            docsJump(page + "#" + hash);
            hint.textContent = "No index match; jumped to " + page + "#" + hash + ".";
            return;
        }
        hint.textContent = "No results for “" + value + "”.";
    }

    // --- Offline foundation (ADR-005, M2) ------------------------------------
    // IndexedDB holds the last-loaded sheet snapshot (keyed by character id)
    // and the field-level edit queue. Mutating character requests made
    // while offline are queued as patches tagged with the base revision; on
    // reconnect they are pushed sequentially to /characters/{id}/sync.

    const DB_NAME = "dnd-offline-v1";
    let dbPromise = null;

    function openDb() {
        if (dbPromise) return dbPromise;
        dbPromise = new Promise((resolve, reject) => {
            if (!("indexedDB" in window)) {
                reject(new Error("IndexedDB unavailable"));
                return;
            }
            const req = indexedDB.open(DB_NAME, 1);
            req.onupgradeneeded = () => {
                const db = req.result;
                if (!db.objectStoreNames.contains("sheet")) db.createObjectStore("sheet");
                if (!db.objectStoreNames.contains("queue")) {
                    db.createObjectStore("queue", { keyPath: "qid", autoIncrement: true });
                }
            };
            req.onsuccess = () => resolve(req.result);
            req.onerror = () => reject(req.error || new Error("IndexedDB open failed"));
        });
        return dbPromise;
    }

    function dbPut(store, value) {
        return openDb().then((db) => new Promise((resolve, reject) => {
            const tx = db.transaction(store, "readwrite");
            tx.objectStore(store).put(value);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        }));
    }

    function dbGetAll(store) {
        return openDb().then((db) => new Promise((resolve, reject) => {
            const tx = db.transaction(store, "readonly");
            const req = tx.objectStore(store).getAll();
            req.onsuccess = () => resolve(req.result || []);
            req.onerror = () => reject(req.error);
        }));
    }

    function dbDelete(store, key) {
        return openDb().then((db) => new Promise((resolve, reject) => {
            const tx = db.transaction(store, "readwrite");
            if (key === undefined) tx.objectStore(store).clear();
            else tx.objectStore(store).delete(key);
            tx.oncomplete = () => resolve();
            tx.onerror = () => reject(tx.error);
        }));
    }

    function paneInfo() {
        const pane = $("sheet-pane");
        if (!pane || !pane.dataset.characterId) return null;
        return {
            characterId: Number(pane.dataset.characterId),
            revision: Number(pane.dataset.revision || 0),
        };
    }

    // Fetch the server snapshot and store it (the offline-readable copy).
    function snapshotCurrentSheet() {
        const info = paneInfo();
        if (!info) return Promise.resolve();
        return fetch("/characters/" + info.characterId + "/sheet.json", { credentials: "same-origin" })
            .then((r) => (r.ok ? r.json() : null))
            .then((snap) => {
                if (!snap) return;
                return dbPut("sheet", {
                    characterId: info.characterId,
                    revision: snap.revision,
                    sheet: snap.sheet,
                    derived: snap.derived,
                    savedAt: Date.now(),
                });
            })
            .catch(() => { /* offline: keep the last snapshot */ });
    }

    // Offline badge + panel overlays (spec §7.1: server-dependent panels
    // show a clear offline state instead of failing silently).
    function setOfflineBadge() {
        const el = $("offline-status");
        if (el) {
            el.hidden = navigator.onLine;
            if (!navigator.onLine) {
                updateQueuedCount().then((count) => {
                    el.textContent = count > 0
                        ? "Offline — " + count + " sheet edit(s) queued; they will sync on reconnect."
                        : "Offline — sheet edits are queued and will sync on reconnect.";
                }).catch(() => { /* best-effort */ });
            }
        }
        for (const overlay of document.querySelectorAll("[data-panel-offline]")) {
            overlay.hidden = navigator.onLine;
        }
    }

    // How many field-level edits are queued for the active character.
    function updateQueuedCount() {
        const info = paneInfo();
        if (!info) return Promise.resolve(0);
        return dbGetAll("queue").then((entries) =>
            entries.filter((e) => e.characterId === info.characterId).length
        );
    }

    // Recover the panels when the connection returns: reload open iframes.
    function reloadPanelsIfOpen() {
        if (state.docs.open) $("docs-frame").src = docsUrl();
        if (state.notes.open) $("notes-frame").src = notesUrl();
    }

    // Queue one field-level patch for the active character.
    function queuePatch(characterId, baseRevision, patch) {
        return dbPut("queue", {
            characterId,
            baseRevision,
            patch,
            queuedAt: Date.now(),
        }).catch(() => { /* queue is best-effort */ });
    }

    // Extract a patch from a submitted form element. The request path (from
    // htmx's requestConfig) is authoritative — override forms carry only
    // hx-post, no action attribute (review finding #29).
    function patchFromForm(form, path) {
        const data = new FormData(form);
        const m = path.match(/^\/characters\/(\d+)(\/override)?$/);
        if (!m) return null;
        const characterId = Number(m[1]);
        if (m[2] === "/override") {
            return {
                characterId,
                patch: {
                    path: String(data.get("path") || ""),
                    op: String(data.get("op") || "set"),
                    value: data.get("value") === null ? null : scalar(String(data.get("value"))),
                },
            };
        }
        // Whole-form update (create/edit): replay as one form:update patch.
        const value = {};
        for (const key of new Set(data.keys())) {
            value[key] = data.getAll(key).map(String);
        }
        return { characterId, patch: { path: "form:update", op: "set", value } };
    }

    function scalar(s) {
        if (/^-?\d+$/.test(s)) return Number(s);
        if (s === "true") return true;
        if (s === "false") return false;
        return s;
    }

    // Flush the queue for a character: POST the patches with the base
    // revision of the oldest entry; on 409 rebase onto the server revision
    // (field-level last-write-wins — the full conflict UI is M5).
    // `attempt` caps the rebase loop: a pathological concurrent writer
    // must not turn it into unbounded recursion (the queue simply stays
    // and is retried on the next online event).
    function flushQueue(characterId, attempt) {
        attempt = attempt || 0;
        return dbGetAll("queue").then((entries) => {
            const mine = entries.filter((e) => e.characterId === characterId);
            if (!mine.length) return Promise.resolve();
            mine.sort((a, b) => a.queuedAt - b.queuedAt);
            const baseRevision = mine[0].baseRevision;
            const patches = mine.map((e) => e.patch);
            return fetch("/characters/" + characterId + "/sync", {
                method: "POST",
                credentials: "same-origin",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": document.body.getAttribute("hx-headers")
                        ? JSON.parse(document.body.getAttribute("hx-headers"))["X-CSRF-Token"]
                        : "",
                },
                body: JSON.stringify({ base_revision: baseRevision, patches }),
            }).then((resp) => {
                if (resp.status === 409) {
                    if (attempt >= 2) return Promise.resolve(); // leave queued; next online event retries
                    return resp.json().then((conflict) => {
                        // Rebase: server revision wins as the new base; retry once.
                        return dbPut("sheet", {
                            characterId,
                            revision: conflict.revision,
                            sheet: conflict.sheet,
                            savedAt: Date.now(),
                        }).then(() => {
                            const retry = mine.map((e) => Object.assign({}, e, { baseRevision: conflict.revision }));
                            return Promise.all(retry.map((e) => dbPut("queue", e))).then(() => {
                                const info = paneInfo();
                                if (info) info.revision = conflict.revision;
                                return flushQueue(characterId, attempt + 1);
                            });
                        });
                    });
                }
                if (!resp.ok) return Promise.resolve(); // leave queued; retried on next online event
                return resp.json().then((ok) => {
                    const info = paneInfo();
                    if (info && info.characterId === characterId) {
                        $("sheet-pane").dataset.revision = String(ok.revision);
                    }
                    return Promise.all(mine.map((e) => dbDelete("queue", e.qid))).then(() => snapshotCurrentSheet());
                });
            });
        }).catch(() => { /* sync is best-effort; the queue persists */ });
    }

    function wireOffline() {
        window.addEventListener("online", () => {
            setOfflineBadge();
            reloadPanelsIfOpen();
            const info = paneInfo();
            if (info) flushQueue(info.characterId);
        });
        window.addEventListener("offline", setOfflineBadge);
        setOfflineBadge();

        // A leftover queue from a previous offline session flushes as soon
        // as the app loads online (the user may have gone offline→offline).
        if (navigator.onLine) {
            const info = paneInfo();
            if (info) flushQueue(info.characterId);
        }

        // An approved note write (journal, mirror, chat) refreshes the
        // notes panel so the new page is visible immediately.
        document.body.addEventListener("notesUpdated", () => {
            if (state.notes.open) $("notes-frame").src = notesUrl();
        });

        // Queue character mutations while offline (HTMX would fail).
        document.body.addEventListener("htmx:beforeRequest", (event) => {
            const info = paneInfo();
            const detail = event.detail;
            const elt = detail.elt;
            if (!info || !elt) return;
            // The mutating element may be the <form> itself (edit/override
            // forms carry hx-post on the form) or a control inside one.
            const form = elt.tagName === "FORM" ? elt : elt.form;
            if (!form || form.getAttribute("hx-post") === null) return;
            const path = new URL(detail.requestConfig.path, location.origin).pathname;
            if (!path.startsWith("/characters/")) return;
            if (navigator.onLine) return;
            const parsed = patchFromForm(form, path);
            if (!parsed) return;
            event.preventDefault();
            queuePatch(info.characterId, info.revision, parsed.patch);
            setOfflineBadge();
        });

        // Sheet changed (activation) or updated (edit/override/sync): refresh
        // the snapshot and the docs-edition default.
        document.body.addEventListener("sheetChanged", (event) => {
            const d = event.detail || {};
            if (d.ruleset) {
                document.body.dataset.docsEdition = d.ruleset;
                if (!state.docs.editionPinned) setEdition(d.ruleset, false);
            }
            snapshotCurrentSheet();
        });
        document.body.addEventListener("sheetUpdated", (event) => {
            const d = event.detail || {};
            const pane = $("sheet-pane");
            if (pane && d.characterId && Number(pane.dataset.characterId) === d.characterId && d.revision) {
                pane.dataset.revision = String(d.revision);
            }
            snapshotCurrentSheet();
        });
    }

    // --- M4: citation deep links + wizard assist fill ---------------------------
    //
    // Citation links (server-rendered, index-resolved) and assist "Use"
    // buttons are handled by delegation so they work in any injected
    // partial (chat messages, assist results).

    document.addEventListener("click", (event) => {
        const link = event.target.closest("[data-docs-link]");
        if (link) {
            // Deep link into the docs panel: same-origin /docs/ paths only.
            const href = link.getAttribute("data-docs-link") || "";
            if (href.startsWith("/docs/")) {
                event.preventDefault();
                if (!state.docs.open) setPanel("docs", true);
                $("docs-frame").src = href;
            }
            return;
        }
        const use = event.target.closest("[data-fill-target]");
        if (use) {
            event.preventDefault();
            const target = use.getAttribute("data-fill-target");
            const value = use.getAttribute("data-fill-value") || "";
            const el = document.querySelector('[name="' + target + '"]');
            if (!el) return;
            if (use.hasAttribute("data-fill-append") && el.tagName === "TEXTAREA") {
                el.value = el.value ? el.value.replace(/\n+$/, "") + "\n" + value : value;
            } else {
                el.value = value;
            }
            el.dispatchEvent(new Event("change", { bubbles: true }));
        }
    });

    // Helpers used by the wizard assist buttons' hx-vals (htmx js: values)
    // and the M6 index-backed pickers. On the creation form the checked
    // radio decides; on the edit form the ruleset is a hidden input
    // (immutable after creation); standalone pages (the encounter view)
    // use a select — read whichever is present so pickers stay
    // ruleset-scoped to the character's own ruleset (#60).
    window.dndRuleset = function () {
        const checked = document.querySelector('input[name="ruleset"]:checked');
        if (checked && checked.value) return checked.value;
        const select = document.querySelector('select[name="ruleset"]');
        if (select && select.value) return select.value;
        const locked = document.querySelector('input[type="hidden"][name="ruleset"]');
        return (locked && locked.value) || "2024";
    };
    window.dndField = function (name) {
        const el = document.querySelector('[name="' + name + '"]');
        return el ? el.value : "";
    };
    window.assistContext = function () {
        const parts = [];
        const species = window.dndField("species");
        const background = window.dndField("background");
        const classRef = document.querySelector('[name="class_ref"]');
        if (species) parts.push("species=" + species);
        if (background) parts.push("background=" + background);
        if (classRef && classRef.value) parts.push("class=" + classRef.value);
        return parts.join(", ");
    };

    // --- Wiring -------------------------------------------------------------

    function wire() {
        $("toggle-docs").addEventListener("click", () => setPanel("docs", !state.docs.open));
        $("toggle-notes").addEventListener("click", () => setPanel("notes", !state.notes.open));
        $("toggle-chat").addEventListener("click", () => setPanel("chat", !state.chat.open));
        $("docs-close").addEventListener("click", () => setPanel("docs", false));
        $("notes-close").addEventListener("click", () => setPanel("notes", false));
        $("docs-side").addEventListener("click", () => toggleSide("docs"));
        $("notes-side").addEventListener("click", () => toggleSide("notes"));
        // Manual edition choice pins the toggle (spec §4.3: it still defaults
        // to the active character's ruleset until pinned).
        $("docs-ed-2024").addEventListener("click", () => setEdition("2024", true, true));
        $("docs-ed-2014").addEventListener("click", () => setEdition("2014", true, true));
        $("docs-search-go").addEventListener("click", quickSearch);
        $("docs-search").addEventListener("keydown", (event) => {
            if (event.key === "Enter") { event.preventDefault(); quickSearch(); }
        });

        // Panel resize buttons (issue #62): delegated — the chat panel's
        // buttons live in dynamically loaded HTML (#chat-inner), so a
        // static scan misses them; one delegated listener covers the
        // static docs/notes controls AND the chat's (#62/#61). The same
        // listener dispatches the docked-chat toggles (#61).
        function resizePanelButton(button) {
            const panel = $(button.dataset.target);
            if (!panel) return;
            const delta = Number(button.dataset.delta) || 0;
            const current = panel.getBoundingClientRect().width;
            const next = Math.max(240, Math.min(760, current + delta));
            panel.style.width = next + "px";
            if (button.dataset.target === "chat-panel") {
                state.chat.width = next;
                state.chat.w = next;
            } else {
                state[button.dataset.target === "docs-panel" ? "docs" : "notes"].width = next;
            }
            saveState();
        }
        // Delegated ONLY: a static scan would double-bind the docs/notes
        // buttons (self-review iteration 1) — one listener covers the
        // static controls and the chat panel's dynamically loaded ones.
        document.addEventListener("click", (event) => {
            const target = event.target instanceof Element ? event.target : null;
            const resize = target && target.closest(".panel-resize");
            if (resize) {
                event.preventDefault();
                resizePanelButton(resize);
                return;
            }
            if (target && target.closest("#chat-dock")) {
                event.preventDefault();
                toggleDocked();
                return;
            }
            if (target && target.closest("#chat-side")) {
                event.preventDefault();
                toggleSide("chat");
            }
        });

        // Edge drag-resize (issue #62), delegated: pointer drag on any
        // `.panel-drag-handle[data-panel]` — the chat handle loads with
        // its panel HTML, so delegation covers all three panels. The ±
        // buttons and the handle's arrow keys remain the keyboard paths
        // (spec §6).
        document.addEventListener("pointerdown", (event) => {
            const handle = event.target instanceof Element
                ? event.target.closest(".panel-drag-handle[data-panel]")
                : null;
            if (!handle) return;
            const name = handle.dataset.panel;
            const panel = $(name + "-panel");
            if (!panel) return;
            event.preventDefault();
            handle.setPointerCapture(event.pointerId);
            const startX = event.clientX;
            const startWidth = panel.getBoundingClientRect().width;
            const startSide = state[name].side;
            const move = (ev) => {
                const delta = startSide === "right"
                    ? ev.clientX - startX   // dragging the left edge left = wider
                    : startX - ev.clientX; // pinned left: dragging right edge right = wider
                const next = Math.max(240, Math.min(760, startWidth - delta));
                panel.style.width = next + "px";
            };
            const up = (ev) => {
                handle.releasePointerCapture(event.pointerId);
                handle.removeEventListener("pointermove", move);
                handle.removeEventListener("pointerup", up);
                handle.removeEventListener("pointercancel", up);
                state[name].width = Math.round(panel.getBoundingClientRect().width);
                saveState();
                ev.preventDefault();
            };
            handle.addEventListener("pointermove", move);
            handle.addEventListener("pointerup", up);
            handle.addEventListener("pointercancel", up);
        });
        document.addEventListener("keydown", (event) => {
            if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
            const handle = event.target instanceof Element
                ? event.target.closest(".panel-drag-handle[data-panel]")
                : null;
            if (!handle) return;
            event.preventDefault();
            const name = handle.dataset.panel;
            const panel = $(name + "-panel");
            if (!panel) return;
            const delta = event.key === "ArrowLeft" ? -40 : 40;
            const current = panel.getBoundingClientRect().width;
            const next = Math.max(240, Math.min(760, current + delta));
            panel.style.width = next + "px";
            state[name].width = Math.round(next);
            saveState();
        });

        // Keyboard shortcuts (spec §6: everything reachable without a mouse).
        document.addEventListener("keydown", (event) => {
            if (event.target instanceof HTMLInputElement ||
                event.target instanceof HTMLTextAreaElement ||
                event.target instanceof HTMLSelectElement) return;
            if (event.altKey || event.ctrlKey || event.metaKey) return;
            switch (event.key.toLowerCase()) {
                case "d": setPanel("docs", !state.docs.open); break;
                case "n": setPanel("notes", !state.notes.open); break;
                case "c": setPanel("chat", !state.chat.open); break;
            }
        });

        wireStandardArray();
        wireIframePersistence();
        wireOffline();
    }

    // --- Standard-array ability assignment (issue #58) -------------------------
    //
    // When the creation method is "standard array", the six number inputs
    // become per-ability dropdowns constrained to the array [15,14,13,12,10,8],
    // each value usable exactly once (options used elsewhere are disabled).
    // Manual and point-buy keep the number inputs; the server validates the
    // permutation either way (core abilities.rs).

    function wireStandardArray() {
        const method = document.querySelector('select[name="ability_method"]');
        if (!method) return; // edit form or no method step
        const grid = method.closest("fieldset").querySelector(".score-grid");
        if (!grid) return;
        const ARRAY = [15, 14, 13, 12, 10, 8];
        const ABILITIES = ["str", "dex", "con", "int", "wis", "cha"];

        const currentScores = () => ABILITIES.map((ab) => {
            const el = grid.querySelector('[name="score_' + ab + '"]');
            return el ? el.value : "";
        });

        const rebuildSelects = () => {
            const values = currentScores();
            // Assign the array in order to abilities that don't already
            // hold an array value (first switch pre-fills 15..8).
            const used = new Set(ARRAY.filter((v) => values.includes(String(v))));
            grid.innerHTML = "";
            ABILITIES.forEach((ab, i) => {
                let value = values[i];
                if (!ARRAY.includes(Number(value))) {
                    value = String(ARRAY.find((v) => !used.has(v)) ?? "");
                    if (value) used.add(Number(value));
                }
                const label = document.createElement("label");
                const select = document.createElement("select");
                select.name = "score_" + ab;
                select.dataset.scoreSelect = "1";
                for (const v of ARRAY) {
                    const option = document.createElement("option");
                    option.value = String(v);
                    option.textContent = String(v);
                    select.append(option);
                }
                select.value = value;
                select.addEventListener("change", refreshOptions);
                label.append(document.createTextNode(ab + " "), select);
                grid.append(label);
            });
            refreshOptions();
        };

        const refreshOptions = () => {
            const selects = Array.from(grid.querySelectorAll("select[data-score-select]"));
            const taken = selects.map((sel) => sel.value);
            for (const sel of selects) {
                for (const option of sel.options) {
                    option.disabled = option.value !== sel.value && taken.includes(option.value);
                }
            }
        };

        const rebuildInputs = () => {
            const values = currentScores();
            grid.innerHTML = "";
            ABILITIES.forEach((ab, i) => {
                const label = document.createElement("label");
                const input = document.createElement("input");
                input.type = "number";
                input.name = "score_" + ab;
                input.min = "1";
                input.max = "30";
                input.required = true;
                input.value = values[i] || "";
                label.append(document.createTextNode(ab + " "), input);
                grid.append(label);
            });
        };

        method.addEventListener("change", () => {
            if (method.value === "standard_array") rebuildSelects();
            else rebuildInputs();
        });
        if (method.value === "standard_array") rebuildSelects();
    }

    function registerServiceWorker() {
        if (!("serviceWorker" in navigator)) return;
        window.addEventListener("load", () => {
            navigator.serviceWorker.register("/sw.js").catch(() => {
                // Offline caching is an enhancement; the app works without it.
            });
        });
    }

    loadState();
    document.addEventListener("DOMContentLoaded", () => {
        // The dashboard shell (toggle buttons + panels) exists only on the
        // dashboard; standalone pages (character form, import, admin,
        // encounter) share this file for its helpers. Wiring the shell on
        // a page without it used to throw at the first addEventListener,
        // silently killing everything below it on those pages — including
        // the standard-array dropdowns (#58) and the offline queue on the
        // edit form (found in the M6 self-review; fixed here).
        const shell = Boolean($("toggle-docs"));
        if (shell) {
            wire();
            applyPanelState();
        } else {
            wireStandardArray();
            wireOffline();
        }
        registerServiceWorker();
        snapshotCurrentSheet();
    });
}());
