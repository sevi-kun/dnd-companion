// dnd-companion — dashboard shell behavior (M1 skeleton).
// Vanilla JS only (spec §2: no SPA framework, no build toolchain).
// Responsibilities:
//   - docs / notes / chat panel toggles, keyboard shortcuts
//   - panel state + sizes persisted in localStorage (spec §4.1)
//   - docs edition toggle (2014/2024) with per-edition last-URL restore
//   - docs quick-search: hash deep-links (name|source); index-backed search arrives in M3
//   - service-worker registration (ADR-005 foundation)
"use strict";

(function () {
    const LS_KEY = "dnd-panel-state-v1";

    const state = {
        docs: { open: false, edition: "2024", width: null, url: {} },
        notes: { open: false, width: null, url: null },
        chat: { open: false },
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
        setEdition(state.docs.edition, false);
        if (state.docs.width) applyWidth("docs-panel", state.docs.width);
        if (state.notes.width) applyWidth("notes-panel", state.notes.width);
    }

    function setPanel(name, open) {
        state[name].open = open;
        const panel = $(name + "-panel");
        const toggle = $("toggle-" + name);
        if (panel) panel.hidden = !open;
        if (toggle) toggle.setAttribute("aria-pressed", String(open));
        document.body.classList.toggle(name + "-open", open, );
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
        saveState();
    }

    function applyWidth(panelId, px) {
        const panel = $(panelId);
        if (panel) panel.style.width = px + "px";
    }

    function docsUrl() {
        const ed = state.docs.edition;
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

    function setEdition(edition, focusFrame) {
        state.docs.edition = edition;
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
                    $("docs-frame").contentWindow.location.hash || "";
                if (url.startsWith("/docs/")) {
                    const ed = state.docs.edition;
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
                    $("notes-frame").contentWindow.location.hash || "";
                if (url.startsWith("/notes/")) {
                    state.notes.url = url;
                    saveState();
                }
            } catch (_e) {
                // Cross-origin or navigating: ignore.
            }
        });
    }

    // --- Docs quick-search (M1: hash deep-links; FTS5 search arrives M3) ----

    // Accepts "page.html#name|source" or bare "name|source" (default page:
    // spells.html — the most common lookup; the M3 rules index resolves any
    // entity to its true page). The path is validated so the value can never
    // navigate the iframe outside the docs proxy.
    function quickSearch() {
        const input = $("docs-search");
        const hint = $("docs-hint");
        const value = (input.value || "").trim();
        if (!value) {
            hint.textContent = "Enter name|source (e.g. fireball|phb).";
            return;
        }
        let page = "spells.html";
        let hash = value;
        const match = value.match(/^([a-z0-9_-]+\.html)#(.+)$/i);
        if (match) {
            page = match[1].toLowerCase();
            hash = match[2];
        }
        if (!/^[^/#?]+(\|[^/#?]+)?$/.test(hash)) {
            hint.textContent = "Use the form name|source (e.g. fireball|phb) or page.html#name|source.";
            return;
        }
        if (!state.docs.open) setPanel("docs", true);
        const ed = state.docs.edition;
        const url = "/docs/" + ed + "/" + page + "#" + hash;
        $("docs-frame").src = encodeURI(url);
        hint.textContent = "Jumped to " + page + "#" + hash + ". Full search arrives with the rules index (M3).";
    }

    // --- Wiring -------------------------------------------------------------

    function wire() {
        $("toggle-docs").addEventListener("click", () => setPanel("docs", !state.docs.open));
        $("toggle-notes").addEventListener("click", () => setPanel("notes", !state.notes.open));
        $("toggle-chat").addEventListener("click", () => setPanel("chat", !state.chat.open));
        $("docs-close").addEventListener("click", () => setPanel("docs", false));
        $("notes-close").addEventListener("click", () => setPanel("notes", false));
        $("docs-ed-2024").addEventListener("click", () => setEdition("2024", true));
        $("docs-ed-2014").addEventListener("click", () => setEdition("2014", true));
        $("docs-search-go").addEventListener("click", quickSearch);
        $("docs-search").addEventListener("keydown", (event) => {
            if (event.key === "Enter") { event.preventDefault(); quickSearch(); }
        });

        for (const button of document.querySelectorAll(".panel-resize")) {
            button.addEventListener("click", () => {
                const panel = $(button.dataset.target);
                const delta = Number(button.dataset.delta) || 0;
                const current = panel.getBoundingClientRect().width;
                const next = Math.max(240, Math.min(760, current + delta));
                panel.style.width = next + "px";
                state[button.dataset.target === "docs-panel" ? "docs" : "notes"].width = next;
                saveState();
            });
        }

        // Keyboard shortcuts (spec §6: everything reachable without a mouse).
        document.addEventListener("keydown", (event) => {
            if (event.target instanceof HTMLInputElement ||
                event.target instanceof HTMLTextAreaElement) return;
            if (event.altKey || event.ctrlKey || event.metaKey) return;
            switch (event.key.toLowerCase()) {
                case "d": setPanel("docs", !state.docs.open); break;
                case "n": setPanel("notes", !state.notes.open); break;
                case "c": setPanel("chat", !state.chat.open); break;
            }
        });

        wireIframePersistence();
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
        wire();
        applyPanelState();
        registerServiceWorker();
    });
}());
