// dnd-companion — AI chat module (M4).
// Vanilla JS only. Responsibilities:
//   - load the chat panel (GET /chat) into #chat-panel when it opens
//   - conversation switching + creation
//   - send a message as POST → read the SSE stream (delta/tool/proposal/
//     done/error events); all model text is rendered via textContent and
//     DOM APIs only — never innerHTML (CWE-79; SSE payloads are JSON)
//   - citation deep links open the docs panel (via the data-docs-link
//     delegation in app.js)
//   - chat history search (GET /chat/search)
//   - offline state (GET /chat/status + error events)
//   - drag (header) and resize (corner handle) of the floating window,
//     geometry persisted through app.js (window.dndChatGeom)
//   - patch proposals are rendered server-side inside the messages
//     partial; approve/reject are plain HTMX forms under the central CSRF
//     middleware — nothing here applies a patch.
//   - the M6 COMMAND REGISTRY (spec §12): deterministic app-side commands
//     dispatched from the chat input ("/journal", "/save", "/help").
//     Commands are fixed client-side dispatch entries over fixed server
//     routes — the LLM cannot register or invoke them (they never reach
//     the model), and note writes stay approval-gated like every other.
"use strict";

(function () {
    const $ = (id) => document.getElementById(id);

    let loaded = false;
    let currentConv = null;
    let sending = false;

    function csrf() {
        const attr = document.body.getAttribute("hx-headers");
        try {
            return attr ? JSON.parse(attr)["X-CSRF-Token"] : "";
        } catch (_e) {
            return "";
        }
    }

    // --- The command registry (M6) -------------------------------------------
    //
    // One entry per command: a description and a run(args) that performs
    // a deterministic app-side action (fetch a fixed route, render the
    // server's card). Adding a command = adding an entry here + the
    // server route; the model never sees or runs commands (dispatch
    // happens before any LLM call).

    const COMMANDS = {
        journal: {
            desc: "write/append a session digest to the campaign journal (a note-write proposal you approve)",
            run: function () {
                return postCommand("/chat/conversations/" + currentConv + "/journal", null, "journal");
            },
        },
        save: {
            desc: "save the last assistant reply to the notes space (a note-write proposal you approve); optional title: /save <title>",
            run: function (args) {
                const body = JSON.stringify({ title: (args || "").trim() });
                return postCommand("/chat/conversations/" + currentConv + "/snippet", body, "snippet");
            },
        },
        help: {
            desc: "list the chat commands",
            run: function () {
                showHelp();
                return Promise.resolve();
            },
        },
    };

    function runCommand(raw) {
        const trimmed = raw.replace(/^\//, "");
        const space = trimmed.indexOf(" ");
        const name = space === -1 ? trimmed : trimmed.slice(0, space);
        const args = space === -1 ? "" : trimmed.slice(space + 1);
        const command = COMMANDS[name];
        if (!command) {
            systemLine("Unknown command \"/" + name + "\" — /help lists the commands.");
            return;
        }
        if (!currentConv) {
            systemLine("No conversation selected.");
            return;
        }
        command.run(args).catch(function () {
            systemLine("Command failed (offline or server error) — try again.");
        });
    }

    function systemLine(text) {
        const box = $("chat-messages");
        if (!box) return;
        const div = document.createElement("div");
        div.className = "chat-msg chat-msg-system";
        const role = document.createElement("div");
        role.className = "chat-msg-role";
        role.textContent = "command";
        const content = document.createElement("div");
        content.className = "chat-msg-content";
        content.textContent = text; // textContent: never HTML
        div.append(role, content);
        box.append(div);
        box.scrollTop = box.scrollHeight;
    }

    function showHelp() {
        const lines = ["Chat commands (deterministic app actions — the AI cannot run them):"];
        for (const name of Object.keys(COMMANDS).sort()) {
            lines.push("/" + name + " — " + COMMANDS[name].desc);
        }
        systemLine(lines.join("\n"));
    }

    // Runs one command's POST and appends the server's note card into the
    // pending-writes area (the same target/swap the journal button used
    // in M5). The response is this app's own askama-escaped partial —
    // same-origin server HTML, the M4-reviewed innerHTML swap pattern.
    async function postCommand(url, body, kind) {
        const headers = { "X-CSRF-Token": csrf() };
        if (body !== null) headers["Content-Type"] = "application/json";
        const resp = await fetch(url, {
            method: "POST",
            credentials: "same-origin",
            headers: headers,
            body: body,
        });
        if (resp.status === 422) {
            systemLine("Nothing to save yet — ask the assistant something first.");
            return;
        }
        if (!resp.ok) {
            systemLine("Command failed (HTTP " + resp.status + ") — nothing was written.");
            return;
        }
        const area = $("chat-pending-notes");
        if (!area) return;
        // Keep the "Pending note writes" heading present when the area
        // started empty.
        if (!area.querySelector("h3")) {
            const h3 = document.createElement("h3");
            h3.textContent = "Pending note writes";
            area.append(h3);
        }
        const wrapper = document.createElement("div");
        wrapper.innerHTML = await resp.text();
        area.append(wrapper);
        const note = kind === "snippet"
            ? "Snippet proposed — approve it below to write it to the space."
            : "Journal proposed — approve it below to write it to the space.";
        systemLine(note);
    }

    // --- Panel loading ------------------------------------------------------

    async function load() {
        const inner = $("chat-inner");
        if (!inner) return;
        try {
            const resp = await fetch("/chat", { headers: { "Accept": "text/html" }, credentials: "same-origin" });
            if (!resp.ok) {
                inner.replaceChildren(textEl("Chat could not load (HTTP " + resp.status + ")."));
                return;
            }
            inner.innerHTML = await resp.text();
            wire();
            loaded = true;
            refreshStatus();
        } catch (_e) {
            inner.replaceChildren(textEl("Chat is unavailable (offline?). The rest of the app still works."));
        }
    }

    function textEl(t) {
        const p = document.createElement("p");
        p.className = "chat-empty";
        p.textContent = t;
        return p;
    }

    function wire() {
        const sel = $("chat-conversations");
        if (sel) {
            currentConv = sel.value;
            sel.addEventListener("change", () => {
                currentConv = sel.value;
                loadMessages();
            });
        }
        const btnNew = $("chat-new");
        if (btnNew) btnNew.addEventListener("click", newConversation);
        // The journal button dispatches through the command registry —
        // the same entry "/journal" runs (one code path, M6).
        const btnJournal = $("chat-journal");
        if (btnJournal) btnJournal.addEventListener("click", () => runCommand("/journal"));
        const form = $("chat-form");
        if (form) {
            form.addEventListener("submit", (e) => {
                e.preventDefault();
                send();
            });
        }
        const close = $("chat-close");
        if (close) close.addEventListener("click", () => {
            if (window.dndSetPanel) window.dndSetPanel("chat", false);
        });
        const search = $("chat-search");
        if (search) {
            let timer = null;
            search.addEventListener("input", () => {
                if (timer) clearTimeout(timer);
                timer = setTimeout(chatSearch, 300);
            });
        }
        wireDragResize();
    }

    async function newConversation() {
        try {
            const resp = await fetch("/chat/conversations", {
                method: "POST",
                credentials: "same-origin",
                headers: {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "X-CSRF-Token": csrf(),
                },
                body: "character_id=",
            });
            if (!resp.ok) return;
            $("chat-inner").innerHTML = await resp.text();
            wire();
            refreshStatus();
        } catch (_e) { /* offline: keep current */ }
    }

    async function loadMessages() {
        const box = $("chat-messages");
        if (!box || !currentConv) return;
        try {
            const resp = await fetch("/chat/conversations/" + currentConv, {
                headers: { "Accept": "text/html" },
                credentials: "same-origin",
            });
            if (resp.ok) box.innerHTML = await resp.text();
        } catch (_e) { /* keep what we have */ }
        box.scrollTop = box.scrollHeight;
    }

    // --- Sending + SSE --------------------------------------------------------

    async function send() {
        if (sending || !currentConv) return;
        const input = $("chat-input");
        const text = (input.value || "").trim();
        if (!text) return;
        // The command registry: a leading "/" is dispatched app-side and
        // never reaches the model (M6). Everything else is a chat turn.
        if (text.startsWith("/")) {
            input.value = "";
            runCommand(text);
            return;
        }
        input.value = "";
        sending = true;
        const box = $("chat-messages");
        appendUserBubble(box, text);
        const bubble = appendAssistantBubble(box);
        try {
            const resp = await fetch("/chat/conversations/" + currentConv + "/message", {
                method: "POST",
                credentials: "same-origin",
                headers: {
                    "Content-Type": "application/json",
                    "Accept": "text/event-stream",
                    "X-CSRF-Token": csrf(),
                },
                body: JSON.stringify({ content: text }),
            });
            if (!resp.ok || !resp.body) {
                showError(bubble, "Send failed (HTTP " + resp.status + ").");
                return;
            }
            const reader = resp.body.getReader();
            const dec = new TextDecoder();
            let buf = "";
            for (;;) {
                const { done, value } = await reader.read();
                if (done) break;
                buf += dec.decode(value, { stream: true });
                let idx;
                while ((idx = buf.indexOf("\n\n")) >= 0) {
                    const raw = buf.slice(0, idx);
                    buf = buf.slice(idx + 2);
                    handleEvent(raw, bubble);
                }
            }
        } catch (_e) {
            showError(bubble, "Network error — the app may be offline.");
        } finally {
            sending = false;
            // Canonical re-render (citations as links, proposal cards with
            // the server-side approve/reject forms).
            loadMessages();
        }
    }

    function handleEvent(raw, bubble) {
        let event = "message";
        let data = "";
        for (const line of raw.split("\n")) {
            if (line.startsWith("event:")) event = line.slice(6).trim();
            else if (line.startsWith("data:")) data += line.slice(5).trim();
        }
        if (!data) return;
        let payload;
        try {
            payload = JSON.parse(data);
        } catch (_e) {
            return;
        }
        switch (event) {
            case "delta":
                appendDelta(bubble, String(payload.text || ""));
                break;
            case "tool":
                showTool(bubble, payload);
                break;
            case "proposal":
                showProposalNote(bubble, payload);
                break;
            case "done":
                break;
            case "error":
                showError(bubble, String(payload.message || "error"));
                if (payload.code === "offline") markOffline();
                break;
            default:
                break;
        }
    }

    function appendUserBubble(box, text) {
        const div = document.createElement("div");
        div.className = "chat-msg chat-msg-user";
        const role = document.createElement("div");
        role.className = "chat-msg-role";
        role.textContent = "user";
        const content = document.createElement("div");
        content.className = "chat-msg-content";
        content.textContent = text; // textContent: never HTML
        div.append(role, content);
        box.appendChild(div);
        box.scrollTop = box.scrollHeight;
    }

    function appendAssistantBubble(box) {
        const div = document.createElement("div");
        div.className = "chat-msg chat-msg-assistant chat-streaming";
        const role = document.createElement("div");
        role.className = "chat-msg-role";
        role.textContent = "assistant";
        const content = document.createElement("div");
        content.className = "chat-msg-content";
        const tools = document.createElement("div");
        tools.className = "chat-tools";
        div.append(role, content, tools);
        box.appendChild(div);
        box.scrollTop = box.scrollHeight;
        return { root: div, content, tools };
    }

    function appendDelta(bubble, text) {
        // Split off any trailing partial SSE-looking content is unnecessary:
        // the payload is JSON, already parsed. Render as text.
        bubble.content.appendChild(document.createTextNode(text));
        const box = $("chat-messages");
        if (box) box.scrollTop = box.scrollHeight;
    }

    function showTool(bubble, payload) {
        const line = document.createElement("div");
        line.className = "chat-tool " + (payload.ok === false ? "err" : "ok");
        const phase = payload.phase === "start" ? "…" : (payload.ok ? "ok" : "failed");
        line.textContent = "⚙ " + String(payload.name || "tool") + " " + phase;
        bubble.tools.appendChild(line);
    }

    function showProposalNote(bubble, payload) {
        const line = document.createElement("div");
        line.className = "chat-tool ok";
        line.textContent = "⚙ propose_sheet_patch — proposal recorded: " + String(payload.summary || "");
        bubble.tools.appendChild(line);
    }

    function showError(bubble, message) {
        bubble.root.classList.remove("chat-streaming");
        const line = document.createElement("div");
        line.className = "chat-error";
        line.textContent = message;
        bubble.content.appendChild(line);
    }

    // --- Status / offline -----------------------------------------------------

    async function refreshStatus() {
        try {
            const resp = await fetch("/chat/status", { headers: { "Accept": "application/json" }, credentials: "same-origin" });
            if (!resp.ok) return;
            const st = await resp.json();
            setStatus(st.available === true, st.tools === true, st.model || "");
        } catch (_e) { /* leave as-is */ }
    }

    function setStatus(available, tools, model) {
        const dot = $("chat-status-dot");
        if (dot) {
            dot.classList.toggle("online", available);
            dot.classList.toggle("offline", !available);
            dot.title = available
                ? ("AI online — model " + model + (tools ? " (tools)" : " (no tool calling — rules injected directly)"))
                : ("AI endpoint offline — model " + model);
        }
        let banner = $("chat-offline");
        if (!available) {
            if (!banner) {
                banner = document.createElement("p");
                banner.id = "chat-offline";
                banner.className = "chat-offline";
                banner.setAttribute("role", "status");
                const inner = $("chat-inner");
                if (inner) inner.insertBefore(banner, inner.firstChild);
            }
            banner.textContent = "AI endpoint offline — messages will fail until it answers again. The rest of the app is unaffected.";
            banner.hidden = false;
        } else if (banner) {
            banner.hidden = true;
        }
    }

    function markOffline() {
        setStatus(false, false, "");
    }

    // --- History search -------------------------------------------------------

    async function chatSearch() {
        const input = $("chat-search");
        const box = $("chat-search-results");
        if (!input || !box) return;
        const q = input.value.trim();
        if (!q) {
            box.hidden = true;
            box.replaceChildren();
            return;
        }
        try {
            const resp = await fetch("/chat/search?q=" + encodeURIComponent(q), {
                headers: { "Accept": "application/json" },
                credentials: "same-origin",
            });
            if (!resp.ok) return;
            const rows = await resp.json();
            box.replaceChildren();
            if (!Array.isArray(rows) || rows.length === 0) {
                const p = document.createElement("p");
                p.className = "chat-search-empty";
                p.textContent = "No matches.";
                box.appendChild(p);
            } else {
                for (const r of rows) {
                    const btn = document.createElement("button");
                    btn.type = "button";
                    btn.className = "chat-search-hit";
                    btn.textContent = (r.conversationTitle || "chat") + " — " + (r.role || "") + ": " + (r.snippet || "");
                    btn.addEventListener("click", () => {
                        currentConv = String(r.conversationId);
                        const sel = $("chat-conversations");
                        if (sel) sel.value = currentConv;
                        box.hidden = true;
                        loadMessages();
                    });
                    box.appendChild(btn);
                }
            }
            box.hidden = false;
        } catch (_e) { /* offline */ }
    }

    // --- Drag + resize ---------------------------------------------------------

    function wireDragResize() {
        const panel = $("chat-panel");
        const drag = $("chat-drag");
        if (panel && drag) {
            drag.addEventListener("pointerdown", (e) => {
                if (e.target.closest("button,select,input,a")) return;
                // Docked mode (#61) is a side panel — no floating drag.
                if (panel.classList.contains("docked")) return;
                const rect = panel.getBoundingClientRect();
                const ox = e.clientX - rect.left;
                const oy = e.clientY - rect.top;
                drag.setPointerCapture(e.pointerId);
                const move = (ev) => {
                    const x = Math.max(0, Math.min(window.innerWidth - 60, ev.clientX - ox));
                    const y = Math.max(0, Math.min(window.innerHeight - 60, ev.clientY - oy));
                    panel.style.left = x + "px";
                    panel.style.top = y + "px";
                    panel.style.right = "auto";
                    panel.style.bottom = "auto";
                    if (window.dndChatGeom) window.dndChatGeom({ x, y });
                };
                const up = () => {
                    drag.removeEventListener("pointermove", move);
                    drag.removeEventListener("pointerup", up);
                };
                drag.addEventListener("pointermove", move);
                drag.addEventListener("pointerup", up);
            });
        }
        const rz = $("chat-resize");
        if (panel && rz) {
            rz.addEventListener("pointerdown", (e) => {
                const rect = panel.getBoundingClientRect();
                const w0 = rect.width;
                const h0 = rect.height;
                const sx = e.clientX;
                const sy = e.clientY;
                rz.setPointerCapture(e.pointerId);
                const move = (ev) => {
                    const w = Math.max(280, Math.min(window.innerWidth - 20, w0 + ev.clientX - sx));
                    const h = Math.max(300, Math.min(window.innerHeight - 40, h0 + ev.clientY - sy));
                    panel.style.width = w + "px";
                    panel.style.height = h + "px";
                    if (window.dndChatGeom) window.dndChatGeom({ w, h });
                };
                const up = () => {
                    rz.removeEventListener("pointermove", move);
                    rz.removeEventListener("pointerup", up);
                };
                rz.addEventListener("pointermove", move);
                rz.addEventListener("pointerup", up);
            });
        }
    }

    // Public hook used by app.js when the chat panel opens.
    window.dndChat = {
        load: function () {
            if (!loaded) load();
            else refreshStatus();
        },
    };
}());
