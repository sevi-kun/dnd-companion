// dnd-companion — M6 extensions module (#60, #6 spec §12).
// Vanilla JS only. Two pieces:
//
//   1. The reusable index-backed picker: one component over
//      GET /rules/pick (ruleset-scoped, preset-filtered FTS5 search,
//      deterministic — no LLM anywhere). Attach with:
//        data-picker-field   = server preset (spells|features|species|
//                              class|background|monsters|items)
//        data-picker-target  = id of the input/textarea to write
//        data-picker-mode    = fill (replace input value) | append
//                              (add a line to a textarea) | collect
//                              (dispatch dnd-picker:add)
//        data-picker-ruleset = optional literal ruleset; otherwise
//                              window.dndRuleset() decides (character's
//                              ruleset; immutable after creation).
//      The picker is an ACCELERATOR, never a gate: the free-text manual
//      path stays first-class, and an empty/offline index degrades to
//      "type the ref manually" (issue #60 constraints).
//
//   2. The encounter/prep page wiring: collects picker additions into
//      a list + hidden JSON field for POST /encounter/propose.
//
// Security: every rendered string goes through textContent/createElement
// (never innerHTML with data — CWE-79); refs are re-validated server-side
// against the index before anything is written (CWE-22 canonicalization).
"use strict";

(function () {
    const $ = (id) => document.getElementById(id);

    // --- The picker component ------------------------------------------

    let activePopover = null;

    function closePopover() {
        if (activePopover) {
            activePopover.remove();
            activePopover = null;
        }
    }

    function rulesetFor(button) {
        if (button.dataset.pickerRuleset === "2014" || button.dataset.pickerRuleset === "2024") {
            return button.dataset.pickerRuleset;
        }
        return (window.dndRuleset && window.dndRuleset()) || "2024";
    }

    function openPopover(button) {
        closePopover();
        const field = button.dataset.pickerField || "";
        const mode = button.dataset.pickerMode || "fill";
        const targetId = button.dataset.pickerTarget || "";

        const pop = document.createElement("div");
        pop.className = "picker-popover";
        pop.setAttribute("role", "dialog");
        pop.setAttribute("aria-label", "Pick from the rules index");

        const input = document.createElement("input");
        input.type = "search";
        input.className = "picker-input";
        input.maxLength = 128;
        input.setAttribute("autocomplete", "off");
        input.placeholder = "Search the rules index…";
        input.addEventListener("keydown", (e) => {
            if (e.key === "Escape") {
                e.preventDefault();
                closePopover();
                button.focus();
            } else if (e.key === "Enter") {
                e.preventDefault();
                search();
            }
        });
        input.addEventListener("input", debounce(search, 250));

        const list = document.createElement("div");
        list.className = "picker-list";
        list.setAttribute("role", "listbox");

        const hint = document.createElement("p");
        hint.className = "picker-hint";
        hint.textContent = "Type to search — manual entry stays available.";

        const close = document.createElement("button");
        close.type = "button";
        close.className = "picker-close";
        close.setAttribute("aria-label", "Close the picker");
        close.textContent = "✕";
        close.addEventListener("click", () => {
            closePopover();
            button.focus();
        });

        pop.append(input, list, hint, close);
        document.body.append(pop);
        const rect = button.getBoundingClientRect();
        pop.style.left = Math.max(8, Math.min(window.innerWidth - 340, rect.left)) + "px";
        pop.style.top = Math.min(window.innerHeight - 220, rect.bottom + 6) + "px";
        activePopover = pop;
        input.focus();

        let searchNo = 0;
        async function search() {
            const q = input.value.trim();
            const mine = ++searchNo;
            if (!q) {
                list.replaceChildren();
                hint.textContent = "Type to search — manual entry stays available.";
                return;
            }
            let hits = null;
            try {
                const params = new URLSearchParams({ q, ruleset: rulesetFor(button), field });
                const resp = await fetch("/rules/pick?" + params.toString(), {
                    headers: { "Accept": "application/json" },
                    credentials: "same-origin",
                });
                if (!resp.ok) throw new Error("HTTP " + resp.status);
                hits = await resp.json();
            } catch (_e) {
                hits = null;
            }
            if (mine !== searchNo) return; // a newer search superseded this one
            list.replaceChildren();
            if (hits === null) {
                hint.textContent = "Search unavailable (offline or index down) — type the ref manually.";
                return;
            }
            if (!Array.isArray(hits) || hits.length === 0) {
                hint.textContent = "No matches — type the ref manually.";
                return;
            }
            hint.textContent = hits.length + " match(es) — or type the ref manually.";
            for (const hit of hits) {
                const item = document.createElement("button");
                item.type = "button";
                item.className = "picker-item";
                item.setAttribute("role", "option");
                item.textContent = hit.name + " (" + hit.source + ")";
                const type = document.createElement("span");
                type.className = "picker-item-type";
                type.textContent = hit.entityType || "";
                item.append(type);
                item.addEventListener("click", () => {
                    applySelection(mode, targetId, hit);
                    closePopover();
                    button.focus();
                });
                list.append(item);
            }
        }
    }

    function applySelection(mode, targetId, hit) {
        const ref = String(hit.ref || "");
        if (!ref.includes("|")) return;
        if (mode === "collect") {
            document.dispatchEvent(
                new CustomEvent("dnd-picker:add", {
                    detail: {
                        ref,
                        name: String(hit.name || ""),
                        source: String(hit.source || ""),
                        entityType: String(hit.entityType || ""),
                    },
                    bubbles: true,
                })
            );
            return;
        }
        let target = null;
        if (targetId.startsWith("name:")) {
            // Fill the FIRST EMPTY input with this name (multiclass rows);
            // fall back to the first input when none is empty.
            const inputs = Array.from(
                document.querySelectorAll('input[name="' + targetId.slice(5) + '"]')
            );
            target = inputs.find((el) => !el.value) || inputs[0] || null;
        } else {
            target = $(targetId);
        }
        if (!target) return;
        if (mode === "append" && target.tagName === "TEXTAREA") {
            const lines = target.value.split("\n").filter((l) => l.trim() !== "");
            if (!lines.includes(ref)) lines.push(ref);
            target.value = lines.join("\n") + (lines.length ? "\n" : "");
        } else {
            target.value = ref;
        }
        target.dispatchEvent(new Event("change", { bubbles: true }));
        target.focus();
    }

    function debounce(fn, ms) {
        let timer = null;
        return function () {
            if (timer) clearTimeout(timer);
            timer = setTimeout(fn, ms);
        };
    }

    function wirePickers() {
        for (const button of document.querySelectorAll("[data-picker]")) {
            if (button.dataset.pickerWired === "1") continue;
            button.dataset.pickerWired = "1";
            button.addEventListener("click", () => openPopover(button));
        }
        document.addEventListener("keydown", (e) => {
            if (e.key === "Escape") closePopover();
        });
        document.addEventListener("click", (e) => {
            if (activePopover && !activePopover.contains(e.target) &&
                !(e.target instanceof Element && e.target.closest("[data-picker]"))) {
                closePopover();
            }
        });
    }

    // --- The encounter/prep page composition list ----------------------

    function wireEncounter() {
        const slot = $("encounter-list");
        if (!slot) return; // not the encounter page
        const hidden = $("encounter-refs");
        let picked = [];

        function render() {
            slot.replaceChildren();
            for (const item of picked) {
                const chip = document.createElement("span");
                chip.className = "encounter-chip";
                chip.textContent = item.name + " (" + item.source + ")";
                const rm = document.createElement("button");
                rm.type = "button";
                rm.className = "encounter-remove";
                rm.setAttribute("aria-label", "Remove " + item.name);
                rm.textContent = "✕";
                rm.addEventListener("click", () => {
                    picked = picked.filter((p) => p !== item);
                    sync();
                });
                chip.append(rm);
                slot.append(chip);
            }
            if (picked.length === 0) {
                const p = document.createElement("p");
                p.className = "hint";
                p.textContent = "Nothing picked yet — search monsters and items, or leave empty for a blank prep page.";
                slot.append(p);
            }
        }

        function sync() {
            // Only refs; the server re-resolves every one against the
            // index (get_by_ref) — unknown refs are rejected there.
            const seen = new Set();
            const refs = [];
            for (const item of picked) {
                if (seen.has(item.ref)) continue;
                seen.add(item.ref);
                refs.push(item.ref);
            }
            hidden.value = JSON.stringify(refs);
            render();
        }

        document.addEventListener("dnd-picker:add", (e) => {
            const d = e.detail || {};
            if (picked.length >= 50) return; // server cap; keep the list honest
            picked.push({ ref: String(d.ref || ""), name: String(d.name || ""), source: String(d.source || "") });
            sync();
        });

        // Manual "add by ref" input — manual entry stays first-class; the
        // server re-resolves the ref against the index like every other.
        // (Wired here, not inline in the template: the CSP is
        // script-src 'self' — inline scripts would not run.)
        const manual = $("encounter-manual-ref");
        if (manual) {
            const add = () => {
                const raw = (manual.value || "").trim();
                if (!raw) return;
                const parts = raw.split("|");
                if (parts.length !== 2 || !parts[0].trim() || !parts[1].trim()) {
                    manual.setCustomValidity("a ref is name|source");
                    manual.reportValidity();
                    return;
                }
                manual.setCustomValidity("");
                manual.value = "";
                document.dispatchEvent(
                    new CustomEvent("dnd-picker:add", {
                        detail: {
                            ref: raw,
                            name: parts[0].trim(),
                            source: parts[1].trim(),
                            entityType: "manual",
                        },
                        bubbles: true,
                    })
                );
            };
            manual.addEventListener("keydown", (e) => {
                if (e.key === "Enter") {
                    e.preventDefault();
                    add();
                }
            });
            manual.addEventListener("change", add);
        }

        sync();
    }

    document.addEventListener("DOMContentLoaded", () => {
        wirePickers();
        wireEncounter();
    });
}());
