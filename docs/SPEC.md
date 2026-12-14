# dnd-companion: Product Spec

> This is the **living product specification** for dnd-companion: what to
> build, hard constraints, architecture guidance, security requirements, and
> acceptance criteria. Session M0 committed this sanitized copy to the repo
> from the private seed document; from now on this file is the single source
> of truth for all sessions. It is public: real deployment values (the actual
> public hostname, LAN addresses, tokens) live only in the gitignored
> `.env` and `docs/DEPLOYMENT.local.md` (template:
> `docs/DEPLOYMENT.local.md.example`) — placeholder domains and addresses
> appear here instead.

---

## 1. Product and build process

**dnd-companion** is a self-hosted web application for playing D&D 5e (2014 rules) and D&D 5.5e (2024 rules). It orchestrates existing self-hosted tools (5e.tools for rules documentation, SilverBullet for notes) around a custom core: a character sheet dashboard with an integrated, rules-aware AI assistant.

The build is organized as **seven build sessions** (M0: architecture and bootstrap; M1-M6: one per milestone in §10), **each followed by a dedicated review session**. Every session runs fresh, with its own short session prompt; this spec is the shared source of truth between sessions. Session prompts define the scope of one session; this spec defines the product.

## 2. Hard constraints (non-negotiable)

- **Small trusted group**: the owner plus a handful of invited friends, publicly reachable at a single public hostname (placeholder in this repo: `https://dnd.example.com`) through the existing reverse proxy. Authentication is mandatory; accounts are invite-only (no open registration). Characters and chat history are isolated per user; the campaign notes space is shared by the group.
- **Offline-capable frontend.** After the first successful load, the app must remain usable in the browser when the client loses internet: a service worker caches the app shell and assets, the last-loaded character sheet is available locally, and offline edits queue in the browser and sync when the connection returns. Server-dependent features (AI chat, docs search, notes) show a clear offline state instead of failing. No CDN links, no web fonts; vendor all frontend assets.
- **Rootless Podman** deployment (quadlet units preferred, `podman-compose` file as alternative). No Kubernetes, no Docker.
- **5e.tools (2014 and 2024 editions) and SilverBullet must remain independently updatable** without touching the dnd-companion app, and the dnd-companion app must survive their updates without data loss (§7.3).
- **AI is a connection, not a component.** For v1 the only backend is the homelab's Ollama. The app connects to it; it never bundles or downloads models and never calls a cloud AI API. The endpoint is configurable via the environment (the real local-development address must never be committed — see the open-source bullet below and `docs/DEPLOYMENT.local.md`), and is never exposed to the browser: all AI traffic flows through the dnd-companion app. Open WebUI and the Mistral API are **possible future backends, explicitly out of scope for v1**; the LLM client trait (§5.5) must make adding an OpenAI-compatible backend a new implementation, not a redesign.
- **Public open-source project on GitHub.** Source code, issues, milestones, and CI (GitHub Actions running `fmt`/`clippy`/`test`/`audit` on every push) live in a public repository. Pick a license (MIT or Apache-2.0) and apply it from the first commit. The repo must contain **no private information**: no LAN IPs, no personal hostnames (e.g. the real deployment domain), no home-network ports beyond the documented configurable defaults, no tokens, no real user data. Deployment-specific values live in a gitignored `.env`; commit `.env.example` with generic placeholders. Run a secret/privacy scan (gitleaks plus a manual pass for IPs and personal domains) before the first public push and in CI.
- **No dice integration.** The user rolls physical dice. Do not build dice rollers, dice sound effects, or dice notation parsing anywhere in the product.
- **User data in plain text.** Character sheets export/import as JSON; notes are markdown files on disk (owned by SilverBullet). No opaque binary formats.

## 3. System components

| Component | What it is | Update mechanism |
| --- | --- | --- |
| **dnd-companion** (you build this) | Rust web app: dashboard, character sheets, AI orchestration, rules index, reverse-proxy/iframe host | Rebuild container image from git |
| **5e.tools 2024** | Static site from `https://github.com/5etools-mirror-3/5etools-src.git` (+ `5etools-img` into `img/`) | `git pull` in the cloned volume |
| **5e.tools 2014** | Static site from `https://github.com/5etools-mirror-3/5etools-2014-src.git` (+ `5etools-2014-img`) | `git pull` in the cloned volume |
| **SilverBullet** | Official `zefhemel/silverbullet` server container (repo: `silverbulletmd/silverbullet`), space bind-mounted to a host folder | Pull new image tag |
| **silverbullet-mcp** | Community MCP server (`Ahmad-A0/silverbullet-mcp`) bridging the SilverBullet space for AI tool access, token-authenticated, running alongside SilverBullet | Pull new image tag |
| **Ollama** | External, already running in the homelab. Connection only. (Open WebUI / Mistral API: possible future backends, not v1.) | Not managed by this project |

Notes on 5e.tools: it is a static site with no server-side component. The Node build steps (service worker, SEO pages) are optional and can be skipped for this deployment. The site's content lives in structured JSON files under `data/` (spells, monsters, items, classes, etc., each entity with `name`, `source`, `entries`, and rendering tags like `{@dice ...}`); this is the raw material for the rules index (§5.3).

Notes on SilverBullet: the server exposes a small file-CRUD HTTP API: `GET`/`PUT` on `/<page>.md` with `Content-Type: text/markdown`, authenticated with `Authorization: Bearer <token>` (the `SB_AUTH_TOKEN` environment variable). There is no append or patch operation: to update a page, read it, merge, and write it back, re-reading immediately before writing to avoid clobbering concurrent edits.

## 4. Product requirements

### 4.1 Dashboard layout

- **Main window: the active character sheet.** Each user has their own characters and switches between them instantly.
- **Docs side panel**: embedded 5e.tools viewer with a toggle between the 2014 and 2024 editions, plus a quick-search box that jumps to an entry. Opens/closes independently.
- **Notes side panel**: embedded SilverBullet. Opens/closes independently.
- **Floating AI chat window**: draggable/resizable overlay, collapsible to a button. Opens/closes independently.
- Panel open/closed state and sizes persist (localStorage is fine).
- Embed 5e.tools and SilverBullet via iframes, with the dnd-companion reverse-proxying both under its own origin (`/docs/2014/`, `/docs/2024/`, `/notes/`) so friends only ever need the one public hostname. Verify 5e.tools asset paths work under a subpath (its URLs are mostly relative); if anything breaks, fall back to dedicated subdomains routed by the reverse proxy. Do not rebuild their UIs and do not require script access into the iframes; all interaction is via URLs and APIs.

### 4.2 Character creation with AI assist

- A guided wizard: ruleset (2014/2024) → species/race → class → background → ability scores (standard array, point buy, manual) → skills → equipment → spells (if a caster) → free-form details.
- At each step, an **AI agent** offers grounded suggestions (e.g., thematic species/class combos, spell shortlists) retrieved from the rules index, each with a citation. The user always confirms or overrides each choice; the AI never writes the sheet directly.
- A fully manual path (no AI) must exist and stay first-class, because the app must work when Ollama is unreachable.

### 4.3 Character sheet: semi-automated

- Derived values are computed (proficiency bonus, ability modifiers, spell save DC, spell slots per class level, carrying capacity if cheap to compute), with a clear visual distinction between computed and manual fields.
- **Every field is manually overridable**, and an override is visibly flagged (e.g., an "edited" marker with a tooltip showing the computed value).
- **A character is strictly one ruleset** (2014 or 2024), chosen at creation and immutable afterwards; no mixed-ruleset characters. Where the rulesets differ (e.g., species stats, background rules, spell slot tables), the sheet follows the character's ruleset. The docs panel's 2014/2024 toggle is independent of the character and defaults to the active character's ruleset. Encode only the differences you can source from the indexed data; leave anything ambiguous as a manual field rather than guessing.
- No dice buttons, no attack-roll automation. An attack row may show a static computed bonus; rolling is the user's business.

### 4.4 Import / export

- Export: download as versioned JSON (`schemaVersion`, `ruleset`, abilities, class levels, features with `name|source` references, spells, inventory, notes). Also a human-readable markdown rendering (nice for archiving in SilverBullet).
- Import: strict validation (schema check, unknown fields rejected or quarantined with warnings, size limits), then a preview diff before committing. Imported data is untrusted input (§8).
- Round-trip lossless: export → import → export must be byte-identical for the same sheet.

### 4.5 AI chat, aware of docs and the sheet

- The chat always has the **active character sheet** in context (compact, structured, not the raw JSON dump).
- Rules questions go through retrieval over the rules index (§5.3); answers must cite sources, and each citation is a clickable deep link that opens the docs side panel on that 5e.tools entry (5e.tools supports hash-based deep links; generate them from `name|source`).
- The AI can propose **sheet edits as structured patches** (e.g., "add spell X", "level up to 5") shown as a diff the user approves or rejects. Never auto-apply.
- Conversation history is stored locally (SQLite) and searchable.
- Graceful degradation: if the AI endpoint is down, the chat shows a clear offline state and the rest of the app is unaffected.

### 4.6 Notes integration (SilverBullet + MCP)

- **The AI assistant has access to the notes** through the `silverbullet-mcp` server (§3). Expose note tools to the LLM via tool calling: `search_notes`, `read_note`, `write_note` (plus `search_rules` and `propose_sheet_patch`, see §5.5); the dnd-companion executes the tool calls, never the model.
- The notes space is the group's shared campaign space. Use it as the session journal: e.g., a command "journal this session" that writes/updates a dated markdown page with a summary of the chat and sheet changes.
- Optional setting: mirror each character sheet as a markdown page in the space (SilverBullet pages are plain files, so this doubles as a human-readable backup).
- Keep the space layout simple and documented (`journal/`, `characters/`).

## 5. Architecture guidance

### 5.1 Stack

- **Backend: Rust.** `axum` + `tokio` as the single async runtime. `sqlx` with SQLite for app data (characters, chat history, index). `serde`/`serde_json` with typed models for the sheet schema; use `jsonschema` or hand-written validators for import.
- **Frontend: server-rendered HTML + HTMX** (templates via `askama` or `maud`), with a small amount of vanilla JS for the panel layout, floating chat, drag behavior, service-worker caching, and the offline edit queue. No SPA framework, no build toolchain beyond `cargo`. All assets vendored under `static/`.
- **Errors:** `thiserror` for library-style error types per component, `anyhow` at the binary edge. No `unwrap`/`expect` outside tests.
- **Config:** a `Config` struct loaded from a file + environment overrides (`.env.example` committed): AI endpoint URL and model name, SilverBullet URL and auth token, 5e.tools ports, data paths. No hard-coded endpoints.

### 5.2 Workspace layout

```
dnd-companion/
  crates/
    dnd-companion-core/    # domain: sheet model, derived-stat engine, schema, import/export. No I/O.
    dnd-companion-index/   # 5etools JSON parsing, chunking, FTS5 + optional embeddings
    dnd-companion-ai/      # LLM client port (trait), Ollama impl, prompt assembly, patch proposals
    dnd-companion-notes/   # SilverBullet access: API client and silverbullet-mcp client port + impl
    dnd-companion-http/    # axum routes, HTMX templates, static assets, iframe/proxy wiring
    dnd-companion-app/     # thin binary: config, wiring, tracing
  deploy/              # quadlets, compose alternative, .env.example, update.sh, backup notes
  docs/ARCHITECTURE.md
```

- `dnd-companion-core` must be pure and fully unit-testable without network, files, or tokio.
- External systems (LLM, notes, clock) sit behind traits in the crate that owns them; the app injects implementations.

### 5.3 Rules index (how the AI "knows" the docs)

- At startup or on demand, parse the 5etools `data/*.json` files from both cloned volumes. Ingest through a source-provider abstraction (a configured list of directories, each tagged with a ruleset) so homebrew folders can be added later without touching ingestion code (§12).
- Index at **entity granularity** (one spell/monster/item/class feature = one document), keyed by `name|source` and tagged with ruleset (2014/2024) and entity type.
- Store a plain-text rendering (strip `{@...}` rendering tags to their display text) for search and LLM context, plus the deep-link hash for citations. 5e.tools builds hashes as `encodeArrayForHash(name, source)`, e.g. `spells.html#fireball_phb` (verified in the deployed site source: parts are percent-encoded lowercased and joined with `_`; corrected in M3 from an older `|`-separator example that the current 5e.tools cannot resolve — see docs/SESSIONS/M3.md); the optional SEO build additionally produces slug pages like `spells/fireball-phb.html`. Use the hash form so deep links work without the SEO build.
- Search: SQLite FTS5 as the baseline (works fully offline, zero dependencies). Optionally, if an embeddings endpoint is configured, add vector search via Ollama's embedding API with a local vector table; FTS5 remains the fallback so the feature degrades gracefully.
- Re-indexing is a manual command/endpoint (run after updating 5e.tools); it is incremental where cheap, full rebuild where simpler. Show index status (counts, last build) in a small admin view.

### 5.4 Deployment (rootless Podman)

- One podman network for the stack. The dnd-companion app, 5e.tools static servers (a tiny static file server, e.g. the dnd-companion itself or a minimal static container), and SilverBullet each run as containers; Ollama is reached over the LAN at its host IP (it is not in this podman instance, do not try to resolve it by container name).
- Suggested published ports (all configurable; documented defaults per the M0 decision — real values may differ and live in the gitignored deployment notes): dnd-companion `8088`, 5e.tools 2014 `8090`, 5e.tools 2024 `8091`, SilverBullet `8092`, silverbullet-mcp `8093`. These stay LAN-only; the public path is the reverse proxy.
- **Public access:** the existing reverse proxy (public VPS, wildcard certificate for the placeholder `*.example.com` domain, WireGuard tunnel into the homelab) gets a new vhost (placeholder: `dnd.example.com`) routing to the dnd-companion over the tunnel. HTTPS terminates at the proxy; the dnd-companion trusts `X-Forwarded-*` headers, issues `Secure` cookies, and generates absolute URLs for the public hostname. Friends only ever see the public hostname; the embedded docs and notes panels are proxied by the dnd-companion (§4.1). Commit a vhost **template** with placeholder domains in `deploy/`; the real vhost with the actual hostname stays on the proxy host and never enters the repo.
- Volumes: named volumes (or bind mounts) for the two 5e.tools git clones; bind mounts for the SilverBullet space and dnd-companion data (SQLite + exported sheets), so user data survives container replacement and is trivially backup-able.
- Quadlet `.container` units in `deploy/quadlet/` with healthchecks, plus `deploy/compose.yaml` as an alternative. Rootless, `--userns=keep-id` where bind-mount permissions require it.
- `deploy/update.sh`: pulls new 5etools git mirrors, pulls SilverBullet image, rebuilds dnd-companion, triggers re-index, restarts units in dependency order, and verifies health. Document the procedure in the README, including how to roll back (git checkout previous tag / previous image digest).

### 5.5 AI client

- Implement against **Ollama's native API** (`/api/chat`, `/api/embed`) only, for v1. The client sits behind an `LlmClient` trait so an OpenAI-compatible backend (Open WebUI, Mistral API) can be added later as a new implementation without touching prompt assembly, tool calling, or the UI. Streaming responses for the chat UI. (Correction, M4 live-verified: the batch embeddings endpoint is `/api/embed` — plural `embeddings` in the response; the legacy `/api/embeddings` takes a single string and answers a singular `embedding`.)
- **Model capability:** tool calling requires a model with the `tools` capability in Ollama. The homelab's `gemma4:12b` has it (Gemma 3 did not); still, make the model name configurable, probe the capability at startup, and degrade to a no-tools prompt (rules context injected without tool calls) for models without it.
- Prompt assembly lives in `dnd-companion-ai`: system prompt (role: rules-literate D&D assistant, no dice rolling, cite sources), compact character sheet block, retrieved rules chunks with citations, conversation history window.
- **Tool calling:** expose a small, fixed tool set to the model (`search_rules`, `search_notes`, `read_note`, `write_note`, `propose_sheet_patch`). The dnd-companion runs the tool-call loop, executes tools against the rules index and the silverbullet-mcp server, and feeds results back to the model. Note writes and sheet-patch proposals require explicit user approval in the UI before anything is applied. All tool inputs and results are size-capped.
- All AI calls have timeouts and are non-fatal on failure.

### 5.6 Development environment

- Development happens locally inside a **distrobox** container on the developer's machine. Podman runs on the host: every podman invocation from inside the container must go through `distrobox-host-exec podman ...`.
- Provide a `justfile` (or Makefile) with recipes for build, test, run, image build, stack up/down, and update. Recipes detect whether they run inside distrobox and prefix podman commands with `distrobox-host-exec` accordingly, so the same recipes work locally and in CI.
- Document the distrobox setup (Rust toolchain, cargo plugins, editor integration) in the README's development section.

## 6. UI quality bar

- Clean, readable, print-friendly character sheet (the user will look at it constantly at the table). Dark theme default is welcome.
- Keyboard-friendly: everything reachable without a mouse except dragging the chat window.
- The docs and notes iframes must restore their last URL when the panel is reopened (persist per session).
- Works well on a laptop; do not break on a tablet-width screen.

## 7. Operational requirements

### 7.1 Offline-browser verification

- The README must include this acceptance procedure: load the app once over the network, then take the browser offline (DevTools offline mode or disconnect the client), and (1) reload the page: the app shell loads from the service worker, (2) open and edit the locally cached character sheet, (3) reconnect and confirm queued edits sync without loss or conflict corruption, (4) server-dependent panels (AI chat, docs search, notes) show a clear offline state instead of failing silently. Separately, with a browser on the LAN and the WAN down, AI chat must still work because Ollama is local to the network.

### 7.2 Backups

- Document what to back up: the dnd-companion data bind mount, the SilverBullet space, and nothing else (everything else is reproducible). Note that 5e.tools clones and container images are re-downloadable.

### 7.3 Updatability contract

- 5e.tools and SilverBullet updates must never require changes to the dnd-companion app: the index tolerates new/changed entities (re-index), and the UI treats both as opaque embedded sites.
- Conversely, a dnd-companion update must not touch the 5e.tools clones or the SilverBullet space.

## 8. Security requirements (apply throughout, then verify)

Generate all code to prevent the top security weaknesses listed in CWE. In particular, for this project:

- **CWE-78 (OS command injection):** no shell invocation with user-controlled data anywhere. If you must shell out (you should not need to), use `std::process::Command` with fixed argv, never a shell string.
- **CWE-259 / CWE-798 (hard-coded credentials):** no secrets in code or images. SilverBullet token and any app token come from the env file. Commit `.env.example` with placeholders only.
- **CWE-94 (code injection):** imported character JSON is untrusted. Strict schema validation, size limits, no `eval`-style deserialization, no template injection from imported strings. Never render imported HTML as HTML; escape everything.
- **CWE-330 (weak randomness):** any id/token generation uses a CSPRNG (`rand` with `OsRng` or equivalent), never time-based or ad-hoc schemes.
- **Path traversal:** any static file serving (5e.tools volumes, exports) must canonicalize paths and reject anything outside the served root. Same for any path built from sheet names or imported fields.
- **SSRF:** the app only calls the AI and SilverBullet endpoints from config. No endpoint is user-controllable via the UI, and the chat cannot make the server fetch arbitrary URLs.
- **Exposure and auth:** the app is publicly reachable, so authentication is mandatory: invite-only accounts (the owner creates users), Argon2-hashed passwords, server-side sessions with `HttpOnly` + `Secure` + `SameSite=Lax` cookies, CSRF tokens on every HTMX form post, login rate limiting with lockout, and strict per-user data isolation (characters, chat history). The SilverBullet and MCP tokens live only in the dnd-companion's environment; the browser never sees them. Trust `X-Forwarded-*` headers only as coming from the reverse proxy.
- **Open-source hygiene:** the repo is public. No LAN addresses, private hostnames, home-network ports beyond the documented configurable defaults, tokens, or personal data may appear in code, docs, commit messages, or issues. Keep the reverse-proxy vhost as a placeholder-domain template (§5.4). Add gitleaks (or equivalent) to CI and run it before the first push.
- **Container hygiene:** non-root user in the dnd-companion image, read-only rootfs where practical, no `--privileged`, pinned image tags (digests for third-party images in the update script).

**Self-review loop (mandatory):** after you consider the implementation complete, (1) review your own code against the list above and against input handling in every route, (2) write down the problems found, (3) fix them, and (4) repeat at least once more, showing the critique explicitly before the fixes. In the multi-session workflow, run this loop at the end of each milestone session, scoped to that milestone's code; the review session then verifies independently. Then run and act on: `cargo fmt`, `cargo clippy -- -D warnings`, `cargo audit` / `cargo deny check`, and a static analysis pass (e.g. Semgrep or CodeQL) if available in the environment.

## 9. Testing

- `dnd-companion-core`: unit tests for derived stats per ruleset (2014 vs 2024 differences), point-buy validation, import/export round-trip, schema rejection cases (malformed, oversized, unknown fields).
- `dnd-companion-index`: golden tests for entity extraction from a small fixture of 5etools JSON (include a tiny trimmed fixture in-repo; never commit the full data), tag-stripping, deep-link generation.
- `dnd-companion-ai`: tests against a mock LLM server (e.g. `wiremock`): prompt assembly contents, patch-proposal parsing, timeout and error paths.
- One end-to-end smoke test (or scripted manual procedure) covering the offline acceptance flow in §7.1.

## 10. Milestones

1. **M1, Skeleton + deployment:** workspace, quadlets/compose, SilverBullet and both 5e.tools editions served and embedded as panels (dnd-companion-proxied under one origin), invite-only auth, reverse-proxy vhost template, config plumbing, healthchecks. No AI yet.
2. **M2, Character domain:** sheet model, manual creation, derived stats, dashboard sheet UI, import/export.
3. **M3, Rules index:** 5etools JSON ingestion, FTS5 search, docs-panel deep links, re-index command.
4. **M4, AI:** chat UI, Ollama client, tool-calling loop, sheet-aware context, citations, creation wizard assist, approved patch proposals.
5. **M5, Notes + AI polish:** silverbullet-mcp integration and note tools in the chat, journaling command, markdown sheet mirror, offline-browser acceptance pass, security self-review loop, docs finalization.
6. **M6, Extensions (see §12):** encounter/prep view, homebrew drop-folder ingestion, chat-triggered note snippets, automatic re-index detection.

Each milestone is implemented in its own build session and followed by a dedicated review session. Every milestone ends with a runnable app and a passing `cargo fmt`/`clippy`/`test` run.

## 11. Out of scope (do not build)

- Dice rolling of any kind.
- Open self-registration, roles or permissions beyond owner vs. friend, or per-user notes spaces.
- Initiative/combat tracking, VTT maps, token management.
- Cloud AI providers in v1 (Open WebUI and the Mistral API are future backends; only the `LlmClient` trait seam is built now), internet-dependent features.
- Rebuilding or forking the 5e.tools or SilverBullet UIs.

## 12. Planned extensions (design for them from day one, implement in M6)

All of these will be implemented eventually. They are not v1 scope, but the architecture must make each one a natural extension rather than a redesign:

- Encounter/prep view: pick monsters and items from the index into a per-session markdown page. (Seam: the index exposes a reusable query API; views live in the HTTP crate and never touch ingestion.)
- Homebrew support: 5e.tools supports homebrew JSON; allow the index to ingest a homebrew drop-folder. (Seam: the source-provider list in §5.3.)
- Chat-triggered note snippets ("save this to notes"). (Seam: a small command registry in the chat UI instead of hard-coded actions.)
- Automatic re-index detection after `update.sh` runs. (Seam: re-index as an idempotent command with a content fingerprint, §5.3.)

In `docs/ARCHITECTURE.md`, an "Extension points" section maps each of these to the seam it plugs into.

## 13. References

- 5e.tools install guide (download/build/serve/update, Docker section): https://wiki.tercept.net/en/5eTools/InstallGuide
- 5e.tools source mirrors: https://github.com/5etools-mirror-3/5etools-src and https://github.com/5etools-mirror-3/5etools-2014-src (plus the matching `-img` repositories)
- SilverBullet (docs and repo): https://silverbullet.md/ and https://github.com/silverbulletmd/silverbullet
- silverbullet-mcp (MCP server for SilverBullet): https://github.com/Ahmad-A0/silverbullet-mcp
- Ollama API: https://github.com/ollama/ollama/blob/main/docs/api.md
- Podman docs: https://docs.podman.io/

## 14. Definition of done (final product acceptance, after M6 and its review)

This is the product-level acceptance list, verified at the end of the whole build. It is not the workload of any single session; each session has its own smaller definition of done in its session prompt.

- `ARCHITECTURE.md` with component diagram and ADRs committed.
- All §4 features working; §7.1 offline-browser procedure passes verbatim; auth and per-user isolation verified.
- `cargo fmt` clean, `cargo clippy -- -D warnings` clean, `cargo test` green, `cargo audit` clean.
- Security self-review loop (§8) executed and documented.
- Repo is publication-ready: license present, gitleaks and manual privacy scan pass, no LAN addresses or personal domains anywhere in code, docs, or history.
- README covers: first provisioning, everyday start/stop, updating each component, backups, offline verification.
