# dnd-companion

A self-hosted web application for playing D&D 5e (2014 rules) and D&D 5.5e
(2024 rules): a character-sheet dashboard with an integrated, rules-aware AI
assistant, embedding the 5e.tools documentation sites and a SilverBullet notes
space as panels. Built with Rust, axum, HTMX, and SQLite.

**Status:** M6 — extensions (the final planned milestone). The full stack
runs: character sheets, the rules index, the AI assistant with tool
calling and approval-gated proposals, the notes integration
(search/read through silverbullet-mcp, approval-gated note writes, the
journal command, the markdown sheet mirror), and the M6 extensions (the
encounter/prep view, homebrew drop-folder ingestion, chat commands,
index-backed pickers, the docked chat option). The product spec lives in
[`docs/SPEC.md`](docs/SPEC.md), the architecture (with ADRs and the threat
model) in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), and per-milestone
build logs in [`docs/SESSIONS/`](docs/SESSIONS) (the M5 one documents the
verification evidence for everything below).

## Development

Requirements: a Rust toolchain (pinned in `rust-toolchain.toml`; rustup
installs it automatically on first use) and [`just`](https://github.com/casey/just)
as the recipe runner.

```
just build       # build all crates
just test        # run the test suite
just run         # host-binary mode (loads the repo-root .env)
just fmt / fmt-check / clippy
just dev         # ONE COMMAND: full local stack (containers + app), see below
just dev-init    # first-run init: owner account + rules re-index
just dev-down    # tear the dev stack down (data is preserved)
just image       # build the app container image (git-SHA-stamped)
just update      # run deploy/update.sh (pull, rebuild, restart, verify)
```

### One-command local dev (`just dev`)

Local dev is no more complicated than production (issue #63): the
auxiliaries (both 5e.tools static sites, SilverBullet, silverbullet-mcp)
run as containers and the app runs as a container too, all from the
tracked `deploy/compose.yaml`. From a fresh clone:

```console
just dev          # generates deploy/.env on first run, builds the image
                  # if stale, brings the stack up, waits for health,
                  # prints the URL (http://127.0.0.1:8088/)
just dev-init    # creates the owner account (password printed) + re-indexes
```

It works from inside a distrobox **and** from a plain host shell: the
justfile detects distrobox by the `$container`/`$DISTROBOX` markers and
routes podman through `distrobox-host-exec` only then (`just podman-which`
shows the resolved command).

Details worth knowing:

- **Two env files, on purpose.** `just dev` generates/refreshes the
  *container-mode* `deploy/.env` from `deploy/.env.example`
  (`DND_HTTP_ADDR=0.0.0.0:8088`, `DND_DATA_DIR=/var/lib/dnd-companion`,
  `DND_STACK_DIR=$HOME/dnd-stack`) and never reads the repo-root `.env`
  that `just run` (host-binary mode) loads. Feeding the host-dev `.env` to
  the containers crashes the app against paths that do not exist in the
  image (exit-1 crash loop, SQLite "unable to open database file").
- **Machine-neutral tracked files.** Every compose host path derives from
  the single `DND_STACK_DIR` key; no local edits to tracked files, ever.
  Experiments go in the untracked `deploy/compose.local.yaml`
  (`-f deploy/compose.yaml -f deploy/compose.local.yaml`), which is
  gitignored precisely because it contains private host paths.
  `deploy/update.sh` merges the override automatically when the file
  exists, so an override-enabled stack (e.g. a homebrew mount) survives
  updates instead of failing the re-index step.
- **Distrobox path visibility.** Podman executes on the *host*; a path
  created inside the distrobox is container-local and invisible to it.
  Only host-visible paths work for bind mounts — which is why the local
  layout lives under `$HOME` (`DND_STACK_DIR=$HOME/dnd-stack`) and why no
  recipe ever hardcodes a home path.
- **DAC trap (700-mode `$HOME`).** Rootless containers map subordinate
  UIDs that cannot traverse a mode-700 home: bind mounts under it fail
  with EACCES even though the files are world-readable. `just dev` warns
  with the fix (chmod 755 `$HOME`, or move `DND_STACK_DIR`).
- **SELinux stale-label trap.** `:z` relabeling runs only at container
  start, so content swapped under a running stack keeps stale labels and
  the docs containers 403. `just dev` always recreates
  (`--force-recreate`); if you swap 5etools content under a manually
  started stack, recreate it too.
- **Proxied panels degrade gracefully.** If a backend container is down,
  the docs/notes panels show a "Backend not running — start the stack
  with `just dev`" page instead of a raw 502 inside the iframe.

**SilverBullet one-time quickstart (local):** open the published
SilverBullet port (`http://127.0.0.1:8092/`) — a fresh space redirects to
`/.setup/` (expected, not a bug): create the admin account, create the
campaign space with **prefix `/notes`**, then issue a Dashboard API token
and set it as `SB_AUTH_TOKEN` **and** `DND_SILVERBULLET_AUTH_TOKEN` in
`deploy/.env` (and the MCP token pair likewise). Recreate the stack
(`just dev`) so the app and silverbullet-mcp pick the tokens up. The
notes panel (`N`) and the AI note tools work from then on.

### Running the app binary directly (host mode)

`just run` starts only the app (`cargo run`) — the docs and notes panels
show their "backend not running" state unless the auxiliaries are up
(`just dev`). It loads the repo-root `.env` + environment overrides; see
`deploy/.env.example` for every key. First account:

```console
printf 'choose-a-long-password\nchoose-a-long-password\n' \
  | cargo run --release --package dnd-companion-app -- create-owner <name>
```

Accounts are invite-only (owner CLI; no registration route exists).

### Distrobox setup (spec §5.6)

Development happens inside a [distrobox](https://distrobox.it/) container on
your dev machine while podman stays on the host. One-time setup:

```console
# on the host
distrobox create --name dnd-dev --image fedora:latest
distrobox enter dnd-dev
```

Inside the distrobox:

- **Rust toolchain**: install [rustup](https://rustup.rs/). The repo pins the
  exact toolchain in `rust-toolchain.toml` and rustup installs it
  automatically on the first `cargo` invocation; when bumping it, keep
  `rust-toolchain.toml` and `.github/workflows/ci.yml` in sync.
- **Cargo plugins**: `rustfmt` and `clippy` ship as pinned toolchain
  components; `cargo-deny` provides the same advisory/ban/license/source
  checks CI runs (`cargo install cargo-deny` or your package manager);
  `just` is the recipe runner (`dnf install just`); `sqlx-cli`
  (`cargo install sqlx-cli --no-default-features --features sqlite`)
  refreshes the committed `.sqlx` offline query metadata after changing
  queries or migrations: `DATABASE_URL=sqlite:///tmp/prepare.db cargo sqlx
  prepare --workspace` (migrations applied first via `sqlx migrate run`).
- **Editor**: use [rust-analyzer](https://rust-analyzer.github.io/). Because
  distrobox shares `$HOME` with the host, a host-side editor sees the repo
  and the same rustup toolchains; alternatively run the editor inside the
  distrobox and export it to the host with `distrobox-export`.
- **Podman**: podman runs on the host, so every podman call from inside the
  distrobox goes through `distrobox-host-exec podman …`. The justfile
  detects this automatically — `just podman-which` prints the command it
  will use.

## Using the app

- **Dashboard** (`D`, `N`, `C` toggle the panels): the active character
  sheet in the middle; the docs panel (2014/2024 toggle, quick search with
  hash deep links); the notes panel; the floating AI chat. Panels
  drag-resize from their inner edge (the ± buttons and arrow keys on the
  handle remain the keyboard paths), sit flush to the viewport edge, and
  can be moved left/right (⇄).
- **Character sheets**: fully manual creation and editing; computed values
  are visually distinct and every one is overridable. The standard-array
  method constrains the six scores to the array, one value each. Import
  and export as JSON (lossless) or markdown.
- **AI assistant** (M4): grounded in the rules index with clickable
  citations; proposes sheet changes as diffs, applied only on explicit
  approval. Optional vector search: `DND_LLM_EMBEDDINGS_ENABLED=true`.
- **Notes** (M5): the chat's `search_notes`/`read_note` tools run live
  against the campaign space through silverbullet-mcp. **Every note write
  is approval-gated**: a `write_note` tool call, the **"Journal this
  session"** button (a dated digest of the conversation and its sheet
  changes, appended as a session section), and the sheet pane's
  **"Mirror to notes"** button each create a proposal card with a
  before/after preview — nothing is written to the space until you
  approve it; rejecting writes nothing, and a page that changed since the
  proposal is surfaced as a conflict, never silently overwritten. The
  space layout stays simple: `journal/YYYY-MM-DD.md` pages and
  `characters/<slug>.md` mirrors.
- **Extensions** (M6):
  - **Encounter prep** (the sheet pane's **Prep** button): pick monsters
    and items from the rules index (or add any indexed `name|source`
    manually) into a per-session markdown page proposed as
    `encounters/YYYY-MM-DD-<title>.md` — a note-write proposal you
    approve, exactly like journal/mirror. Entity names come
    canonicalized from the index (unknown refs are rejected); the page
    lists names and sources only — no dice, ever.
  - **Index-backed pickers**: on the character form, the "☰ Pick"
    buttons search the rules index (ruleset-scoped to the character's
    ruleset) and fill `name|source` refs into species, background,
    class, spells, and features. The picker is an accelerator — free
    text stays fully available, and an empty or unreachable index just
    means "type the ref manually".
  - **Chat commands** (type `/help` in the chat): `/journal` (the same
    command the button runs), `/save [title]` (propose the last
    assistant reply as `snippets/YYYY-MM-DD-<title>.md` — a gated
    note-write), and `/help`. Commands are deterministic app actions;
    the model cannot register or run them.
  - **Docked chat** (the chat header's **⬓ Dock** button): render the
    chat as a third side panel with the same side/resize machinery as
    docs/notes; the floating window stays the default and the choice is
    remembered per browser.
  - **Homebrew drop folder**: ingest a folder of 5etools-format homebrew
    JSON by adding one config entry — `DND_RULES_SOURCES_EXTRA` in
    `deploy/.env` (see `deploy/.env.example` and the commented mount in
    `deploy/compose.yaml`) — then re-index. No ingestion-pipeline changes are needed for homebrew
    (the only M6-era ingestion-crate changes are the shared identity-field
    hardening and the extraction-v3 fingerprint salt); remove the entry and
    re-index to purge the homebrew entities.
  - **Automatic re-index detection**: re-index is fingerprint-keyed and
    idempotent — `deploy/update.sh` invokes it after every update; an
    unchanged index is a no-op, changed content (or a changed
    extraction version) rebuilds.

## Deployment and privacy

This is a **public open-source project**: no private information (LAN
addresses, personal hostnames, tokens, real user data, **or private
filesystem paths**) may be committed anywhere — code, docs, commit
messages, or issues. CI runs gitleaks on every push; the project's
privacy discipline additionally greps diffs for host paths (gitleaks does
not catch those).

Deployment-specific values live in:

- a gitignored `.env` — copy the template `deploy/.env.example`
  (generic placeholders only);
- gitignored `docs/DEPLOYMENT.local.md` — copy the committed template
  `docs/DEPLOYMENT.local.md.example` and fill in the real hostname, LAN
  endpoints, and ports.

### Stack layout (rootless Podman, spec §5.4)

```
/opt/dnd-companion/            # suggested deployment root (DND_STACK_DIR default)
├── .env                       # gitignored; copy of deploy/.env.example
├── src/                       # git checkout of this repository
├── data/                      # dnd data bind mount (SQLite + exports)
├── silverbullet-space/        # the group's notes (bind mount)
├── 5etools-2014/              # git clone (read-only for containers)
├── 5etools-2024/              # git clone (read-only for containers)
└── rollback/                  # update.sh digests + git SHAs for rollback
```

(For the local dev stack, `just dev` sets `DND_STACK_DIR=$HOME/dnd-stack`
with the same sub-layout; everything below applies identically.)

Five containers on one rootless Podman network (quadlet units in
`deploy/quadlet/` are the production path; `deploy/compose.yaml` is the
local/compose path):

| Container | Image | LAN port | Notes |
| --- | --- | --- | --- |
| dnd-companion | built from git (`just image`) | 8088 | app; healthcheck `dnd-companion healthcheck` |
| 5etools-2014-static | nginx:1.28-alpine | 8090 | serves the 2014 clone read-only |
| 5etools-2024-static | nginx:1.28-alpine | 8091 | serves the 2024 clone read-only |
| silverbullet | zefhemel/silverbullet:3.0.1 | 8092 | space bind-mounted; wizard once |
| silverbullet-mcp | ghcr.io/ahmad-a0/silverbullet-mcp:v1.3.0 | 8093 | token-authenticated (needs `MCP_TOKEN`) |

Ollama is **not** part of this stack (already running on the LAN; the app
connects to the configured address and never exposes it to the browser).

### First provisioning

1. Lay out the directories above and `git clone` this repository into
   `src/`.
2. `cp src/deploy/.env.example .env` and fill in real values. Set
   `DND_PUBLIC_BASE_URL` to the real public hostname and
   `DND_TRUSTED_PROXY=true` (traffic arrives through the reverse proxy).
   Note the raw `SB_AUTH_TOKEN=` / `MCP_TOKEN=` keys near the bottom: the
   silverbullet-mcp container reads those directly from the same `.env`
   (keep them equal to their `DND_*` twins — the mcp server refuses to
   start without `MCP_TOKEN`). The deployment-host compose layout uses
   the `DND_STACK_DIR` default; the quadlet units keep their own
   `Volume=` host paths (adjust once, below).
3. Clone the 5e.tools mirrors (the two `-img` repositories are large;
   skip them until you want images, then clone them into `img/`):
   ```console
   git clone https://github.com/5etools-mirror-3/5etools-2014-src.git 5etools-2014
   git clone https://github.com/5etools-mirror-3/5etools-src.git        5etools-2024
   ```
4. Build the app image: `just image` (or
   `podman build -f deploy/Containerfile -t dnd-companion:latest src/`).
5. Install the quadlet units: copy `deploy/quadlet/*` to
   `~/.config/containers/systemd/`, adjust the `EnvironmentFile=` and
   `Volume=` host paths to your layout, then `systemctl --user daemon-reload`.
   (Alternative: `podman compose -f deploy/compose.yaml --env-file
   <absolute-path-to>/.env up -d`.)
6. Start the stack: `systemctl --user start dnd-companion.service`
   (dependencies start with it) or the compose equivalent.
7. **SilverBullet one-time setup:** open
   `http://<lan-host>:8092/.setup/`, create the admin account, and create
   the campaign space with **prefix `/notes`** — the app proxies `/notes/*`
   onto that prefix (ADR-002). Create a Dashboard API token for the app's
   server-side access and put it in `.env` as
   `DND_SILVERBULLET_AUTH_TOKEN` (and the equal `SB_AUTH_TOKEN`).
   Give the space the access level your group wants for the *panel*
   (the browser reaches SilverBullet through the app's proxy without a
   SilverBullet login; the app's own writes always use the token).
8. **Create your account:** `podman run --rm -it --userns=keep-id \
   --env-file .env -v $PWD/data:/var/lib/dnd-companion dnd-companion:latest \
   create-owner <name>` (password on stdin, twice). Invite friends with
   `create-user <name>` (defaults to role `friend`). No registration route
   exists anywhere.
9. Add the vhost: copy `deploy/vhost.conf.example` to your proxy host,
   fill in the real hostname and tunnel address, reload the proxy.

### Everyday start/stop

```console
systemctl --user start dnd-companion.service    # quadlet; or just stack-up
systemctl --user stop dnd-companion.service
systemctl --user status dnd-companion.service  # health: /healthz
```

### Updating components

`deploy/update.sh` does the whole sequence: pulls both 5e.tools clones,
pulls the SilverBullet/MCP/nginx images (recording digests under
`rollback/`), rebuilds the app image from the current git checkout,
restarts the units in dependency order (static → SilverBullet/MCP → app;
quadlet units, or the compose stack with `--force-recreate`), verifies
**health** (every container's healthcheck, not mere unit liveness, plus
the app's `/healthz`), and re-indexes the rules index:
`podman exec dnd-companion dnd-companion reindex` — idempotent, an
unchanged 5e.tools content fingerprint is a no-op. The same command runs
standalone (`just update`); the owner can also trigger it from the admin
view at `/admin/index` (status: per-ruleset entity counts, last build,
fingerprint).

- **5e.tools**: `git pull` inside the clone (update.sh does this). The app
  never modifies the clones; it only reads them (through the read-only
  mounts and the `DND_RULES_SOURCES_*` provider list) during a re-index.
- **SilverBullet**: new image tag (edit `deploy/update.sh` and the unit,
  then run update.sh). The space is a bind mount and is never touched.
- **dnd-companion**: `git fetch && git checkout <tag>` in `src/`, then
  update.sh (or `just image && systemctl --user restart dnd-companion`).

### Rolling back

- **dnd-companion**: `git -C src checkout <previous-sha>` (see
  `rollback/app.gitsha`), `just image`, restart. Data survives on the bind
  mount; migrations run only forward, so also restore `data/` from backup
  if a release shipped a new migration (paired with a documented rollback
  in the release notes — none so far).
- **5e.tools**: `git -C 5etools-2024 checkout <previous-HEAD>` inside the
  clone, restart nothing (static files), then re-index.
- **SilverBullet / MCP**: `podman tag` the previous digest from
  `rollback/*.digest`, edit the unit/compose image reference, restart.
- No component's rollback touches another component's data (spec §7.3).

### Backups

Back up exactly two things (spec §7.2): the `data/` bind mount (SQLite +
exported sheets) and the `silverbullet-space/` folder. Everything else —
clones, images — is re-downloadable. The markdown sheet mirror in the
space (`characters/*.md`) is a convenience copy, not a substitute for the
SQLite data.

### Offline-browser acceptance (spec §7.1)

The acceptance procedure, verbatim from the spec:

> Load the app once over the network, then take the browser offline
> (DevTools offline mode or disconnect the client), and (1) reload the
> page: the app shell loads from the service worker, (2) open and edit
> the locally cached character sheet, (3) reconnect and confirm queued
> edits sync without loss or conflict corruption, (4) server-dependent
> panels (AI chat, docs search, notes) show a clear offline state instead
> of failing silently. Separately, with a browser on the LAN and the WAN
> down, AI chat must still work because Ollama is local to the network.

How it works (ADR-005, M5):

1. **App shell from the service worker.** The SW caches the dashboard
   per session (keyed by the SHA-256 of the session cookie value) while
   online and serves *this session's* shell offline — another user on a
   shared device never sees a foreign shell, and a browser without a
   cached session gets a clear offline page instead of a half-loaded
   dashboard. Cached copies are stored without Set-Cookie headers.
2. **Offline sheet edits.** The last-loaded sheet snapshot and a
   field-level edit queue live in IndexedDB; mutations made offline are
   queued (the offline badge counts them), and on reconnect they sync
   against the sheet revision — a moved revision is rebased
   field-by-field, a genuine collision is surfaced, nothing is lost.
3. **Offline states.** The docs and notes panels show an explicit
   "unavailable offline" overlay (with recovery on reconnect); the docs
   quick-search prints "Docs search is unavailable (offline or server
   down)"; the chat panel shows its offline banner and refuses sends
   with a clear error.
4. **WAN down, LAN up.** Every endpoint the app calls (Ollama,
   SilverBullet, MCP, the static docs servers) is LAN-internal by
   design; a LAN browser that reaches the app directly (not through the
   public proxy) keeps full AI chat.

The M5 verification evidence for each step is in
[`docs/SESSIONS/M5.md`](docs/SESSIONS/M5.md).

## License

[MIT](LICENSE)
