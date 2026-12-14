# dnd-companion

A self-hosted web application for playing D&D 5e (2014 rules) and D&D 5.5e
(2024 rules): a character-sheet dashboard with an integrated, rules-aware AI
assistant, embedding the 5e.tools documentation sites and a SilverBullet notes
space as panels. Built with Rust, axum, HTMX, and SQLite.

**Status:** M1 — skeleton + deployment. The app runs (login, dashboard
shell with the docs and notes panels behind one origin) and the rootless
Podman stack is defined. Character sheets, the rules index, and the AI
arrive with M2–M4. The product spec lives in
[`docs/SPEC.md`](docs/SPEC.md), the architecture (with ADRs and the threat
model) in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Development
proceeds in milestones M1–M6 tracked in the GitHub milestones and issues.

## Development

Requirements: a Rust toolchain (pinned in `rust-toolchain.toml`; rustup
installs it automatically on first use) and [`just`](https://github.com/casey/just)
as the recipe runner.

```
just build       # build all crates
just test        # run the test suite
just run          # run the app (loads .env + env overrides; see deploy/.env.example)
just fmt          # format code
just fmt-check    # verify formatting without writing
just clippy       # lint exactly like CI (warnings are errors)
just image        # build the app container image
just stack-up     # bring the podman-compose stack up
just stack-down   # tear the stack down
just update       # run deploy/update.sh (pull, rebuild, restart, verify)
```

Running the app locally needs a database location and upstream addresses —
copy `deploy/.env.example`, point `DND_DATA_DIR` at a local folder and the
upstream URLs at your dev instances, then `just run`. First account:

```console
printf 'choose-a-long-password\nchoose-a-long-password\n' \
  | cargo run --release --package dnd-companion-app -- create-owner <name>
```

Accounts are invite-only (owner CLI; no registration route exists).

### AI assistant (M4)

The floating chat window (top bar “Chat”, or `C`) talks to the configured
Ollama endpoint (`DND_LLM_ENDPOINT`/`DND_LLM_MODEL`; the browser never sees
them — all AI traffic flows through the app). It is grounded in the rules
index: answers cite `[Name|SOURCE]`, resolved against the index and rendered
as deep links that open the docs panel. Sheet changes are proposed as
diffs and applied only after explicit approval (never automatically). If
the endpoint is down, the chat shows a clear offline state and the rest of
the app is unaffected. Optional vector search over the index:
`DND_LLM_EMBEDDINGS_ENABLED=true` (writes embeddings in the background;
`dnd-companion embed` runs it synchronously; a re-index clears stale vectors).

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
  will use. Image and stack recipes arrive with M1.

## Deployment and privacy

This is a **public open-source project**: no private information (LAN
addresses, personal hostnames, tokens, real user data) may be committed
anywhere — code, docs, commit messages, or issues. CI runs gitleaks on every
push.

Deployment-specific values live in:

- a gitignored `.env` — copy the template `deploy/.env.example`
  (generic placeholders only);
- gitignored `docs/DEPLOYMENT.local.md` — copy the committed template
  `docs/DEPLOYMENT.local.md.example` and fill in the real hostname, LAN
  endpoints, and ports.

### Stack layout (rootless Podman, spec §5.4)

```
/opt/dnd-companion/            # suggested root; any host path works
├── .env                       # gitignored; copy of deploy/.env.example
├── src/                       # git checkout of this repository
├── data/                      # dnd data bind mount (SQLite + exports)
├── silverbullet-space/        # the group's notes (bind mount)
├── 5etools-2014/              # git clone (read-only for containers)
├── 5etools-2024/              # git clone (read-only for containers)
└── rollback/                  # update.sh digests + git SHAs for rollback
```

Five containers on one rootless Podman network (quadlet units in
`deploy/quadlet/`, or `deploy/compose.yaml`):

| Container | Image | LAN port | Notes |
| --- | --- | --- | --- |
| dnd-companion | built from git (`just image`) | 8088 | app; healthcheck `dnd-companion healthcheck` |
| 5etools-2014-static | nginx:1.28-alpine | 8090 | serves the 2014 clone read-only |
| 5etools-2024-static | nginx:1.28-alpine | 8091 | serves the 2024 clone read-only |
| silverbullet | zefhemel/silverbullet:3.0.1 | 8092 | space bind-mounted; wizard once |
| silverbullet-mcp | ghcr.io/ahmad-a0/silverbullet-mcp:v1.3.0 | 8093 | token-authenticated; used from M4 |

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
   start without `MCP_TOKEN`).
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
   (Alternative: `podman-compose -f deploy/compose.yaml up -d`.)
6. Start the stack: `systemctl --user start dnd-companion.service`
   (dependencies start with it) or the compose equivalent.
7. **SilverBullet one-time setup:** open
   `http://<lan-host>:8092/.setup/`, create the admin account, and create
   the campaign space with **prefix `/notes`** — the app proxies `/notes/*`
   onto that prefix (ADR-002; verified against SilverBullet v3's native
   space-prefix support). Create a dashboard API token for the app's
   server-side access and put it in `.env` as
   `DND_SILVERBULLET_AUTH_TOKEN`.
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
restarts the units in dependency order (static → SilverBullet/MCP → app),
and verifies health, then re-indexes the rules index (M3):
`podman exec dnd-companion dnd-companion reindex` — idempotent, an
unchanged 5e.tools content fingerprint is a no-op. The same command runs
standalone; the owner can also trigger it from the admin view at
`/admin/index` (status: per-ruleset entity counts, last build, fingerprint).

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
  clone, restart nothing (static files).
- **SilverBullet / MCP**: `podman tag` the previous digest from
  `rollback/*.digest`, edit the unit/compose image reference, restart.
- No component's rollback touches another component's data (spec §7.3).

### Backups

Back up exactly two things (spec §7.2): the `data/` bind mount (SQLite +
exported sheets) and the `silverbullet-space/` folder. Everything else —
clones, images — is re-downloadable.

### Offline-browser acceptance (final product; verified at M5)

Load the app once over the network, then take the browser offline
(DevTools offline mode or disconnect the client): (1) reload — the app
shell loads from the service worker; (2) open and edit the locally cached
character sheet; (3) reconnect and confirm queued edits sync without
loss; (4) server-dependent panels (AI chat, docs search, notes) show a
clear offline state. Separately, with a LAN-connected browser and the WAN
down, AI chat must still work (Ollama is local to the network). The
service-worker precache ships with M1; the edit queue arrives with M2/M5.

## License

[MIT](LICENSE)
