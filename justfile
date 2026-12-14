# dnd-companion development recipes.
#
# Development happens inside a distrobox container while podman runs on the
# host: every podman invocation inside the container must go through
# `distrobox-host-exec`. Detection is by the environment distrobox itself
# sets (`$container`/`$DISTROBOX`) — NOT by the mere presence of the
# `distrobox-host-exec` binary, which also exists on the host (issue #63 (g):
# the old detection broke `just` in host shells).

# Podman command, routed through distrobox-host-exec when running inside a
# distrobox container ($container is set by distrobox; $DISTROBOX by older
# versions).
in_distrobox := env_var_or_default("container", "") + env_var_or_default("DISTROBOX", "")
podman := if in_distrobox == "" { "podman" } else { "distrobox-host-exec podman" }

# Build-arg passthrough for the image recipe.
image_tag := "dnd-companion:latest"

# The container-mode env file the compose stack reads (issue #63 (e): kept
# SEPARATE from the host-dev .env the binary loads under `just run`).
stack_env := justfile_directory() / "deploy" / ".env"

# Published app port for the URL printout (matches deploy/.env.example's
# DND_PORT_APP default).
app_port := env_var_or_default("DND_PORT_APP", "8088")

# List available recipes.
default:
    @just --list

# Build all workspace crates (debug profile).
build:
    cargo build --workspace

# Run the full test suite.
test:
    cargo test --workspace

# Run the SW session-aware shell-scheme tests (finding #72; CI runs them
# in the test job too). Needs node >= 19 on PATH (the global webcrypto).
sw-test:
    node crates/dnd-companion-http/tests/sw-shell.test.mjs

# Run the app.js standalone-page wiring smoke (finding #81; CI runs it in
# the test job next to the SW harness).
app-test:
    node crates/dnd-companion-http/tests/app-shell.test.mjs

# History-aware privacy check over the pushed range (finding #75's
# prevention half — catches blobs that land and get reverted within a
# range; the diff-only grep misses those). Default range: @{u}..HEAD.
privacy range="":
    sh deploy/privacy-check.sh "{{ range }}"

# Run the application binary on the host (loads the repo-root .env + env
# overrides; see deploy/.env.example). Host-binary dev mode: the docs and
# notes panels 502 unless the auxiliary containers run — use `just dev` for
# the full stack.
run:
    cargo run --package dnd-companion-app

# Format all Rust sources in place.
fmt:
    cargo fmt --all

# Verify formatting without changing files (CI parity).
fmt-check:
    cargo fmt --all --check

# Lint exactly like CI (warnings are errors).
clippy:
    cargo clippy --workspace --all-targets --all-features -- -D warnings

# Show which podman command the recipes use (distrobox detection check).
podman-which:
    @echo "{{ podman }}"

# --- Image and stack (spec §5.6; M1; #63 M5) ------------------------------------

# Build the app container image from the current checkout, stamped with the
# git SHA (the staleness key `just dev` checks).
image:
    {{ podman }} build --label dnd.gitsha="`git rev-parse --short HEAD`" -f deploy/Containerfile -t {{ image_tag }} .

# Bring the stack up with the generated container-mode env file.
# (podman-compose resolves --env-file relative to the compose file when the
# path is relative — pass an ABSOLUTE path, issue #63 (a).)
stack-up:
    {{ podman }} compose --file deploy/compose.yaml --env-file "{{ stack_env }}" up --detach

# Tear the stack down (bind mounts and their data are preserved).
stack-down:
    {{ podman }} compose --file deploy/compose.yaml --env-file "{{ stack_env }}" down

# Run the update script (pulls clones + images, rebuilds, restarts, checks).
# PODMAN passes the distrobox-aware podman command through to the script
# (spec §5.6: works inside distrobox, on the host, and in CI). The value is
# quoted: it is two words inside a distrobox ("distrobox-host-exec podman")
# and an unquoted VAR=a b cmd would parse as the assignment PODMAN=a plus
# the command `b cmd`.
update:
    PODMAN="{{ podman }}" sh deploy/update.sh

# --- One-command local dev (issue #63, M5) ---------------------------------------
#
# `just dev` = a working local stack in one command: generate the
# container-mode deploy/.env on first run (never the host-dev .env), build
# the app image if stale, bring the auxiliaries + app up (recreating, so
# swapped content gets fresh SELinux labels — the fix-pass-2 trap), wait for
# health, and print the URL. Works from a distrobox AND from a host shell.
#
# `just dev-init` = create the owner account + re-index (after `just dev`).

# Generate/refresh the container-mode deploy/.env (first run only).
dev-env:
    #!/usr/bin/env sh
    set -eu
    if [ ! -f "{{ stack_env }}" ]; then
        cp deploy/.env.example "{{ stack_env }}"
        printf '\n# --- Added by `just dev` (local layout, machine-neutral) ---\n' >> "{{ stack_env }}"
        printf 'DND_STACK_DIR=%s/dnd-stack\n' "$HOME" >> "{{ stack_env }}"
        echo "[dev] generated deploy/.env (from .env.example); edit secrets there."
    else
        echo "[dev] reusing existing deploy/.env."
    fi
    if ! grep -q '^DND_STACK_DIR=' "{{ stack_env }}"; then
        printf 'DND_STACK_DIR=%s/dnd-stack\n' "$HOME" >> "{{ stack_env }}"
        echo "[dev] appended the local DND_STACK_DIR default."
    fi

# Preflight checks with actionable messages (issue #63 items (f)/(g)):
# traversability of the stack dir (the 700-mode $HOME DAC trap from the M4
# fix pass) and the token keys the mcp container needs.
dev-preflight:
    #!/usr/bin/env sh
    set -eu
    stack_dir="$(grep '^DND_STACK_DIR=' "{{ stack_env }}" 2>/dev/null | tail -n1 | cut -d= -f2-)"
    [ -n "$stack_dir" ] || { echo "[dev] ERROR: DND_STACK_DIR missing in {{ stack_env }}; run: just dev-env"; exit 1; }
    case "$stack_dir" in /*) ;; *) echo "[dev] ERROR: DND_STACK_DIR must be absolute (got '$stack_dir')"; exit 1;; esac
    mkdir -p "$stack_dir/5etools-2014" "$stack_dir/5etools-2024" "$stack_dir/silverbullet-space" "$stack_dir/data"
    for d in 5etools-2014 5etools-2024; do
        if [ -z "$(ls -A "$stack_dir/$d" 2>/dev/null)" ]; then
            printf '<!doctype html><title>5e.tools placeholder</title><p>Clone the 5etools mirror here; see README (Development).</p>\n' > "$stack_dir/$d/index.html"
            echo "[dev] NOTE: $d was empty — placeholder index.html written (docs panel shows it until you clone the mirror)."
        fi
    done
    home_mode="$(stat -c %a "$HOME" 2>/dev/null || echo 755)"
    if [ "$home_mode" = "700" ] && [ "${stack_dir#"$HOME"}" != "$stack_dir" ]; then
        echo "[dev] WARNING: \$HOME has mode 700 — rootless containers map subordinate"
        echo "[dev] uids that cannot traverse it, so bind mounts under \$HOME fail (EACCES)."
        echo "[dev] Fix: chmod 755 \$HOME, or set DND_STACK_DIR to a traversable path."
    fi
    for key in SB_AUTH_TOKEN MCP_TOKEN DND_SILVERBULLET_AUTH_TOKEN DND_SILVERBULLET_MCP_TOKEN; do
        grep -q "^${key}=" "{{ stack_env }}" || { echo "[dev] ERROR: $key missing in {{ stack_env }} (the stack needs it)."; exit 1; }
    done

# Build the app image only when stale (label vs git HEAD).
dev-image:
    #!/usr/bin/env sh
    set -eu
    want="$(git rev-parse --short HEAD)"
    have="$({{ podman }} image inspect --format '{{"{{"}}index .Labels "dnd.gitsha"{{"}}"}}' {{ image_tag }} 2>/dev/null || true)"
    if [ "$have" != "$want" ]; then
        echo "[dev] building image for $want (was: ${have:-none})"
        {{ podman }} build --label dnd.gitsha="$want" -f deploy/Containerfile -t {{ image_tag }} .
    else
        echo "[dev] image up to date ($have)"
    fi

# One command to a working local stack (issue #63): env + image + up +
# health + URL. `--force-recreate` is deliberate: relabeling (:z) runs only
# at container start, so content swapped under a running stack keeps stale
# SELinux labels otherwise (the fix-pass-2 403 trap).
dev: dev-env dev-preflight dev-image
    #!/usr/bin/env sh
    set -eu
    {{ podman }} compose --file deploy/compose.yaml --env-file "{{ stack_env }}" up --detach --force-recreate
    echo "[dev] waiting for health (this recreates containers; first run pulls images)…"
    i=0
    while [ "$i" -lt 60 ]; do
        unhealthy=0
        for c in 5etools-2014-static 5etools-2024-static silverbullet silverbullet-mcp dnd-companion; do
            status="$({{ podman }} inspect --format '{{"{{.State.Health.Status}}"}}' "$c" 2>/dev/null || echo missing)"
            [ "$status" = "healthy" ] || unhealthy=1
        done
        [ "$unhealthy" = "0" ] && break
        i=$((i + 2)); sleep 2
    done
    for c in 5etools-2014-static 5etools-2024-static silverbullet silverbullet-mcp dnd-companion; do
        status="$({{ podman }} inspect --format '{{"{{.State.Health.Status}}"}}' "$c" 2>/dev/null || echo missing)"
        if [ "$status" != "healthy" ]; then
            echo "[dev] WARNING: $c is '$status' — try: {{ podman }} logs $c"
        fi
    done
    echo "[dev] app:        http://127.0.0.1:{{ app_port }}/"
    echo "[dev] SilverBullet quickstart (once, browser): http://127.0.0.1:$(grep '^DND_PORT_SILVERBULLET=' "{{ stack_env }}" | tail -n1 | cut -d= -f2- | tr -d ' ')/"
    echo "[dev]   fresh space redirects to /.setup/ — expected; see README → Development."
    echo "[dev] next: just dev-init   (create the owner account + re-index)"

# First-run initialization: owner account + rules re-index (issue #63).
# Optional argument: the owner username (default "owner"). The generated
# password is printed once — this is a throwaway local stack.
dev-init owner="owner":
    #!/usr/bin/env sh
    set -eu
    if ! {{ podman }} container exists dnd-companion; then
        echo "[dev-init] ERROR: the dnd-companion container is not running; run: just dev"
        exit 1
    fi
    if {{ podman }} exec dnd-companion sh -c "true" 2>/dev/null; then :; else
        echo "[dev-init] ERROR: cannot exec into the container; run: just dev"
        exit 1
    fi
    pw="$(head -c 12 /dev/urandom | base64 | tr -d '=+/' | cut -c1-14)"
    printf '%s\n%s\n' "$pw" "$pw" | {{ podman }} exec -i dnd-companion dnd-companion create-owner "{{ owner }}"
    echo "[dev-init] owner '{{ owner }}' created — password: $pw"
    echo "[dev-init] (this is a throwaway local stack; change it or recreate the data dir for anything else.)"
    {{ podman }} exec dnd-companion dnd-companion reindex
    echo "[dev-init] done. Open http://127.0.0.1:{{ app_port }}/ and log in."

# Tear the dev stack down (data dirs under DND_STACK_DIR are preserved).
dev-down:
    {{ podman }} compose --file deploy/compose.yaml --env-file "{{ stack_env }}" down
