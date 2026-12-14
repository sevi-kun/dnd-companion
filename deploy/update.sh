#!/bin/sh
# dnd-companion update script (spec §5.4, completed in M5: pull 5etools
# mirrors, pull third-party images, rebuild the app image from git,
# restart units in dependency order — quadlet units OR the compose stack —
# trigger a re-index, and verify HEALTH (container healthchecks + the
# app's /healthz), not mere unit liveness. Rollback evidence (image
# digests, app git SHA) is recorded under $DEPLOY_ROOT/rollback/ — the
# procedure is documented in the README's "Updating" section.
#
# Safety rules (spec §8, CWE-78): fixed-argument commands only — nothing
# here runs a shell with user-controlled data. All paths come from the
# variables below; edit them once for your host (the compose path reads
# DND_STACK_DIR from deploy/.env, written by `just dev`). Real values stay
# out of the repo (ADR-008).
#
# Usage: deploy/update.sh   (run on the host, inside the deployment dir)

set -eu

# --- Host layout (adjust once; mirrors the README) -------------------------
DEPLOY_ROOT="${DND_DEPLOY_ROOT:-/opt/dnd-companion}"
ENV_FILE="${DND_ENV_FILE:-$DEPLOY_ROOT/.env}"
REPO_DIR="${DND_REPO_DIR:-$DEPLOY_ROOT/src}"          # git checkout
DATA_DIR="$DEPLOY_ROOT/data"
SB_SPACE_DIR="$DEPLOY_ROOT/silverbullet-space"
DOCS_2014_DIR="$DEPLOY_ROOT/5etools-2014"
DOCS_2024_DIR="$DEPLOY_ROOT/5etools-2024"

# --- Third-party images (tags; the script records resolved digests for
# rollback — see "Rollback" in the README) ---------------------------------
SB_IMAGE="docker.io/zefhemel/silverbullet:3.0.1"
SBMCP_IMAGE="ghcr.io/ahmad-a0/silverbullet-mcp:v1.3.0"
NGINX_IMAGE="docker.io/library/nginx:1.28-alpine"

# Podman command (distrobox-aware: prepend distrobox-host-exec when the
# recipes run inside a distrobox, per the justfile convention).
PODMAN="${PODMAN:-podman}"

log() { printf '[update.sh] %s\n' "$1"; }

require_dir() {
    if [ ! -d "$1" ]; then
        log "ERROR: missing directory: $1"
        log "Follow the provisioning procedure in the README first."
        exit 1
    fi
}

# --- 0. Preflight ------------------------------------------------------------
[ -f "$ENV_FILE" ] || { log "ERROR: missing env file: $ENV_FILE"; exit 1; }
require_dir "$REPO_DIR"
require_dir "$DATA_DIR"
require_dir "$SB_SPACE_DIR"

# --- 1. Pull the 5e.tools clones (git only; never through the app) ---------
for clone in "$DOCS_2014_DIR" "$DOCS_2024_DIR"; do
    if [ -d "$clone/.git" ]; then
        log "updating $clone"
        git -C "$clone" pull --ff-only
    else
        log "NOTE: $clone is not a git clone (see README provisioning); skipping"
    fi
done
# The -img repositories are large; the README explains when to update them.

# --- 2. Pull third-party images and record digests (rollback evidence) -----
mkdir -p "$DEPLOY_ROOT/rollback"
for image in "$SB_IMAGE" "$SBMCP_IMAGE" "$NGINX_IMAGE"; do
    log "pulling $image"
    $PODMAN pull "$image"
    $PODMAN image inspect --format '{{.Id}}' "$image" \
        > "$DEPLOY_ROOT/rollback/$(echo "$image" | tr '/:' '__').digest"
done

# --- 3. Rebuild the app image from the current git checkout ---------------
log "building dnd-companion image from $REPO_DIR"
git -C "$REPO_DIR" rev-parse --short HEAD > "$DEPLOY_ROOT/rollback/app.gitsha"
$PODMAN build -f "$REPO_DIR/deploy/Containerfile" -t dnd-companion:latest "$REPO_DIR"

# --- 4. Restart units in dependency order -----------------------------------
# Static docs first, then SilverBullet + MCP, then the app (compose's
# depends_on expresses the same order). Quadlet units are the production
# path; the compose stack (the `just dev` layout) is the fallback.
if systemctl --user is-active --quiet dnd-companion.service 2>/dev/null; then
    HAS_UNITS=1
else
    HAS_UNITS=0
    log "quadlet units not found"
    if $PODMAN container exists dnd-companion 2>/dev/null; then
        HAS_COMPOSE=1
    else
        HAS_COMPOSE=0
        log "ERROR: neither quadlet units nor the compose stack found — \
bring the stack up first (just dev on the dev host, README on the \
deployment host)"
        exit 1
    fi
fi

if [ "$HAS_UNITS" = "1" ]; then
    systemctl --user stop dnd-companion.service
    # Restart dependencies first (bottom-up): docs, SilverBullet, then
    # silverbullet-mcp (it reconnects to SilverBullet), then the app.
    for unit in 5etools-2014 5etools-2024 silverbullet silverbullet-mcp; do
        systemctl --user restart "$unit.service"
    done
    systemctl --user start dnd-companion.service
elif [ "$HAS_COMPOSE" = "1" ]; then
    log "restarting the compose stack (dependency order via depends_on)"
    ENV_FILE="$REPO_DIR/deploy/.env"
    if [ ! -f "$ENV_FILE" ]; then
        log "ERROR: $ENV_FILE missing (generate it with: just dev)"
        exit 1
    fi
    # Merge the untracked local override when present (finding #80): an
    # owner who enabled, say, the homebrew mount via compose.local.yaml
    # would otherwise watch every update fail closed at re-index (the
    # override's mounts vanish under the tracked-file-only invocation).
    # Fixed literal file names, existence-checked — nothing user-controlled
    # reaches argv (CWE-78).
    if [ -f "$REPO_DIR/deploy/compose.local.yaml" ]; then
        log "merging deploy/compose.local.yaml (untracked local override)"
        # --force-recreate also refreshes SELinux labels on swapped content.
        $PODMAN compose --file "$REPO_DIR/deploy/compose.yaml" \
            --file "$REPO_DIR/deploy/compose.local.yaml" \
            --env-file "$ENV_FILE" up --detach --force-recreate
    else
        # --force-recreate also refreshes SELinux labels on swapped content.
        $PODMAN compose --file "$REPO_DIR/deploy/compose.yaml" \
            --env-file "$ENV_FILE" up --detach --force-recreate
    fi
fi

# --- 5. Verify health (not mere liveness) ------------------------------------
# Bounded wait: containers restart with a start-up grace period
# (silverbullet-mcp needs a few seconds), so poll health up to 90 s
# (the loop sleeps 2 s per iteration, 45 iterations) plus inspect
# overhead before declaring failure (M6 E2E finding: the single
# immediate check raced the MCP container's 'starting' state).
log "verifying health"
i=0
while [ "$i" -lt 90 ]; do
    all_healthy=1
    for c in 5etools-2014-static 5etools-2024-static silverbullet silverbullet-mcp dnd-companion; do
        status="$($PODMAN inspect --format '{{.State.Health.Status}}' "$c" 2>/dev/null || echo missing)"
        if [ "$status" != "healthy" ]; then
            all_healthy=0
        fi
    done
    [ "$all_healthy" = "1" ] && break
    i=$((i + 2)); sleep 2
done
for c in 5etools-2014-static 5etools-2024-static silverbullet silverbullet-mcp dnd-companion; do
    status="$($PODMAN inspect --format '{{.State.Health.Status}}' "$c" 2>/dev/null || echo missing)"
    if [ "$status" != "healthy" ]; then
        log "ERROR: $c is '$status' — inspect with: $PODMAN logs $c"
        exit 1
    fi
done

# The app's own /healthz (published port per the env contract).
if [ -x "$(command -v curl)" ]; then
    curl -fsS "http://127.0.0.1:${DND_PORT_APP:-8088}/healthz" >/dev/null \
        || { log "ERROR: app healthcheck failed"; exit 1; }
    log "app /healthz OK"
fi

# --- 6. Re-index the rules index (M3) ----------------------------------------
# The rules index reads the 5e.tools clones through the source-provider
# list (in-container mounts; see deploy/.env.example). Re-index is
# idempotent: an unchanged content fingerprint is a no-op, so this is
# safe after every update. Fixed argv only — no shell interpolation of
# user-controlled data (CWE-78).
log "re-indexing the rules index"
if $PODMAN container exists dnd-companion 2>/dev/null; then
    $PODMAN exec dnd-companion dnd-companion reindex \
        || { log "ERROR: rules re-index failed (previous index remains intact)"; exit 1; }
else
    log "NOTE: dnd-companion container not found; run 'dnd-companion reindex' manually"
fi

log "update complete; rollback evidence in $DEPLOY_ROOT/rollback/"
