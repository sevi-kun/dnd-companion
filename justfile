# dnd-companion development recipes.
#
# Development happens inside a distrobox container while podman runs on the
# host: every podman invocation inside the container must go through
# `distrobox-host-exec`. The `podman` variable detects that case so the same
# recipes work inside distrobox, on the host, and in CI.

# Podman command, routed through distrobox-host-exec when running inside a
# distrobox container.
podman := `if command -v distrobox-host-exec >/dev/null 2>&1; then echo "distrobox-host-exec podman"; else echo "podman"; fi`

# Build-arg passthrough for the image recipe.
image_tag := "dnd-companion:latest"

# List available recipes.
default:
    @just --list

# Build all workspace crates (debug profile).
build:
    cargo build --workspace

# Run the full test suite.
test:
    cargo test --workspace

# Run the application binary (loads .env + env overrides; see deploy/.env.example).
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

# --- Image and stack (spec §5.6; M1) -----------------------------------------

# Build the app container image from the current checkout.
image:
    {{ podman }} build -f deploy/Containerfile -t {{ image_tag }} .

# Bring the stack up with podman-compose (quadlet alternative: README).
stack-up:
    {{ podman }} compose --file deploy/compose.yaml --env-file .env up --detach

# Tear the stack down (named volumes and bind mounts are preserved).
stack-down:
    {{ podman }} compose --file deploy/compose.yaml --env-file .env down

# Run the update skeleton (pulls clones + images, rebuilds, restarts, checks).
# PODMAN passes the distrobox-aware podman command through to the script
# (spec §5.6: works inside distrobox, on the host, and in CI). The value is
# quoted: it is two words inside a distrobox ("distrobox-host-exec podman")
# and an unquoted VAR=a b cmd would parse as the assignment PODMAN=a plus
# the command `b cmd`.
update:
    PODMAN="{{ podman }}" sh deploy/update.sh
