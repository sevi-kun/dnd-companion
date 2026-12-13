# dnd-companion development recipes.
#
# Development happens inside a distrobox container while podman runs on the
# host: every podman invocation inside the container must go through
# `distrobox-host-exec`. The `podman` variable detects that case so the same
# recipes work inside distrobox, on the host, and in CI.
#
# Image and stack recipes (image, stack-up, stack-down, update) arrive with M1
# (docs/SPEC.md §5.6); the recipe names above stay stable.

# Podman command, routed through distrobox-host-exec when running inside a
# distrobox container.
podman := `if command -v distrobox-host-exec >/dev/null 2>&1; then echo "distrobox-host-exec podman"; else echo "podman"; fi`

# List available recipes.
default:
    @just --list

# Build all workspace crates (debug profile).
build:
    cargo build --workspace

# Run the full test suite.
test:
    cargo test --workspace

# Run the application binary (server wiring lands with M1).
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
