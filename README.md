# dnd-companion

A self-hosted web application for playing D&D 5e (2014 rules) and D&D 5.5e
(2024 rules): a character-sheet dashboard with an integrated, rules-aware AI
assistant, embedding the 5e.tools documentation sites and a SilverBullet notes
space as panels. Built with Rust, axum, HTMX, and SQLite.

**Status:** M0 — architecture and bootstrap. No features yet. The product spec
lives in [`docs/SPEC.md`](docs/SPEC.md), the architecture (with ADRs and the
threat model) in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Development
proceeds in milestones M1–M6 tracked in the GitHub milestones and issues.

## Development

Requirements: a Rust toolchain (pinned in `rust-toolchain.toml`; rustup
installs it automatically on first use) and [`just`](https://github.com/casey/just)
as the recipe runner.

```
just build       # build all crates
just test        # run the test suite
just run          # run the app binary (stub until M1)
just fmt          # format code
just fmt-check    # verify formatting without writing
just clippy       # lint exactly like CI (warnings are errors)
```

Development happens inside a [distrobox](https://distrobox.it/) container while
podman runs on the host: the justfile detects `distrobox-host-exec` and routes
every podman call through it, so the same recipes work everywhere. Image and
stack recipes arrive with M1.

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

Deployment itself (rootless Podman quadlets, reverse-proxy vhost template,
update and rollback procedure) is designed in
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and lands in the repo with M1.

## License

[MIT](LICENSE)
