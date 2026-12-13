//! Thin binary for dnd-companion: configuration, tracing, dependency
//! injection, and migrations only — business logic lives in the library
//! crates (see `docs/ARCHITECTURE.md` §4).

fn main() {
    // M0 bootstrap stub. Config loading, tracing, migrations, and the server
    // wiring land with M1 (see `docs/SPEC.md` §10).
    println!(
        "dnd-companion {} — bootstrap stub; see docs/ARCHITECTURE.md",
        env!("CARGO_PKG_VERSION")
    );
}
