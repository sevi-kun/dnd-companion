//! Pure domain core for dnd-companion: the character sheet model, the
//! derived-stat engine, the versioned sheet schema, and import/export.
//!
//! This crate is I/O-free by design (see `docs/ARCHITECTURE.md` §4): no
//! network, no filesystem, no clock, no tokio — it must stay fully
//! unit-testable. External systems sit behind traits in the crates that own
//! them; the app injects implementations.
//!
//! Domain logic lands with M2 (see `docs/SPEC.md` §4.2–4.4 and §9).

/// Asserts the M0 bootstrap: the workspace compiles and the test harness runs.
#[cfg(test)]
mod tests {
    #[test]
    fn bootstrap_harness_runs() {
        // Placeholder until M2 brings the sheet model; proves `cargo test`
        // executes green in the bootstrap workspace.
        assert_eq!(2 + 2, 4);
    }
}
