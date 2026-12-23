//! CI gate for the dependency policy in CLAUDE.md.
//!
//! deps-check runs seven gates over the repository and fails on any error:
//!
//! 1. Dependency allowlist (TH-15, H-10). It finds every cargo project in
//!    the repository: the main workspace, the cargo-fuzz projects and any
//!    other directory with a `Cargo.lock`. For each project it runs
//!    `cargo metadata --locked` six times: for x86_64 and aarch64 Linux and
//!    for all targets, each with default features and with `--all-features`.
//!    It computes the third-party packages that cargo actually builds,
//!    honouring dependency kinds and feature activation, so an unactivated
//!    weak optional dependency does not count. Each package gets a role:
//!    `runtime`, `build` or `test` (ADR-003, R-NF-07), or `platform` when
//!    no Linux context builds it. The result must match
//!    `deps/allowlist.txt` in name, version, checksum, role ceiling and ADR
//!    tree, and each ADR must record the exact crate and version. The
//!    features enabled on each ADR root must match `deps/adr-roots.txt`.
//!    Every lockfile must match the analysed graphs exactly. Patches,
//!    source replacement, vendoring and path packages outside the
//!    repository's own crates all fail.
//! 2. No Python (CLAUDE.md). No Python files, packaging files, shebangs or
//!    interpreter invocations in scripts and workflows.
//! 3. Fuzz targets (TH-26, H-05). Every crate in `deps/fuzz-required.txt`
//!    owns a cargo-fuzz project with at least one target.
//! 4. Layering of the M2 domain crates (`docs/handoff/m2-design.md` section
//!    1). No M2 crate reaches an I/O crate, `fstp-domain` has no dependency
//!    path to `fstp-findings` or `fstp-engine` (I-10), and only
//!    `fstp-domain-testkit`, `fstp-celltest` and `fstp-api-testkit` take a
//!    test-only crate as a normal dependency.
//! 5. The M3 rules (`docs/handoff/m3-design.md` sections 2.4 to 2.6).
//!    `layering_m3` holds layering rules 1 to 9, `runtime` rule 10 (one
//!    async runtime per binary, only behind `fstp-rt`, ADR-002) and `funds`
//!    rule 11 (I-16, `deps/funds-allowed.txt`). `npm` is the lockfile gate
//!    of the ADR-003 amendment for `web/` and `e2e/`. `tier_b` is the Tier B
//!    release gate (I-74, ADR-001 A5): `--release` fails on a shipped Tier
//!    B version without a confirmation in `deps/tier-b-confirmations.txt`,
//!    and other builds report it. `git_source` admits a git package only
//!    when its pinned source string matches the allowlist (ADR-001 A3).
//!
//! 6. The M4 rules (`docs/handoff/m4-design.md` sections 1.3 and 3.9).
//!    `layering_m4` holds layering rules A1 to A10 with A2b and A9b, and
//!    `web_scan` is the TypeScript source scan of `web/src` (ADR-014).
//!
//! 7. The M9 rule I-75 (`docs/handoff/m9-design.md` section 3). `pq_hybrid`
//!    is a source scan: only `fstp-crypto` names moduletto, `mldsa` or
//!    `mlkem`, and inside it only the hybrid's own files do.
//!
//! The test-cell guard (`shipped_features`, issue 6): no shipped binary
//! package reaches a crate with the feature `test-cell` enabled, and none
//! links a test-only crate outside dev-dependencies.
//!
//! Run it from the repository root with `cargo run -p deps-check --locked`.
//! `--print-allowlist` prints an allowlist generated from the current graph,
//! keeping existing notes, for review before it replaces the file.

#![allow(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    reason = "R-NF-02 print ban: a build tool that reports to the terminal and never ships"
)]

mod allowlist;
mod cargo;
mod funds;
mod fuzz;
pub mod fuzzing;
mod git_source;
mod graph;
mod layering;
mod layering_m3;
mod layering_m4;
mod lockfile;
mod metadata;
mod npm;
mod pq_hybrid;
mod provenance;
mod python;
mod repo;
mod report;
mod run;
mod runtime;
mod sbom;
mod select;
mod select_run;
mod shipped_features;
mod tier_b;
mod web_scan;

pub use run::run;
