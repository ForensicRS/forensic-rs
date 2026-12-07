//! Compile-fail proof that the provenance model's forgery guarantees are
//! enforced by the type system, not just documented convention. Each fixture
//! under `tests/compile_fail/` must fail to compile; see `provenance` module
//! docs for the guarantee each one exercises.
//!
//! The fixtures compare rustc's error text, which changes between releases.
//! They are blessed for one toolchain, [`PINNED`], the one CI's `lint` job
//! uses; on any other toolchain this test says so and skips. To move the pin,
//! re-bless on the new toolchain (`TRYBUILD=overwrite cargo +X test --test
//! trybuild`) and change `PINNED` and the `lint` job together. With
//! `FORENSIC_RS_TRYBUILD_REQUIRED` set (the `lint` job sets it), a skip fails.

use std::process::Command;

/// The toolchain the `.stderr` fixtures are blessed for: CI's `lint` job.
const PINNED: &str = "1.99";

/// The `major.minor` of the toolchain running this test, from the `cargo`
/// that launched it.
fn toolchain() -> Option<String> {
    let cargo = std::env::var_os("CARGO")?;
    let out = Command::new(cargo).arg("-V").output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    // `cargo 1.99.0 (abc 2026-01-01)` -> `1.99`
    let version = text.split_whitespace().nth(1)?;
    let mut parts = version.split('.');
    Some(format!("{}.{}", parts.next()?, parts.next()?))
}

#[test]
fn compile_fail_tests() {
    match toolchain() {
        Some(v) if v == PINNED => {}
        other => {
            let why = format!(
                "the compile-fail fixtures are blessed for rustc {PINNED}, this is {}",
                other.as_deref().unwrap_or("an unknown toolchain")
            );
            // Set in CI's pinned job, so a skip there is a failure, never a silent pass.
            assert!(
                std::env::var_os("FORENSIC_RS_TRYBUILD_REQUIRED").is_none(),
                "{why}"
            );
            eprintln!("skipped: {why}");
            return;
        }
    }
    let t = trybuild::TestCases::new();
    t.compile_fail("tests/compile_fail/*.rs");
    // These prove a type has no `Serialize` impl, which only means something
    // when the `serde` feature puts `Serialize` in scope at all.
    #[cfg(feature = "serde")]
    t.compile_fail("tests/compile_fail/serde/*.rs");
}
