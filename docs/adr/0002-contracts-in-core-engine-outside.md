# ADR-0002: Contracts in forensic-rs, engine and crypto outside it

- **Status:** accepted
- **Date:** 2026-11-28

## Context
Reproducible plans need several new pieces:
- component identity;
- a plan and lock data model;
- a canonical serialization;
- content hashing;
- an executor with a result cache;
- signatures;
- a CLI.

forensic-rs is a framework crate with four runtime dependencies
(`compact_str`, `log`, optional `serde`/`serde_json`) and no crypto, async or
I/O policy. Its hashing is already a contract only (`traits::digest::Digest`,
`ContentAddress`), with the algorithm left to the caller.

## Decision
- **forensic-rs holds the contracts:**
  - `ComponentRef`/`ComponentKind` and `version()` on every component trait
    (ADR-0004);
  - the plan and lock data types, when they land (ADR-0006);
  - the canonical form they serialize to.

  These need no new dependency.
- **A new repository, `frnsc-plan`, holds the engine:**
  - the executor;
  - the content-addressed result cache;
  - the `Digest` implementations (sha256);
  - Ed25519 sealing (ADR-0007);
  - the `plan validate | sign | run | verify` CLI.

  It builds on frnsc-pipeline, which already wires every parser crate into a
  runnable catalog.
- **Until `frnsc-plan` exists,** frnsc-pipeline carries the first pieces (a
  sha256 `Digest` and a run manifest), so they are proven on real runs before
  being moved.

## Consequences
- forensic-rs stays dependency-light and auditable; adding a signature scheme
  never forces a core release.
- Anyone can write their own engine against the same contracts, and a plan
  sealed by one engine can be verified by another.
- One more repository to keep in step with the 0.14 line.
