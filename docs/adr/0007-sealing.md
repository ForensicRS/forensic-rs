# ADR-0007: Sealing plans and results outside core

- **Status:** proposed
- **Date:** 2026-11-28

## Context
A reproducible result is only useful as evidence if nobody can change the
plan, the lock or the results after the fact without it showing. forensic-rs
has no signature or hash implementation and no canonical serialization, and
keeps it that way (ADR-0002).

## Decision (proposed)
- **What is sealed:**
  - the plan;
  - its lock (ADR-0006);
  - the results manifest: component set, input hashes, and the sha256 of
    every output file.
- **For an AI-proposed plan,** the model identifier and the prompt or prompt
  hash that produced it are sealed too.
- **Canonical form:** JSON with sorted keys, no insignificant whitespace, and
  fixed number and string encodings (RFC 8785 JCS or a stricter subset).
  The types serialize through `BTreeMap`s and fixed-order structs, so they are
  already close to it.
- **Hash:** sha256, through the existing `Digest`/`ContentAddress` contract.
- **Signature:** Ed25519 over the canonical bytes, by the examiner's key.
- **Location:** all of it lives in `frnsc-plan`; forensic-rs holds no crypto.
- **Verification:** `plan verify` re-runs the locked plan, compares output
  hashes, and checks signatures. It needs no AI and no network.

## Consequences
- Key management (examiner keys, rotation, trust) is out of scope for the
  engine and must be documented for users.
- The canonical form freezes the serialization of `ForensicData`, `Finding`
  and `ForensicTimestamp`. Changing them changes every seal (ADR-0005).
- Open: JCS versus a project-specific canonical form; detached signatures
  versus an in-toto/DSSE envelope, to interoperate with supply-chain tooling.
