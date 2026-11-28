# ADR-0005: Determinism contract: output is a function of the evidence

- **Status:** accepted
- **Date:** 2026-11-28

## Context
Reproducibility (ADR-0001) only holds if the same evidence, plan and component
versions give the same bytes. Most of this is already true:
- `ForensicData` fields, registries and `Finding.metadata` are `BTreeMap`s;
- the mount resolver breaks probe ties by factory name;
- located artifact files and `expand_key_pattern` results are sorted;
- no crate on the pipeline path reads a clock, randomness or the network;
- frnsc-pipeline's serial run is tested to be byte-identical twice.

Three leaks were found:
- `StdVirtualFS::read_dir` returns entries in host filesystem order, so a walk
  over a folder of loose files differs between machines.
- frnsc-pipeline writes the absolute host path of the evidence into
  `summary.json`.
- `ParallelPipeline` writes records in worker completion order, and
  provenance ids follow it.

## Decision
- **Listings are sorted.** Every `FileSystem::read_dir` in the ecosystem
  returns entries sorted by name. `StdVirtualFS` sorts; NTFS already does.
- **No host paths in output.** Evidence is named by a path relative to the
  evidence root, or by its content hash, never by where it sits on the
  examiner's disk.
- **Order is a function of the evidence.** Emission order may depend on the
  evidence and the component set, never on threads, hash seeds, the clock or
  the host.
- **Parallel output is not reproducible until canonicalized.** Until the
  engine canonicalizes it (sorting records and renumbering provenance ids), a
  parallel run's manifest says `"reproducible": false`, and only serial runs
  back a sealed result.
- **Non-determinism is declared.** A component that cannot meet this contract
  (live sources, anything reading the clock or the network) must say so, and
  is excluded from forensic-mode plans.
- **Hashes cover what was written.** A run manifest records the sha256 of
  every output file. Two runs reproduce each other when their manifests are
  equal.

## Consequences
- `ForensicTimestamp`, `ForensicData` and `Finding` serialization are now part
  of the reproducibility surface: changing their serde format changes every
  hash, so it is a versioned change.
- Live backends (frnsc-liveregistry-rs, frnsc-triage) are non-deterministic
  by nature, and can be a plan's input only through a collected, hashed copy.
- Making parallel runs reproducible (canonicalization) is future engine work.
