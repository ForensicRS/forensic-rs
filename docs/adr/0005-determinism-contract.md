# ADR-0005: Determinism contract: output is a function of the evidence

- **Status:** accepted
- **Date:** 2026-11-28
- **Amended:** 2026-12-07 (host filesystem metadata is not output)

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

## Amendment (2026-12-07): host filesystem metadata is not output

Moving the work from one machine to another showed two more leaks. The same
evidence, byte-identical (8,268 files checked by sha256), copied from an ext4
host to an XFS host, gave a different inventory digest and two different
timeline records:
- the inventory recorded directory sizes, which belong to the filesystem
  holding the evidence (ext4 4096, XFS varies with the entries), so every lock
  was a function of the host;
- `core.container_inventory` emitted the container's own `file.created` and
  `file.accessed`. On a folder of collected files those are when the copy was
  made and when it was last read.

Within one machine, runs stayed byte-identical, which is why neither showed.

Decision:
- **Facts about the examiner's filesystem are not output.** A field whose value
  depends on where the evidence sits (its directory sizes, its birth and access
  times as a copy) is left out, not normalized.
- **The inventory records no size for a directory.** `InventoryEntry::size` is
  `None` for directories; files keep theirs.
- **A container's own record carries no birth or access time.** Its
  `file.mtime` (and `container.timestamp`) stay: a copy that preserves times,
  such as `rsync -a`, preserves them. Member records keep every time, because
  those come from inside the container.

Consequences:
- Every inventory digest, and with it every lock and seal made before this
  change, differs from what this engine produces. Old seals still verify their
  files; they no longer re-run (`plan verify --evidence`).
- The rule is narrow on purpose. A container that sits inside an image (an OLE
  file on an NTFS volume) also loses its birth and access times in this
  record; the NTFS parsers still emit them from `$STANDARD_INFORMATION` and
  `$FILE_NAME`.
