# ADR-0006: Plans with selectors, resolved into a lock

- **Status:** accepted
- **Date:** 2026-11-28, revised and accepted 2026-11-29
- **Amended by:** ADR-0007 (a plan's digest is computed over its canonical JSON); 2026-12-07
  (the engine names its local crates by commit); 2026-12-12 (confined folder sources, inputs
  re-checked after the run; the engine names its build and binary; confined folders resolve
  absolute links from the folder, as a chroot); 2026-12-13 (the inventory records link
  targets)

## Context
A case is hundreds of files across triage collections and disk images. A plan
that names host paths is neither portable nor reviewable, and a plan that says
only "parse the event logs" is not reproducible on its own.

What already existed:
- `ParseContext::locate_artifact_files` resolves ForensicArtifacts definitions
  (frnsc-artifacts, 736 definitions pinned to `KB_COMMIT`), sorted.
- It expands `%%users.*%%` per user and records the SID (`LocatedFile.sid`).
- `MountResolver` descends images into volumes.
- The inventory (ADR-0008) lists each source once, with each file's probed
  format, and `hash_entry` hashes an entry on demand.
- Format crates group a file with its companions as a `Mounted::FileSet`
  (`EseLogSetFactory`, `SqliteWalSetFactory`).

## Decision
The model is proven in frnsc-pipeline (`src/plan/`, commands
`plan schema | init | validate | lock | run`) and moves into forensic-rs once it
is stable (ADR-0002). forensic-rs did not change for it.

- **The plan is the intent; the lock is the resolution,** like
  `Cargo.toml`/`Cargo.lock`. Both are JSON.
- **The plan:**
  - `plan_version`;
  - `tasks`, one per parser, each with `select`: a list of selectors;
  - `analyzers`, by name.

  It names no path and no evidence. Its JSON Schema comes from `ValueSchema`
  (ADR-0003); that is what an AI is given to propose one. A plan's digest is the
  sha256 of its compact JSON.
- **Selectors, v1: a ForensicArtifacts definition or group** that the parser
  declares (`Requirement::Artifact`). A parser with no declared definition
  cannot be planned yet (`core.container_inventory`, `core.registry_collector`,
  the NTFS `$I30`/`$SDS` parsers, FeatureUsage). In v1, 28 of the
  pipeline's 33 parsers can be planned.
- **Fan-out is per parser per source.** One task resolves every file its
  selectors locate in that source.
- **Validation** runs before any evidence is touched. It checks that:
  - each parser exists, can be planned, and appears once;
  - each selected definition is in the KB and declared by the parser;
  - each analyzer exists.
- **The lock** records:
  - **identity:** the plan digest, the engine (tool, version, sha256 of its
    `Cargo.lock`, and each local crate's commit; see the amendment below), the KB commit, the host and the acquisition;
  - **components:** every component at its version, including the file-set
    factories used for companions;
  - **per source:** the label and locator (no host path), the sha256 of its
    inventory, the hive `Registry` backend with every file it opened, and the
    tasks in execution order (parser id order).
  - **per task:** each located file, with its definition, group member, SID,
    size and sha256, plus its companions (`companion_of`). Definitions with no
    file are listed as `unresolved`; matched directories as `directories`.
- **How the lock is resolved:**
  1. Selectors are located against the inventory with the same
     `locate_artifact_files` the parsers use.
  2. Each located file is offered to the file-set factories, and their
     non-primary members are locked with it. A parser replays an ESE log or a
     SQLite WAL, so the lock must name them.
  3. The registry backend is built over a recording filesystem, which learns
     the hives and logs it reads.
  4. Every distinct file is hashed once, streamed, when it becomes an input
     (ADR-0008).

  The same plan over the same evidence gives the same lock, byte for byte,
  wherever the evidence sits.
- **Running a lock:**
  - **It refuses before writing anything** when any of these differ from the
    lock: the engine, the KB commit, a component version, the host, the sources,
    an inventory digest, or any input's size or sha256.
  - **It reads only what the lock names.** The parsers run serially over a view
    of each source (`LockedFs`):
    - listings, metadata and link targets (`read_link`) pass through, because
      the verified inventory digest already fixes every path, kind, size and
      the target stored in every link (amended 2026-12-13);
    - opening an existing file the lock does not name is refused as "not found",
      counted, and reported (the run summary, and one `ReadOutsideLock`
      finding);
    - a missing path stays a plain "not found".

    Nothing outside the lock can shape the output.
  - **The run's manifest names the plan digest and the lock's sha256.**

## Consequences
- Selector resolution reuses the catalog the parsers already use, so a plan
  names "Security event log" or "Chrome history per user" the way an analyst
  does.
- A lock exposes the knowledge base's reach. A plan that includes Linux parsers
  locks Windows files on a Windows triage through the file-name fallback
  (`*.log`). That is what a plain run feeds those parsers too. A plan should be
  narrowed to the evidence's OS.
- A refused open shows that a plan left something out. Narrowing a parser's
  selectors produces refusals for the files it would otherwise read. That
  includes the run's first real one, a SQLite `-wal`, which is why the lock now
  names companions.
- Over the Unizar W10-PC5 triage (817 files), the 28-task plan locks 244 files
  (342 MB) in about 3 s. The run is byte-identical on two runs, refuses nothing,
  and every planned parser produces as many records as in a plain run.

Limits of v1:
- **Enforcement is per source, not per task.** A parser can read a file that
  another task locked, so per-task attribution in the lock describes selection,
  not proof of what a parser opened. Isolating tasks needs a per-parser view in
  `ParseContext`.
- **Metadata beyond path, kind and size is not locked.** Timestamps and
  attributes from `metadata()` are evidence state the inventory does not hash.
  A parser that emits a file's timestamps depends on them.
- **The locked-path set is resident.** It grows with the number of locked
  inputs, not with the evidence. A sorted file-backed lookup replaces it if
  locks reach about 100k inputs.
- **The locator matches directories.** `locate_files` and `locate_files_in`
  return a directory a file glob matches (a triage that holds `History` as a
  folder). The lock lists it under `directories` rather than locking it.
- **A plain run and a locked run each walk the source once more** (the
  inventory check, then hashing). The evidence layer still builds the registry
  once more than needed.

Deferred:
- format and explicit-path selectors, which need a way to hand a parser its
  inputs (a `ParseContext` task-input seam);
- per-file and per-user fan-out, with the content-addressed result cache that
  makes it pay;
- parameters on plan nodes, added when the first component declares a
  schema;
- explicit DAG edges between parsers and analyzers (execution order is parser
  id order today);
- parallel locked runs (they need canonical output, ADR-0005);
- sealing the plan, lock and manifest (ADR-0007).

## Amendment (2026-12-07): the engine names its local crates by commit

`Cargo.lock` pins every registry and git crate, but a crate patched to a local
checkout appears there with a version and no source. While 0.14 is not on
crates.io the engine is built that way: forensic-rs and every frnsc crate are
local checkouts. A change to their code changed the output without changing
the engine identity, so `plan run` would have run an old lock on a different
engine without a word. The fix of ADR-0005's host-metadata leak was such a
change; it was caught only because a dependency bump changed `Cargo.lock` in
the same build.

Decision:
- **The engine lists its local crates.** `engine.sources` names each crate
  built from a local checkout (and the engine's own crate) with its git commit
  and whether the checkout had uncommitted changes. It is absent when every
  crate is pinned, so earlier locks and seals read the same.
- **Only a committed engine is sealed.** A run whose engine was built from
  uncommitted or unknown sources is not sealed, and such a seal fails
  `verify` (the `engine` check). Development can opt in explicitly; the seal
  then still records the engine as dirty.
- **Commits, not source hashes.** A commit is readable (the lock says which
  forensic-rs ran) and the same on every machine. Hashing the source tree was
  rejected: it is opaque and breaks on line endings and file order.

Consequences:
- The engine records where its crates came from only as far as cargo's
  configuration files show it: a patch passed with `--config` on the command
  line cannot be traced, and those crates are recorded as `unknown` (not
  sealable). The local build patches through `.cargo/config.toml`.
- Every lock records commits, so committing any of the local crates gives a
  new engine identity, as a `Cargo.lock` change does.

## Amendment (2026-12-12): what a locked run can read, and when it is checked

The 0.14 review found two ways a locked run could read bytes the lock did not
fix:
- **A symlink out of a folder source.** A `Security.evtx` in a triage folder
  that linked to a file of the examiner's machine was hashed into the lock and
  would have been parsed, and its records could reach the model. A copy of the
  evidence elsewhere resolves the link to a different file.
- **A file that changes between the check and the read.** `run` hashes every
  input before running, then parsers reopen the files. On evidence that is not
  read-only, the bytes parsed could differ from the bytes hashed.

Decision:
- **Folder sources are confined.** A folder is read through
  `StdVirtualFS::confined_to(root)`, which resolves every symlink itself as if
  the folder were the root of the system it came from (a chroot). A relative
  target resolves from the link's directory (`etc/localtime -> zone`). An
  absolute target resolves from the folder: in a collected Linux root,
  `etc/systemd/system/syslog.service -> /usr/lib/systemd/system/rsyslog.service`
  is the collection's own `usr/lib/...`, so an absolute link never reaches the
  examiner's files and means on every copy what it meant on the host. A `..`
  that climbs above the folder is refused: a folder is not always a filesystem
  root, so nothing it could mean is in the evidence. Refusal is an error naming
  the link and its stored target, never a host path; more than 40 links on one
  path (a loop) is an error too. The file opened is the resolved path, so the
  operating system follows no link of its own. The inventory still lists links
  as links, and since 2026-12-13 records each link's stored target: a parser
  may ask `FileSystem::read_link` for it (a systemd unit linked to `/dev/null`
  is masked, not missing), and the digest must fix what it answers. A lock over a folder with a refused link fails until the copy is
  fixed; a plain run reports the error and a finding, and parses nothing
  through the link. (Absolute targets were refused at first,
  which on a UAC collection of an Ubuntu host lost `etc/localtime` and every
  enabled systemd unit.)
- **Inputs are hashed again after the run.** A locked run re-hashes every input
  once its outputs are written. A difference fails the run before
  `manifest.json` is written, so the run cannot be sealed.
- **A verify work directory is never deleted.** The re-run works in a new
  `verify-<pid>` subdirectory and removes only that; an existing one is an
  error, never reused.

Limits:
- A file changed and restored within one run is not detected: only content
  hashed while it is read would be (a reader that hashes every byte it serves,
  or a content-addressed copy of the inputs). Evidence should be read-only.
- Confinement checks a path when it is opened. A link swapped between that
  check and the open is a race on the examiner's own disk, outside this threat
  model.

## Amendment (2026-12-12): the engine names its build and its binary

The engine identity named `Cargo.lock` and each local crate's commit. The 0.14
review listed what changes the code that runs without changing either: the
compiler, the target, the profile and its options, the features, `RUSTFLAGS`;
a patch given with `--config` on the command line (the identity read only
config files, so it could name a clean checkout while compiling another);
dependencies resolved without `--locked` (`cargo install`), while the shipped
`Cargo.lock` is what the identity hashes; an edited registry source; a
gitignored file compiled in.

Decision:
- **The engine names its build.** `engine.build`: `rustc -V`, the target
  triple, the profile, the opt-level, debug assertions, the enabled features
  and the sha256 of `RUSTFLAGS` (hashed: flags can hold host paths).
- **The engine names its binary, and a lock runs only on it.** `engine.binary`
  is the sha256 of the running executable, read once per process. A lock, a
  seal's re-run and a verifier's re-run compare the whole engine, so they refuse
  a different binary, which catches every difference above, seen or not.
  A binary that cannot read itself records `unknown` and is not sealed.
- **The unit of reproduction is the released binary.** A verifier re-runs a
  seal with the binary it names: the release that binary came from, published
  with its sha256. A locally built engine reproduces only its own runs until
  release builds are bit-reproducible (pinned toolchain, `--remap-path-prefix`,
  `--locked`), which is the release work's job.

Consequences:
- Locks and seals made before this amendment have no `build` or `binary`; they
  no longer run (as with any engine change), and their files still verify.
- `plan verify`'s `engine` check names the build and binary a re-run needs.

