# ADR-0008: Resident memory does not scale with the evidence

- **Status:** accepted
- **Date:** 2026-11-28

## Context
IR teams run large cases, often several in parallel: multi-GB `$MFT`, `Security.evtx` and
`Windows.edb`, disk images with millions of files, runs with tens of millions of records.

An audit of the 0.14 code found memory that grows with the evidence on the main paths.

In core:
- the provenance store keeps one entry per minted record for the whole run, stores every
  source key twice, and copies everything again to write the side table;
- the pipeline keeps one error per failed record;
- every catalog-driven parser walks the whole VFS and builds its own list of matches;
- `RegistryCollector` builds all its output before yielding any.

In the parser crates:
- the EVTX reader decodes a whole log;
- the ESE reader reassembles every long value of a table;
- the NTFS volume keeps a name tree of every file;
- the frnsc-pipeline correlator keeps every `$MFT` path.

The only bounded pieces were the mount resolver's byte-budgeted cache, the `Limits`
budgets, the lazy `Walk`/`glob_iter`, and the bounded parallel channel. No disk-backed store
and no read cache existed.

## Decision
- **The rule.** Resident memory is a function of fixed budgets (`Limits`, cache sizes), not
  of the number of files, records, paths or entries in the evidence.
- **What may be resident:**
  - one unit of work (a chunk, a page, one directory listing up to
    `max_entries_per_container`);
  - bounded caches;
  - tables per artifact kind or definition;
  - the small side of a join.
- **The tools, in order of preference:**
  1. **Stream.** Iterators instead of `Vec`; `ParserRun::push` or a lazy pull instead of
     collecting records; chunked reads through `ReadAt` instead of `read_to_end`; no
     `walk(..).collect()`.
  2. **Intern.** One entry per distinct value. For example, a plain provenance mint is one
     entry per (source, acquisition, recovery), not one per record.
  3. **Read through a bounded cache** of file accesses: a byte-budgeted block cache over
     `ReadAt`, shared by the parsers.
  4. **Spill to a work directory**, only for data that is truly unbounded and must be read
     back at random.
- **Joins** hold the small side and stream the large one. The producers are ordered (or the
  plan DAG orders them) so the small side is complete first. Neither side is buffered whole.
- **Seams in core, backends downstream** (ADR-0002).
  - Each growable store is a trait in forensic-rs with an in-memory implementation, for tests
    and small runs: `ProvenanceBackend`, `Inventory`, the existing `TimelineStore`,
    `FactStore` and `SpillStore`.
  - The basic std-only file-backed implementations live downstream: frnsc-pipeline now,
    `frnsc-plan` later. Better backends (an embedded database, mmap, Parquet) can replace them
    behind the same trait.
- **A work directory is always chosen by the caller.** It is never next to the evidence and
  never the OS temporary directory by default. It is removed after a successful run, and
  nothing in it is part of the output.
- **The inventory is the single file index.** It is written once per source, as a stream.
  Parsers resolve their artifacts against it instead of each walking the VFS. Content hashes
  are computed lazily, when a file becomes a task input, not for every file during the
  inventory.
- **Measure.** A memory profile reports peak resident memory at growing input sizes. A fix is
  done when the peak stays flat as the input grows.

## Consequences
- **Some APIs become iterators or counters:**
  - pipeline results keep a bounded sample of errors plus counts per `ErrorKind`; every error
    is still emitted as a `Finding`;
  - provenance ids are shared by records with identical provenance.
- **A file-backed store may keep a small fixed-width index in memory** where a key-to-id
  lookup is needed (about 12–16 bytes per distinct source instead of about 300). Removing it
  needs an on-disk index, which a later backend can provide.
- **Spilling costs I/O and needs a writable directory,** so it is the last resort, not the
  default.
- **Parser crates are brought in line one by one.** The backlog is tracked in the design
  document: EVTX chunk streaming, ESE long values on demand, the NTFS tree and indexes,
  journal/syslog/audit streaming, and the sqlite/UAL parsers pushing records.
