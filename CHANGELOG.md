# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.14.0] - Unreleased

### Fixed
- `catalog::file_name_patterns` no longer takes a depth-limited `**` (`Tasks\**10`) for a file name,
  so the name search no longer finds every file whose name ends in the depth.

### Changed
- A definition that matches more keys than the registry collector's cap is now reported as
  `ForensicError::LimitExceeded` (it was `Other`), so a cap can be told from damage.

### Added
- `RegistryCollector::with_max_keys` sets how many keys of one definition are collected
  (`MAX_KEYS_PER_DEFINITION`, 10,000, by default).
- `ForensicRows::incomplete_scan` (`None` by default) and `IncompleteScan { skipped, truncated }`: a
  row cursor can say it lost data, which until now only a log could. `IncompleteScan::into_error`
  turns it into a `Corrupt` error for a parser's record stream; `RowIterator::incomplete_scan` keeps
  it. Separate from `scan_report`, which describes a recovery scan.
- `AuthorizedForensicDb` cursors forward `incomplete_scan`, and now `scan_report` too, which they
  dropped.
- Several evidence items in one investigation (memory-source items 33, 34, 35, 39):
  `SourceKey::Item` (`SourceKey::in_item`, `EvidenceItem::scope`, `EvidenceLocator::to_item_source_key`)
  so the same path or key in two items is two sources; `FactStore::observe_from` with an `Origin`
  (item and observation time): equal values corroborate only across distinct items, the same item
  again is `ObservationOutcome::Repeated`, and `FactObservation::origins` lists the witnesses;
  `TriageSources::with_acquisition`; `pipeline::evidence_run::EvidenceRun`, one pass per item over
  its own sources and acquisition, on a shared provenance store, `FactStore` and `TimelineStore`.
  `observe` is unchanged. Confidence raised by independent agreement is not done.
- `Registry::key_cell` / `RegKey::key_cell`: the key's cell offset in its hive (`None` by default). `RegistryCollector` exports it as `registry.key.cell` (`dictionary::REGISTRY_KEY_CELL`) and `memory::record_locus` reads it back as `Locus::Hive { cell, value_index: 0 }`.

- `MemoryImage::source_key` (defaulted to `None`): the capture's own `SourceKey`, so a parser mints
  memory records from the capture and not from a placeholder. `TestingMemoryImage::with_source_key`.
  `HostProfile::resolve_from_context` uses it when the run's acquisition is memory, instead of a
  `SourceKey::Live` that named no machine's registry.
- `dictionary::{MEMORY_THREAD_CREATE_TIME, MEMORY_THREAD_EXIT_TIME, MEMORY_MODULE_LOAD_TIME,
  MEMORY_HIVE_LAST_WRITE, MEMORY_CAPTURE_TIME}`: names for the memory times ECS lacks.
- `core::escape` (`escape_segment`, `unescape_segment`, `qualified`, `reorders_or_hides`,
  `MAX_SEGMENT_LEN`): one way for every backend that lists guest-named entries to write a guest name
  as a path segment. Separators, `%`, glob characters, control and bidi-reordering characters and a
  whole name of `.`/`..` are percent-encoded; an over-long name is cut and carries a `%~<hex>`
  qualifier.
- `Registry::{keys_partial_raw, values_partial_raw}` (defaulted over the lazy iterators),
  `RegKey::{keys_partial, values_partial}` and `OwnedRegKey`'s, returning `Listing`: the entries that
  could be read, the first `MAX_LISTING_ERRORS` errors of the rest and how many there were. A
  partial listing is not proof of absence.
- `CaseFoldFs` (`core::fs::casefold`): a case-insensitive view of a case-sensitive file system,
  for Windows evidence read on Linux (a triage extracted as `WINDOWS`, read as `Windows`).
  Each component is tried as spelled first and folded through the directory listings only when
  it does not exist, so an exact name always wins; two entries that differ only in case with no
  exact match are an error naming them, not a guess; the fold is NTFS's (simple per-character
  upper case, no normalization); only names the wrapped file system listed are used; caches are
  capped. Over a file system that is already insensitive it passes every call through.
- `StdVirtualFS::case_sensitivity` reports what the host does, probed at the evidence folder
  (`probe_case_sensitivity`: swap the case of a real entry's name and see whether it is the same
  file). It used to report the trait default, `Insensitive`, on every host; on Linux it is now
  `Sensitive`, so `Glob` and `ChRootFileSystem` see the real behaviour.
- `WindowsArtifacts::LogFile` for the NTFS transaction log (`$LogFile`), next to `UsnJrnl`.
- `FileSystem::read_link` (defaulted to `unsupported`): the target stored in a symlink, as the
  evidence records it, never resolved. `StdVirtualFS` implements it (a confined one resolves only
  the link's parent, inside the root) and every view over another filesystem passes it through,
  so a parser can tell a systemd unit masked with a link to `/dev/null` from a missing file.
  `InventoryEntry::link_target` records each link's target, so the inventory digest covers where
  every link points.
- `PipelineResult::parser_stats`: each parser's records, findings and errors, an entry for every
  parser that ran (zero records included) or failed to start, so a parser that read nothing is
  visible. `TaskStats` gains `errors_total` (also counted per task by `ParallelPipeline`) and is
  `#[non_exhaustive]`.
- `StdVirtualFS::confined_to(root)`: a host filesystem for a folder of evidence, which never
  reads outside it. It resolves symlinks itself as if `root` were the system's root (a chroot):
  a relative target from the link's directory, an absolute one from `root`
  (`/usr/lib/systemd/system/rsyslog.service` in a collected Linux root is the collection's own),
  and a `..` that climbs above `root` is refused with an error naming the link and its stored
  target, never the host path; a loop (more than `MAX_LINK_HOPS`) is an error. The file opened
  is the resolved path (ADR-0006, amended 2026-12-12).
- `Analyzer::parser_finished` (defaulted): called after each parser's records, in run order, so a
  join holds only the small side and streams the large one once the small side is complete.
- `TriageSources::{inventory, with_inventory}` and `catalog::locate_files_in`: with an inventory
  attached, `ParseContext::locate_artifact_files` locates artifacts in one pass over it instead of
  every parser walking the filesystem; the files found are the same (ADR-0008).
- `inventory::{Inventory, InventoryWriter, InventoryEntry, EntryKind, MemoryInventory,
  InventoryBuilder, InventoryStats, hash_entry}`: a source's filesystem listed once, entry by
  entry, in walk order, with each file's probed format; content hashed on demand, not during the
  walk. `MountResolver::probe` names the factory that would win a file without mounting it
  (ADR-0008).
- `TriageContext::with_provenance_store`: run with a store over another backend.
- `BlockCache::invalidate` (for append-only files whose last block grows), `Serialize`/
  `Deserialize` on `StoredRecord`/`StoredDerivation`, and `ProvenanceJsonlSink` refusing to write a
  side table when the store's backend reports a storage error.
- `core::cache::{BlockCache, CachedReadAt}`: a shared, byte-bounded LRU of fixed-size blocks
  over any `ReadAt`, with deterministic (counter-based) eviction, and
  `Limits::max_read_cache_bytes` (64 MiB) for its budget. The file-access cache parsers and
  file-backed stores read through instead of copying whole files (ADR-0008).
- `provenance::{ProvenanceBackend, MemoryProvenanceBackend, StoredRecord, StoredDerivation}` and
  `ProvenanceStore::with_backend`/`health`: the store's sources and records live in a pluggable,
  append-only backend, in memory by default; a file-backed one (downstream) keeps a run's
  provenance off the heap. The store still owns minting and interning.
- `pipeline::errors::{ErrorLog, MAX_KEPT_ERRORS}`: a run's non-fatal errors as the first 100 in
  full plus counts by `ErrorKind`; `PipelineEvent::TaskErrorsDropped` carries a worker's counts.
- `ProvenanceStore::write_side_table`: streams `provenance.json` element by element, the same
  bytes as serializing `to_side_table`, without building it.
- `examples/memory_profile`: peak resident memory of the walk, glob and pipeline stages at
  growing sizes (ADR-0008).
- ADR-0008 (bounded memory): resident memory must not scale with the evidence; AGENTS.md
  "Memory Bounds" and the tool-review skill check for it.
- `ValueSchema::Constrained` with `Constrained { description, default, allowed, minimum, maximum }`,
  built with `ValueSchema::{description, default_value, one_of, minimum, maximum}`: a tool's
  parameters say what they mean, what they default to, and which values and ranges they accept.
  `validate()` enforces the allowed set (integers by value) and inclusive numeric bounds (exact for
  integers) with the same path-located errors. `ObjectSchema::{properties, required_properties,
  allows_additional_properties}` read an object schema without going through serde.
- `ValueSchema::to_json_schema(BytesEncoding)` (`serde` feature): the JSON Schema a protocol adapter
  publishes, moved out of `examples/mcp_stdio_server.rs` so every MCP server and a plan validator
  share one rendering (`docs/adr/0003-one-schema-model.md`). The adapter names its bytes encoding.
- `component::{ComponentKind, ComponentRef}`: the versioned identity (kind, id, version) of every
  component that shapes a run's output, totally ordered and serializable, with
  `ComponentRef::{of_parser, of_format, of_enricher, of_analyzer, of_sink, of_tool}`.
  `TriagePipeline::components()`, `ParallelPipeline::components()` and
  `MountResolver::components()` list what a run used, so an engine can record it in a run manifest
  (`docs/adr/0004-versioned-component-identity.md`).
- `docs/adr/`: architecture decision records for AI-directed, reproducible plans (ADR-0001 to
  ADR-0010). ADR-0006 (plans and locks) is accepted as built in frnsc-pipeline: definition
  selectors, a lock with every input's sha256 and companions, and locked runs that read only the
  locked files; its limits and deferred work are listed in the record. ADR-0007 (sealing) is
  accepted as built in the new frnsc-plan crate: canonical JSON (a strict RFC 8785 subset),
  Ed25519 examiner keys, DSSE seals of a locked run, and verification without AI or network.
  forensic-rs itself still holds no crypto. ADR-0009 (approvals) is accepted as built in
  frnsc-plan and frnsc-pipeline: a DSSE approval of a lock, signed before the run, that a
  locked run can be gated on and that its manifest and seal name. ADR-0010 (MCP forensic mode)
  is accepted as built in frnsc-pipeline on the new frnsc-mcp transport: the model proposes
  and reads run outputs; the examiner approves and seals in a terminal.
- `RegistryExt::expand_key_pattern_paths` and `open_key_path`, with `KeyPath`/`KeySegment`: a
  match keeps every wildcard-matched segment's stored name, so a key whose name decodes lossily is
  reached and reopened (and two whose names decode alike stay two). `expand_key_pattern` is now its
  text view, and the expansion descends from the parent key instead of reopening every path from
  the hive root. `RegKey::open_stored(&RegString)`. `core.registry_collector` and catalog value
  resolution reopen matches by `KeyPath`.
- `TestingRegistry::{add_key_raw, add_value_raw}` hold a name exactly as stored, malformed bytes
  included; such a name lists with its bytes and reopens through `open_entry_raw`/
  `read_entry_raw`, which the double now implements by stored name.
- `utils::testing::{registry_walk, assert_registry_walk}`: a backend-independent check over any `Registry` — every listed key and value reopens and reads back by its stored name, and the lazy and `Vec` enumerations agree. `dictionary::REGISTRY_VALUE_RAW` (`registry.value_raw`, a ForensicRS extension) for a value name's bytes when its decode is lossy.
- Declared output fields: `ParserDescriptor::fields`/`with_fields` with `FieldSpec` (`required`, `optional`, `family` for dynamic names), `FieldType`, `Presence`, and `ParserDescriptor::field_violations`. `utils::testing::assert_records_conform` fails a test on an undeclared field, a wrong type or a missing required field; `draft_field_specs` prints a starting declaration from observed records. `core.registry_collector` and `core.container_inventory` declare theirs.
- `Field::Bool` and `Field::Bytes`, `From<Vec<u8>>`/`From<&[u8]>`, `TryInto<bool>`/`TryInto<&[u8]>`, `ForensicData::{field_as_bool, field_as_bytes}` and `field::to_hex`. `Bytes` serializes as a lowercase hex string; `ForensicValue::{Bool, Binary}` now convert to and from them (`Binary` became `Null` before).
- `err::ErrorKind` and `ForensicError::kind()`: what a caller should do about an error
  (`NotFound`, `Unsupported`, `Corrupt`, `Io`, `LimitExceeded`, `Cancelled`, `Denied`, `Other`),
  independent of the subsystem, looking through `with_path`/`with_offset` context.
  `ForensicError::is_not_found()` is the general "expected absence" test.
- `ForensicError::{Cancelled, LimitExceeded, Unsupported}` and their constructors
  (`cancelled`, `limit_exceeded`, `unsupported`), plus `ForensicError::limit()`. Cancellation and
  `Limits` budgets were `Other` errors with a message string; they are now typed.
  `LimitExceeded::MaterializedBytes` covers `MemorySpillStore`.
- `CapabilityError::from_forensic(error, what)`: maps a backend error to a capability error kind
  by `ErrorKind` (a missing key or file is `NotFound`, no longer `Internal`), without leaking the
  backend's message.

- The memory-forensics contract (`src/memory/`, in the prelude), so any memory backend can
  plug in and analyzers, parsers and tools written against it work on every backend:
  - `Va`, `Pa` (checked arithmetic only, serialized as `"0x…"`), `PageSize`;
    `Va::is_canonical` / `is_upper_half` for a space's `AddressSpace::va_bits` (48 by default
    for 8-byte pointers, 57 for 5-level paging);
  - `Validity`, `Backing`, `ReadReport`: which bytes of a read are real, run by run;
  - `PhysicalMemory`, `PhysRange`, `MemoryInputInfo`: the captured physical memory;
  - `PagingFile`, `PagingFiles`: paging files supplied next to the capture (`pagefile.sys`,
    `swapfile.sys`), keyed by the OS's paging-file number, so a `Translation::PageFile` page
    reads as `Paged { data: true }`;
  - `AddressSpace`, `Translation` (including `FileBacked` for pages of a mapped file),
    `SpaceId`, `InvalidReason`, and `AddressSpaceExt` (typed and
    bounded string reads returning `MemValue`). `read_bytes` refuses lengths above `MAX_READ`
    (16 MiB) instead of allocating them; the string readers return `Bounded<T>`, which says
    when the bound cut the string;
  - `MemValue` (`Known` / `Unavailable(Validity)` / `Unsupported`), `MemLocation`,
    `MemRecordMeta`, `RecordSource`, `MemRecordKey`, `MemRecordKind`, and the typed records
    `MemOsInfo`, `MemProcess`, `MemThread`, `MemModule`, `MemRegion` (+ `RegionKind`),
    `MemHandle`;
  - `MemoryImage` (with `as_registry`/`as_files` probes), `MemoryImageExt`, `MemorySpec`. Its
    `provenance()` returns the store the records' provenance ids were minted in, so consumers
    can resolve them. `MemRecordMeta::new` takes the record's validity (no default that could
    claim a full read), and liveness is stated only by `PhysicalMemory::is_live`.
    Kernel and process modules are separate kinds (`MemRecordKind::KernelModule`,
    `ProcessModule`), one per method, and `os()` is optional like every other kind.
- Memory integration points: `MountKind::Memory` / `Mounted::Memory` (+ `Mounted::as_memory`),
  `Requirement::Memory(MemorySpec)` resolved by `ParseContext::resolve`,
  `TriageSourcesBuilder::memory` / `TriageSources::memory` (the run's acquisition is then
  `Acquisition::Memory`, or `LiveApi` for a live source), `CommonArtifact::Memory(MemoryArtifact)`,
  `Locus::Memory` / `Locus::Physical`, `LocatorSegment::AddressSpace`,
  `AnomalyFlags::INFERRED_LAYOUT` (`inferred_layout`), `EntityKind::{Thread, Module, Driver,
  Handle}` with `EntityId::{thread, module, driver, handle}`, and the dictionary fields
  `PROCESS_PARENT_PID`, `PROCESS_START`, `PROCESS_END`, `PROCESS_THREAD_ID`, `DLL_NAME`,
  `DLL_PATH`, `MEMORY_VA`, `MEMORY_PA`, `MEMORY_VALIDITY`, `MEMORY_UNAVAILABLE`.
- Memory test doubles: `InMemoryPhysicalMemory`, `InMemoryPagingFile`, `TestingAddressSpace`, `TestingMemoryImage`,
  and `TestingFormatFactory::memory`.
- The in-memory registry in a run, and identity that meets across readers:
  - `MemoryImage::as_registry` returns an owned `Arc<dyn Registry>`, so a memory-only run
    passes it to `TriageSourcesBuilder::registry` and every registry parser reads the in-memory
    hives unchanged; `TestingMemoryImage::with_registry`;
  - `MemOsInfo::computer_name`;
  - `Registry::hive_source` (and `RegKey::hive_source` / `OwnedRegKey::hive_source`): the
    source of the hive that holds a key, `None` by default. `RegistryCollector` registers
    `SourceKey::Chain([hive, key path])` when the reader names one, so the same key read from
    the disk hive and from memory is two sources;
  - `traits::registry::canonical_key_path`: one form for a key path (short root designator,
    `\REGISTRY\MACHINE` and `\REGISTRY\USER` included, single `\` separators, names
    upper-cased). `EntityId::registry_key` uses it, so `HKEY_LOCAL_MACHINE\System` and
    `HKLM\SYSTEM` are one key. `EntityId::process` and `EntityId::thread` hash the start time's
    UTC instant (`<seconds>.<nanoseconds>`) instead of its `Debug` text, so one start time
    recorded by two sources is one process.
- Files recovered from memory in a run: `MemoryImage::as_files` returns an owned
  `Arc<dyn FileSystem>`, so a memory-only run passes it to `TriageSourcesBuilder::vfs` and file
  parsers read what memory holds of each file unchanged; `TestingMemoryImage::with_files`.
- A memory capture's timeline:
  - `TimelineRecordSink::with_locus`: a record's locus is part of its `EventId`, so records
    that share a source (a memory capture's) no longer collapse into one event. The default
    stays `Locus::Api`;
  - `memory::record_locus`: `Locus::Memory` from a record's `memory.space` and `memory.va`,
    else `Locus::Physical` from `memory.pa`; `dictionary::MEMORY_SPACE`;
  - registry hives as typed memory records: `MemHive` (root path, file, last write),
    `MemRecordKind::Hive`, `MemoryImage::hives`, `MemoryArtifact::Hive`,
    `TestingMemoryImage::with_hive`.
- `DataAccessError::Unsupported`, `ForensicError::unsupported` and `ForensicError::is_unsupported`:
  "this source does not provide that data at all", distinct from data that is missing or failed
  to read. `memory::unsupported(kind)`, which a `MemoryImage` returns for a record kind it does
  not provide, now uses it.
- Artifact locations (`src/catalog/`), in the ForensicArtifacts definition vocabulary:
  `ArtifactSource`, `ArtifactDefinition`, `SourceEntry`, `Os`, `Separator`,
  `RegistryValueRef`, the `ArtifactCatalog` trait and `SliceCatalog` (buildable as a `static`).
  `catalog::expand` turns a definition into drive-less globs and registry key patterns for one
  `HostProfile`; a missing host fact becomes a search pattern plus a note, never a default.
  `catalog::resolve_expansion` matches the result against a `FileSystem` and `Registry`.
- `Requirement::Artifact(ArtifactRef)` and `Requirement::artifact(name)`,
  `TriageSourcesBuilder::catalog`, and `ParseContext::{host_profile, resolve_artifact,
  resolve_artifact_for, resolve_files}`. `ParseContext::resolve` handles `Requirement::Artifact`.
- `ParseContext::locate_artifact_files` and `catalog::locate_files`: an artifact's files on any
  source layout. Locations first; when none of the requested definitions has a file there (a
  collection with its own layout, such as Triage-IR), one bounded walk for the file names the
  definitions end in. Each `LocatedFile` says how it was found (`FoundBy`), and
  `dictionary::ARTIFACT_LOCATED_BY` carries that onto records.
- `pipeline::registry_collector::RegistryCollector` (`core.registry_collector`): the raw registry keys
  and values every `REGISTRY_KEY`/`REGISTRY_VALUE` definition of the run's catalog names, uninterpreted,
  as `RegistryArtifacts::CatalogValues` records with the ECS `registry.*` fields. A key pattern
  ending in `\*` also matches the key's values (the ForensicArtifacts reading of `...\Run\*`).
- `dictionary::REGISTRY_{HIVE, KEY, PATH, VALUE, DATA_TYPE, DATA_STRINGS, DATA_BYTES, KEY_LAST_WRITE}`
  and `RegValueType::name()` (`REG_SZ`, ...).

### Changed

- **Breaking:** a parser whose `open` fails or panics is listed in the new
  `PipelineResult::parsers_failed`, no longer in `parsers_skipped`, which now means only that
  `can_parse` declined.
- **Breaking (output):** the inventory of a source holding symlinks records each one's target
  (`link_target`), so its digest differs from before and a lock made earlier for such a source
  must be made again. A source with no links keeps its digest.
- **Breaking (output):** the inventory records no size for a directory (`InventoryEntry::size`
  is `None`), and `core.container_inventory` no longer emits a container's own `file.created` and
  `file.accessed`; member records keep theirs. Both were facts about the examiner's filesystem,
  so the same evidence on two hosts gave different inventory digests and timelines. Every lock
  and seal made before changes (ADR-0005, amended).
- **Breaking:** `SourceHandle::mint` is interned: records with the same source, acquisition and
  recovery share one `ProvenanceId`, so the store grows per source, not per record (a 10M-record
  run over 1k sources peaks at 2.4 MiB instead of about 1 GiB). `record_count()` counts distinct
  provenance, not records. Source keys are stored once (a fingerprint index instead of a second
  copy).
- **Breaking:** `PipelineResult::errors` and `ParallelPipelineResult::errors` are an `ErrorLog`:
  `len()`/`is_empty()` count every error, `iter()` walks the kept ones. `PipelineEvent` is
  `#[non_exhaustive]`.
- `ProvenanceJsonlSink` streams its side table; `RegistryCollector` emits records key by key
  (`ParserRun::push`) instead of building all of them; `resolve(Requirement::File)` and
  `CoverageReport::compute` stop at the first glob match (ADR-0008).
- **Breaking:** `Analyzer`, `Enricher`, `TriageSink` and `FormatFactory` have a required
  `fn version(&self) -> &str`, `ParallelPipelineTask` a required `components()`, and
  `ToolDescriptor` a required `version` field. None has a default: a default would invent the
  version a reproducible run has to record. Return `env!("CARGO_PKG_VERSION")`.
- `StdVirtualFS::read_dir` lists entries sorted by path instead of in host filesystem order, so a
  walk over a folder of loose evidence gives the same order on every machine. `FileSystem::read_dir`
  documents that contract (`docs/adr/0005-determinism-contract.md`).
- `From<Field> for ForensicValue` is `TryFrom`: a `Field::Array` is refused (`Unsupported`)
  instead of being cut down to its first element, since `ForensicValue` has no list variant.
- `core.registry_collector` lists a key's values lazily, so one unreadable value is one `Err`
  record and the key's other values still arrive.
- **`EventRecord` no longer fills in what a record does not state.** `event_id` is
  `Option<u32>`, `provider`/`channel`/`computer` are `Option<String>`, and `level: EventLevel` is
  replaced by `severity: Option<u8>` (the level as stored, so LogAlways stays `0`) with
  `EventRecord::level()` mapping it to an `EventLevel`. `into_forensic_data` leaves an absent field
  out instead of writing `0`, `""` or Information, and a record with no channel is
  `WindowsEvents::Unknown`. `EventLogQuery::matches` does not match a record that lacks the
  filtered field.
- `TryFrom<RegValue> for u32` rejects a `QWord` that does not fit instead of truncating it.
- The prelude no longer re-exports the capability layer, the bridge, `fact_store` or `entity` (import them from `forensic_rs::capabilities`, `::bridge`, ...): they are for tools that serve or correlate evidence, not for parsers. `prelude::windows` is `prelude::reg_windows`, so it never collides with a crate's own `windows` module.
- **One provider model: capabilities.** `ResourceProvider` is the only provider trait; the bridge and the MCP-style `ScopedCapabilityRegistry` serve the same providers through the same access-policy checks.
  - `CancellationToken` moved to `core::cancel` (still in the prelude). `forensic_rs::bridge::CancellationToken` no longer exists.
  - `ResourceProvider` gained `children_page(path, PageRequest, cancel) -> Page<ResourceEntry>` (default: a slice of `children()`) so a provider with a huge listing can page itself, and `probe_value(path, cancel) -> CapabilityValue` (default: `read()` converted), the value hooks inspect. `Page::{from_vec, with_total}` build pages with a correct `total`/`next_offset`. `ResourceProvider` is implemented for `Box<T>` and `Arc<T>`.
  - `AccessPolicy::allows_all_children(context, provider_id, path)` (default `false`; `AllowAllPolicy` says `true`): when it holds, `ScopedCapabilityRegistry::list_resources` lets the provider page the listing (`children_page`) instead of materializing and filtering every child. `AuditedAccessPolicy` keeps the default, so audited registries still check (and audit) every child.
  - `ScopedCapabilityRegistry::list_resources` keeps the provider's order instead of re-sorting by `ResourceId`, so a page is the same whichever side pages it. Providers must return children in a deterministic order; `VfsProvider` now sorts its directory listing by path (it was the host's `read_dir` order, which the registry used to sort away).
  - The built-in `RegistryProvider`, `VfsProvider`, `EventLogProvider` and `DatabaseProvider` moved from `bridge::providers` to `capabilities::providers` (re-exported from `capabilities` and the prelude) and implement only `ResourceProvider`. `with_name()` now sets the descriptor title; callers address a provider by its descriptor ID (`"registry"`, `"filesystem"`, `"event-log"`, `"database"`, or `with_resource_id`). They no longer swallow backend errors: a failing event iterator, row cursor, column read, `RegKey::info()` or (other than `Unsupported`) `event_count()` is an error, a cancelled listing is `Cancelled` rather than a silently truncated list, and a malformed record/row path (`Security/x`, `users`) is `NotFound` rather than record/row 0. `VfsProvider`'s hook peek reports a read error instead of an empty peek.
  - `ProviderHook` moved to `capabilities::hooks` and speaks capability types: `matches_value(path, &CapabilityValue)`, `virtual_children(parent, &CapabilityValue, virtual_path, PageRequest, cancel) -> CapabilityResult<Page<VirtualEntry>>`, `read_virtual(parent, virtual_path, cancel) -> CapabilityResult<ResourceContent>`, `metadata_virtual(..) -> CapabilityResult<ResourceMetadata>`, `action_ids`/`virtual_action_ids`. Hooks return `VirtualEntry` (name, kind, description); the provider assigns the `ResourceId`. `inject_hook_children`/`collect_hook_actions`/`split_virtual_path` take capability types.
  - Hooks attach through `HookedProvider<P>` (itself a `ResourceProvider`) on **any** provider, the filesystem included — VFS hooks were invisible through capabilities before. A matched node lists one `[hookname]` child per matching hook and everything below that segment is served by the hook, after the node is re-checked with `matches_path`/`matches_value` (a non-matching node has no virtual namespace: `NotFound`). This replaces two divergent behaviours: `RegistryProvider` appended `[hookname]` entries to a *key* listing (whose paths pointed at the key, not the value), and `VfsProvider` served a matched file's hook children directly at the file path with no segment. A filesystem hook's tree is now `<file>/[hookname]/...`. `with_hook`/`add_hook` reject a duplicate (`Conflict`) or path-unsafe (`InvalidInput`) hook name.
  - `TestingProviderHook` is built from `VirtualEntry`s and `ResourceContent` reads.
  - `ForensicBridge`'s worker owns a `CapabilityRegistry` and answers every request through `ScopedCapabilityRegistry` (`list_resource_providers`, `list_resources`, `read_resource`, `resource_metadata`, `list_node_actions`). `ForensicBridgeBuilder` takes `ResourceProvider`s (`add_provider`, `add_shared_provider`), tools (`add_tool`, so node actions name registered tools), `with_policy` (default `AllowAllPolicy`) and `with_access_context` (default `AccessContext::new("forensic-bridge", "local")`); `spawn()` returns `CapabilityResult<BridgeClient>` (`Conflict` on duplicate IDs, `Unavailable` when the thread cannot start, instead of a panic). `channel_capacity` is now honoured (a bounded channel; it was ignored).
  - `BridgeResponse` carries capability types: `Providers(Vec<ResourceProviderDescriptor>)`, `Children { origin, page: Page<ResourceEntry> }`, `Content { origin, content: ResourceContent }` (was `Value`), `Metadata { origin, metadata: ResourceMetadata }`, `Actions { origin, actions }` (IDs of registered, discoverable tools only), `Stopped`, `Error(CapabilityError)`. `origin` is a `ResourceId` (replaces `DataOrigin`). `BridgeRequest::Children` takes a `PageRequest`.
  - `BridgeClient` calls return typed `CapabilityResult`s (`list_providers` → descriptors, `children`/`children_page` → `Page<ResourceEntry>`, `read` → `ResourceContent`, `metadata` → `ResourceMetadata`, `actions` → IDs); a hidden or missing provider/path is `NotFound`, a stopped or timed-out worker `Unavailable`. New `with_timeout()` applies a timeout to the convenience calls; `request`/`request_timeout`/`children_cancellable`/`shutdown` are kept.
- `Registry::{values_iter_raw, keys_iter_raw}` yield `ForensicResult` items: one unreadable entry is an `Err` item and the enumeration goes on, where backends used to end it or drop the entry. New `Registry::{open_entry_raw, read_entry_raw}` and `RegKey::{open_entry, value_of}` reopen what a listing returned by its stored name. `KeyEntry` is `#[non_exhaustive]` (`KeyEntry::new`). `RecoveredValue.value` is `Option<RegValue>`: `None` when the data could not be traced back, instead of a placeholder.
- **Registry names and strings keep their stored bytes.** `RegString` holds the bytes as read, their encoding (UTF-16LE, Latin-1, UTF-8) and the decoded text, and says when the text is lossy; `RegMultiString` does the same for REG_MULTI_SZ. `KeyEntry.name`, value names (`values_raw`, `values_iter_raw`), `RecoveredKey/RecoveredValue.name` and `RegValue::{SZ, ExpandSZ, Link, MultiSZ}` carry them. Both deref to their text and compare with `&str`, so `as_str()`, `TryFrom<RegValue> for String` and `new_sz` callers are unchanged; `RegValue::raw_bytes` is the stored data. Build values with `RegValue::{new_sz, new_expand_sz, new_multi_sz}` or `.into()`.
- `EventRecord::into_forensic_data(host, provenance)` takes the run's host (it wrote an empty one) and classifies the channel with the new `WindowsEvents::from_channel`, which knows the Sysmon and PowerShell channels.
- **`Artifact` is an open name, not a closed enum.** It is a newtype over the `::`-separated string records already carried in `artifact.name` (`"Windows::Registry::ShellBags"`), compared, ordered and hashed by that string. `WindowsArtifacts`, `RegistryArtifacts`, `WindowsEvents`, `LinuxArtifacts`, `MacArtifacts`, `CommonArtifact`, `WebBrowsingArtifact` and `OtherOS` stay as the well-known names and convert with `.into()`/`Artifact::from` to exactly the strings they displayed as before, so `artifact.name` output is unchanged. A crate names an artifact of its own with `Artifact::from_static`/`Artifact::new`, with no change to forensic-rs. `Artifact::parse` checks the shape; `Artifact::UNKNOWN` replaces `Artifact::Unknown`; `platform()` and `is_under()` replace matching on the old variants. Porting: `Artifact::Windows(x)` → `Artifact::from(x)` (likewise `Linux`/`MacOs`/`Common`/`Other`); a pattern match becomes an equality or `is_under` test.
- **`ForensicData` no longer implements `Serialize`/`Deserialize`.** The impl silently dropped provenance, anomalies and confidence. `ForensicData::fields_only()` returns a serializable `FieldsOnly` view that says so in its name; `ProvenanceJsonlSink`, `JsonlTimelineSink` and `Finding`'s `related_data` use it. The field-map JSON is unchanged.
- **`From<bool> for Field` is `Field::Bool`**, not `U64(0|1)`: a flag is not a count. In JSON a bool field is `true`/`false`. `field_as_u64`/`TryInto<u64>` do not read a `Bool`, so code that tested `== Some(1)` must use `field_as_bool`.
- **Logging goes through the `log` crate.** `forensic_rs::{error, warn, info, debug, trace, log}!`
  forward to `log`'s macros under the same paths, so call sites are unchanged, and
  `logging::{Level, LevelFilter, Log, set_logger, set_max_level, ...}` are `log`'s types. Logging
  is now process-wide: the old per-thread channel logger silently dropped every message logged
  on a thread that had not installed one, which included every `ParallelPipeline` worker and the
  bridge worker. A binary installs a logger; a library never does. With none installed nothing
  is formatted. `utils::testing::{capture_logs, LogCapture, init_testing_logger}` capture logs in
  tests.
- `context::ForensicContext` is plain data carried by `TriageContext`. The thread-local copy and
  `initialize_context`, `context()`, `set_artifact`, `set_tenant`, `set_host` are removed: code
  that needs the host reads it from its `ParseContext`/`TriageContext` or the record, instead of
  getting an empty one on a thread nobody initialized.
- `RegistryError::{KeyNotFound, ValueNotFound}.key` is `Option<PredefinedHive>`: a live backend
  opening below a non-root handle does not know the hive, and must not name one.
  `ForensicError::registry_key_not_found`/`registry_value_not_found` take
  `impl Into<Option<PredefinedHive>>`, so existing calls compile unchanged.
- Fixed the `registry_key_not_found!`, `registry_value_not_found!` and `missing_data!` macros
  (wrong arity or argument type; they could not have compiled when used) and
  `ensure_max_length!`, which only accepted literals.

### Removed

- `utils::time::{Filetime, WinFiletime, UnixTimestamp, filetime_to_unix_timestamp, filetime_to_system_time}` and the `From<Filetime>` conversions: `ForensicTimestamp` is the one timestamp type (`ForensicTimestamp::from_win_filetime`, `to_win_filetime`).
- `bridge::{ForensicProvider, BridgeValue, NodeEntry, NodeType, DataOrigin}`, `bridge::providers`, `bridge::hooks`, `bridge::CancellationToken` and `capabilities::BridgeResourceProvider` (`capabilities/bridge_adapter.rs`): use `ResourceProvider`, `CapabilityValue` (`From<RegValue>` moved there), `ResourceEntry`/`ResourceKind`, `ResourceId`, `capabilities::providers`, `capabilities::hooks` and `core::cancel::CancellationToken`. The concrete providers' `add_hook` is gone; wrap them in `HookedProvider`.
- `RegValueRef`, `RegMultiSzRef`, `RegistryBuffer`, `RegValue::{serialized_size, write_into, write_into_ref}`, `RegValueType::parse_bytes`, `Registry::{values_raw_into, keys_raw_into}` and `RegKey/OwnedRegKey::{values_into, keys_into}` (no users outside core; they modelled strings as UTF-8).
- `artifact::artifact_from_str` (use `Artifact::parse`/`Artifact::new`).
- `logging::{Logger, Message, initialize_logger, testing_logger_dummy, enabled_level}`, the
  `channel` module, and `context::{initialize_context, context, set_artifact, set_tenant,
  set_host}` (see Changed).
- The deprecated `ForensicError::{bad_format_str, bad_format_string, missing_str,
  missing_string}` (marked `since = "0.15.0"`, unused).

- `TestingRegistry` matches key and value names case-insensitively, as Windows does, and treats a
  hive's long and short names as one tree (`HKEY_USERS\...` and `HKU\...`). Re-adding a key or
  value in another case reuses it; listings keep the first spelling. The registry conformance
  battery now asserts both.
- Glob: bounded `**N`, `[..]` character classes, a pruned walk when the pattern has no
  unbounded `**`, and `FileSystemExt::glob_report` / `GlobOutcome` with the walk errors that
  `glob()` skips.
- `RegistryExt::expand_key_pattern`: glob-style key paths expanded to the keys that exist.
- `HostProfile::{program_files, program_files_x86, program_data, all_users_profile}` and the
  matching `windows::` readers.
- `ForensicError::is_path_not_found()`.

- `dictionary::FILE_ATTRIBUTES` (`file.attributes`) and `dictionary::FILE_UID` (`file.uid`, the
  owner UID or SID).
- `dictionary::ARTIFACT_DEFINITION` (`artifact.definition`), joining `ARTIFACT_NAME`/`_PATH`/
  `_HOST`/`_TENANT`: which artifact-catalog definition matched the file a record came from. A
  forensic-rs extension, not an ECS field. Replaces a crate-local `pub const` that
  `frnsc-winevt` and `frnsc-esedb` had each declared identically.
- `utils::testing::conformance` and the exported `fs_conformance_battery!` macro: the shared
  `FileSystem` conformance battery, so downstream backends (volume systems, NTFS, archives) run
  exactly the assertions core's own backends run.
- `utils::win::decompress::lznt1::decompress_bounded(input, out, max_out)`: LZNT1 with an output
  cap, for attacker-influenced input.
- `utils::win::decompress::xpress_huff::decompress_bounded(input, out, output_size)`: takes the
  declared output size explicitly and returns how many bytes it appended, like
  `lz77::decompress_bounded`. `xpress_huff::decompress` still takes the size from `out`'s spare
  capacity.

- `DeletedFiles` and `DeletedEntry` (`src/traits/vfs.rs`), discovered through the defaulted
  `FileSystem::as_deleted()`: files a filesystem still describes after deletion (a free `$MFT`
  record), each a `Recovered<DeletedEntry>`, plus a `RecoveryReport` for the scan. A path that
  can't be rebuilt is `None`, and content that can't be read back intact is an `Err`.
- `WindowsArtifacts::{I30, UsnJrnl, Secure}` for the NTFS directory index, change journal and
  `$Secure:$SDS`, which crates had to tag as `Other(..)`, and
  `CommonArtifact::ContainerInventory`. All round-trip through `Display`/parsing.
- `ParseContext::new` is public, and `utils::testing` gains `collect_run` and
  `CollectingOutput`, so a downstream test can drive an `ArtifactParserFactory` directly
  (`can_parse`, `open`, drain the run) instead of building a whole `TriagePipeline` with a custom
  `TriageSink`.
- `dictionary::TIMESTAMP` (`@timestamp`), so crates stop writing the literal.
- `TestingRegistry::add_key` and `TestingRegistry::set_last_write`, plus
  `MountedCell::last_write`: tests can now check that key timestamps are carried through.
  Keys have no timestamp until one is set.
- `ForensicError::is_registry_not_found()`: tells a key or value that is absent from a read that
  failed, looking through path/offset context.
- `windows::users_with_errors`: the user list plus every failure met while building it. Absent
  data (no `ProfileList`, no `ProfileImagePath`) is not an error.
- `registry::extra::env_vars::get_env_vars_of_users_report`, returning an `EnvVarsReport`: the
  same variables as `get_env_vars_of_users`, plus an `EnvFallback` for every value that was
  assumed rather than read (`C:\Windows`, `C:`, `C:\Program Files`, per-user `TMP`, ...) and the
  reads that failed. Paths resolved from assumed values can now be told apart from real ones.
- `AnomalyDetail::new(kind, name, message)`, which builds the `"<name>: <message>"` detail every
  parser writes by hand, and `AnomalyFlags` docs on how a parser adds its own anomaly kinds: a
  crate-local enum mapped onto the core bit with the same meaning, or a record field when no
  bit means the same thing.
- `dictionary::PROCESS_NAME` (`process.name`).
- `RegistryArtifacts::FeatureUsage` (Explorer taskbar interaction counters) and the ECS
  `dictionary::USER_ID` (`user.id`) constant.
- Storage media support (disk images and volume systems as ordinary `FormatFactory` hops,
  image -> volume system -> filesystem, each yielding `Mounted::FileSystem`):
  - `HopCost` and the defaulted `FormatFactory::hop_cost()` (`src/traits/format.rs`): a factory
    whose mount addresses its input in place (a partition, a raw image's segments, an E01's
    chunks up to its declared media size) returns `HopCost::View`, and `MountResolver` then
    neither charges it against `max_expanded_bytes`/`max_expansion_ratio` nor content-interns it,
    and caches it at zero weight. Previously every real disk image was refused at its first hop
    as a 1 GiB+ "expansion". The default stays `Expansion`, so existing factories are unchanged.
  - `ReadAt` and the defaulted `VirtualFile::as_read_at()` (`src/traits/vfs.rs`): positional,
    `&self` reads, so one image serves many workers without a lock per read. `StdVirtualFile`
    implements it with `pread` on Unix (Windows gets the locked fallback, because `seek_read`
    would move the shared cursor).
  - `core::fs::window` (`into_read_at`, `LockedReadAt`, `WindowReadAt`, `ConcatReadAt`,
    `ReadAtFile`): the shared plumbing every image and volume-system factory needs, so none has
    to re-derive it.
  - `MediaMap`/`MediaOffset` and the defaulted `FileSystem::as_media_map()`: maps a byte of a
    mounted view back to the file and offset it came from one hop up, so a carved record inside a
    partition can be located in the original image.
  - `LocatorSegment::Volume { index, offset, len }` and `LocatorSegment::Snapshot { id }`.
  - `SplitRawFactory`/`SplitRawFs` (`src/core/fs/split_raw.rs`): joins `name.001`, `.002`, ...
    into one `media` file, reporting a numbering gap as the `raw.missing_segment` attribute
    rather than refusing the image. The only image format core ships; it needs no parser.
  - `DescentPolicy::view_extensions`: extensions whose factory mounts a view are exempt from
    `max_size`, so `ContainerFs` can descend into an image larger than the in-memory limit;
    `DescentPolicy::from_resolver` fills it from each factory's `hop_cost()`.
  - `FileAttributes::VOLUME` and `DescentPolicy::descend_into_volumes`: an image's `media` file
    and a volume system's partitions have no extension to match, so the filesystems that expose
    them flag them `VOLUME`, and the policy lets flagged files through regardless of name or
    size. `from_resolver` turns it on when any registered factory mounts a view.

- `ContainerFs`/`DescentPolicy` (`src/core/fs/container.rs`): a `FileSystem` decorator over
  `Arc<dyn FileSystem>` + `Arc<MountResolver>` that makes container files transparently
  walkable -- `C:\docs\report.doc\Macros\VBA\Module1` is an ordinary path, no `[mount]` marker
  segment. An ordinary (non-container) path still costs exactly one `metadata()` call, identical
  to today (the container-boundary search only runs on a miss); `..` in a nested path is dropped,
  never applied, so it can never climb back out of a mounted container. `DescentPolicy` (extension
  allow-list + size band + a container-hop depth cap tighter than `Limits::max_nesting_depth`,
  since a transparent walk crosses boundaries the caller never asked for) governs which files are
  even attempted; its default descends into nothing, and `DescentPolicy::from_resolver` derives
  the extension allow-list from every registered factory's new `FormatFactory::extensions()`
  (also added, defaulted to empty) so core never has to name a format itself. Also the first
  enforcement site for `Limits::max_entries_per_container`, which was previously declared and
  defaulted but enforced nowhere. Implements the new `PathAttributes`, forwarding the owning
  filesystem's own facts plus `container.depth`/`container.locator` for a path reached by
  crossing at least one boundary.
  - Added as a third backend to `tests/fs_conformance.rs`'s shared battery (now 35 tests, up
    from 22): every existing assertion, including `read_dir_on_a_file_errors`, passes completely
    unchanged over a fixture with nothing to descend into -- the regression proof that this is a
    fully conformant, transparent `FileSystem`.
  - `tests/nesting.rs` gains a twin of its existing hand-unrolled 3-hop containment chain,
    proving `ContainerFs`'s transparent path reaches byte-identical content.
- `FileAttributes::CONTAINER` and `WalkOptions::descend_into_containers` (`src/core/fs/walk.rs`):
  a `Walk` can now transparently descend into a *file* whose backend flags it `CONTAINER` (not
  just a real directory), letting a container-mounting `FileSystem` decorator (see the
  forthcoming `ContainerFs`) make nested evidence appear at an ordinary path without the walker
  needing to know anything about containers itself. Off by default and doubly safe: nothing sets
  the bit on a plain backend, so a caller who opts in on `WalkOptions` still sees today's
  behavior until wrapped in a container-aware `FileSystem`. `CONTAINER` is bit 16, establishing
  the convention that bits 0-15 are read off the evidence and bits 16+ are derived by the
  framework, so a future backend passing raw Win32/POSIX attribute bits through
  `from_bits_truncate` cannot collide with it.
- `PathAttributes` (`src/traits/vfs.rs`), discovered via a fourth `FileSystem` capability probe, `FileSystem::as_attributes()`, alongside `as_streams()`/`as_unallocated()`: untyped, uninterpreted per-*path* facts (an OLE document's author, a macro count, a PE's compile timestamp), namespaced by the reporting backend's own tag (`ole.*`, `pe.*`) so two backends' keys can never collide. The per-path counterpart to `StructuredObject::attributes()`, which is per-object; same `BTreeMap<Text, Field>` return shape on purpose, so an object-backed filesystem can forward its mounted object's map verbatim with no conversion. Wired into `VfsProvider`'s `ResourceProvider`/`ForensicProvider` `metadata()` (added under the backend's own keys, never shadowing the four bare keys core already places there) and into `AuthorizedVirtualFileSystem` (gated by the same `ensure_path` check as every other method, so a denied path's attributes are indistinguishable from a missing path's).
- `docs/agent-guide/`: downstream tool-author guidance, with two Claude Code skills (`forensic-rs-tool-review`, `forensic-rs-new-tool`) and copyable repo-scaffolding templates (README, CHANGELOG, AGENTS.md, CI workflow) for tools built on top of the framework.
- Windows decompression algorithms: LZNT1, LZ77 and LZ77+Huffman
- Added ergonomic wrappers for VFS to accept `AsRef<Path>` for improved path flexibility.
- Categorized `ForensicError` variants: `Buffer`, `Format`, `Compression`, `DataAccess`, `Registry`, `Cast`, `Timestamp`, `Io`, `Other`
- Validation macros for ergonomic error construction: `ensure_buffer_size!`, `ensure_buffer_range!`, `ensure_format!`, `ensure_min_length!`, `ensure_max_length!`, `ensure_version!`, `compression_error!`, `invalid_offset!`, `missing_data!`
- `registry_key_not_found!` and `registry_value_not_found!` macros for registry-specific errors
- `compact_str::CompactString` used throughout error messages and metadata to avoid heap allocations for both short strings (inline storage) and `'static` strings of any length (via `CompactString::const_new`)
- Protocol-neutral capability API (`src/capabilities/`) for external MCP server integrations: caller-scoped tool and resource discovery, typed `CapabilityValue` inputs and outputs, native schemas, progress reporting, cancellation, and sanitized public errors.
- Feature-gated serde support for `CapabilityValue`, native schemas, tool descriptors, tool content/results, progress updates, and capability errors, with JSON round-trip compatibility tests for adapter-owned wire messages.
- Capability access controls: `AccessContext`, `AccessPolicy`, `AuditedAccessPolicy`, trusted `AccessAuditSink` records, execution-plan authorization, and path/channel/table/row guards for VFS, Registry, Event Log, and Database sources.
- Unified sniff-and-mount contract for nested evidence (`src/traits/format.rs`), replacing the short-lived `FileSystemFactory`/`ForensicDbFactory`/`EventLogReaderFactory`/`RegistryReaderFactory` traits (all introduced and removed within this same unreleased version — see Removed): "inside" a piece of evidence is really three different relationships — containment (a ZIP holds a file → a new `FileSystem`), interpretation (the same bytes read as a database/registry hive/event log), and embedding (a structured object like a PE exposes typed children) — and one `FormatFactory` trait (`name()`, `yields() -> MountKind`, `probe() -> ProbeScore`, `mount() -> Mounted`) now covers all three so a single resolver can recurse across them.
  - `Mounted` (`FileSystem`/`Registry`/`Database`/`EventLog`/`Object`/`File`): the result of one mount, cheaply `Clone`-able (an `Arc` clone).
  - `ProbeScore` (`No`/`Weak`/`Strong`/`Exact`): several factories can plausibly claim the same bytes; the resolver picks the highest score, tie-broken by factory name — never by registration order, which would make output depend on wiring.
  - `StructuredObject`: the embedding relationship — `children()`/`open_child()` plus an untyped `attributes()` map so a downstream parser (a PE parser, say) can surface facts core doesn't interpret.
  - `MountContext`: carries both the target's `FileSystem` and its `EvidenceLocator`, not just the opened bytes — an interpretation factory (SQLite, a registry hive) commonly needs companion files beside its target (WAL/SHM, `.LOG1`/`.LOG2`), which a bare byte stream can't express.
- `EvidenceLocator`/`LocatorSegment` (`src/core/locator.rs`): a structured, typed chain of hops (`Path`/`ArchiveEntry`/`Stream`/`Resource`/`Offset`/`Cell`/`Table`) locating evidence through nested containers, replacing ad hoc string-concatenated paths. Deliberately has no `FromStr` — an archive entry legitimately named `../../etc/passwd` can never be represented as a re-parseable path string. `to_source_key()` projects a locator into `SourceKey::Chain` for provenance.
- `MountResolver`/`MountResolverBuilder` (`src/core/resolver.rs`): drives `FormatFactory::probe`/`mount` across every registered factory, caches by `EvidenceLocator` (not by string path — a flat string cache can represent only one level of nesting), and enforces `Limits` shared across the whole resolution graph (nesting depth, total expanded bytes, entry count, expansion ratio) so many small containers can't each individually pass a check and still sum to an unbounded expansion. `probe_only()` offers the sniff step alone, for a "does this look like a container" hint without mounting. The mount cache is bytes-bounded (`Limits::max_resident_bytes`) and evicts least-recently-used mounts rather than retaining every one resolved for the resolver's whole lifetime; whether a locator has been *charged* against the byte/ratio budgets and content-cycle detection is tracked separately from whether it is currently *resident*, so an evicted-then-re-mounted locator is never charged twice.
- `Limits`/`SpillStore`/`MemorySpillStore` (`src/core/limits.rs`): resource budgets for hostile/untrusted evidence containers. `SpillStore` materializes forward-only content into something seekable; core ships only an in-memory implementation that refuses past its limit rather than silently spilling to disk — writing evidence-derived bytes to disk is an examiner's decision, not a library default.
- `Digest`/`DigestAlgorithm`/`ContentAddress` (`src/traits/digest.rs`): a trait-only content-hashing contract (no `sha2`/`blake3` dependency taken), letting `MountResolver` intern the same content reached through two different container chains and detect mount cycles, when a downstream crate supplies an implementation.
- `Requirement`/`Resolution`/`UnavailableReason`/`SchemaFingerprint`/`TargetSpec`/`KeySpec`/`ChannelSpec` (`src/traits/forensic.rs`) and `ParserDescriptor::requirements`: what a parser needs beyond a bare VFS/registry handle — a companion file, a database matching a schema subset, a secret — declared up front and introspectable without calling `open()`, for coverage reporting and pre-flight authorization. `SchemaFingerprint` matches a *required subset* of a database's tables/columns rather than a filename or exact schema, so a file named `History` dispatches by what it actually contains (and schema drift becomes detectable instead of a silent wrong-column read). `ParseContext::resolve()` resolves a self-contained `Requirement::File` via a VFS glob; `ParseContext::mount()` mounts an already-located target through the run's `MountResolver`.
- `Secret`/`SecretKind`/`SecretRequest`/`SecretProvider` (`src/secrets.rs`): externally supplied key material for decrypting evidence-derived ciphertext (a DPAPI-protected credential, a BitLocker volume). `Secret` implements none of `Debug`/`Display`/`Serialize`/`Clone`/`Deref` — enforced by `trybuild` fixtures in `tests/compile_fail/` — and zeroizes its backing buffer on drop. Core never implements `SecretProvider` with a real backend and never caches or persists what one returns; a failed decryption is meant to still emit the record (ciphertext present, marked undecrypted) with a `Finding`, never a silent skip.
- `TriageSources::mount_resolver()`/`TriageSourcesBuilder::mount_resolver()` and `TriageSources::secrets()`/`TriageSourcesBuilder::secrets()`: optional, purely additive attachment points for the above.
- `Investigation`/`InvestigationId`/`TenantId` (`src/investigation.rs`): a small, deliberately opaque identity for an investigation — id, tenant, optional examiner/opened-at/metadata — no status, workflow, or case management. Its job is to give provenance and coverage reporting a real identity and examiner to seal against; before this, `case_id` was a bare `String` in example tool schemas with no typed equivalent anywhere in the crate.
- `EvidenceSet`/`EvidenceItem`/`EvidenceItemId` (`src/evidence.rs`): an ordered set of typed evidence items (a host's triage collection, a disk image, a memory capture) under one `Investigation`, closing the gap where `TriageSources` — one VFS, one registry, nothing else — could not express "this investigation has three hosts, one of them also with a memory image." Each `EvidenceItem` resolves lazily into the `TriageSources` view a pipeline run actually consumes, via a repeatable (not one-shot) factory closure cached after its first successful call, so a transient resolution failure can be retried rather than permanently poisoning the item. `kind: MountKind` reuses the same vocabulary `FormatFactory` uses one level down, inside a single container. `TriageSources` is now `Clone` (every field is an `Option<Arc<..>>` or `Copy` value) to support this caching.
- `CollectionManifest`/`ToolIdentity`/`CollectionError`/`StaticCollectionManifest` (`src/collection.rs`): what a collection tool (KAPE, CyLR, Velociraptor, UAC, `.frtriage`) says it did — which tool, when, by whom, against what target list, and what it itself failed to collect. `Acquisition::RemoteCollection` alone records only *that* a collector ran, never *when*/*with what*/*by whom*/*against which target list*, so `SourceKind::Triage`'s "absent may mean not collected rather than not present" distinction was previously unanswerable. Real KAPE/CyLR/Velociraptor/UAC log parsers are downstream; core ships the trait plus `StaticCollectionManifest`, a plain in-memory implementation for tests and simple formats.
- `CoverageReport`/`CoverageGap`/`CoverageGapReason` (`src/coverage.rs`): `CoverageReport::compute(manifest, fs)` checks a `CollectionManifest`'s declared targets against what's actually present in the evidence (via `FileSystemExt::glob`), attributing each miss to a logged `CollectionError` when the manifest recorded one, else `CoverageGapReason::NotFound`. Converts "I found nothing" into "I found nothing, and here is exactly what I could not look at, and why."
- `HostProfile` (`src/host_profile.rs`): a host's identity facts (computer name, system root, OS version, users) resolved in one pass, every field `Option<Tracked<T>>` so an unresolved fact stays unresolved rather than defaulting — a missing computer name never becomes an empty string, and (since no registry-based timezone resolver exists yet — `windows::timezone` is itself deferred) a missing timezone can never silently become UTC, because the `timezone` field is always `None` today by construction. `HostProfile::resolve_from_context` is a convenience over a pipeline `ParseContext`'s registry and provenance store.
- `EventId`/`TimelineStore`/`InMemoryTimelineStore`/`TimelineRecordSink`/`InsertOutcome` (`src/pipeline/timeline.rs`): a timeline that is actually a timeline. `TimelineSink` tracks earliest/latest bounds and counts but never stores a record; `JsonlTimelineSink` appends in emission order and explicitly declines to sort — so the crate named after triage had no timeline. `EventId` is a stable identity derived from `(evidence_id, source_key, locus, projection_kind)`, deterministic (FNV-1a, not `RandomState`) so re-processing identical evidence converges on the same event identities instead of minting new ones every run — `ProvenanceId` can't serve this role, being a dense per-run index. `TimelineStore` is the trait (`insert`, ordered `iter_ordered`, dedup by `EventId`); `InMemoryTimelineStore` is the only implementation core ships (bounded by memory, no spill-to-disk — a `sqlite`/`parquet`-backed store is downstream). `TimelineRecordSink` is the `TriageSink` that was previously left as an exercise ("implement a custom `TriageSink` to write findings to disk"): it resolves each record's `SourceKey` from a *shared* `ProvenanceStore` (requires the `ParallelPipelineBuilder::context`/`TriagePipelineBuilder::context` fix above), and stores full ordered, deduped records. `Locus` isn't yet attached to individual records by any pipeline stage, so `EventId` uses `Locus::Api` uniformly at the sink layer for now — full byte-level precision needs a future projector stage. The shared `fnv1a64` hash (previously private to `SchemaFingerprint`) moved to `crate::core` so both users share one implementation.
- `EntityId`/`EntityKind` (`src/entity.rs`): content-derived, stable-across-runs identity for the subjects an investigation correlates evidence about (`Host`, `User`, `Executable`, `File`, `Process`, `NetworkEndpoint`, `RegistryKey`, `ScheduledTask`, `Service`). Deliberately never a sequence number — two artifacts describing the same host/user/executable must resolve to the same id whether parsed in the same run or a collection wave weeks apart. Per-kind constructors (e.g. `EntityId::executable_by_hash`/`executable_by_path`) document how each kind's identity is derived; `Executable`/`File` prefer a `ContentAddress` hash over a bare path when one is available.
- `FactStore`/`InMemoryFactStore`/`ObservationOutcome`/`FactRecord`/`FactObservation` (`src/fact_store.rs`): cross-artifact corroboration — the direct payoff of the provenance model, previously unexercised by any output path. Every fact recorded about an `EntityId` via `FactStore::observe` is an append-only observation; agreeing observations fold their `ProvenanceId`s into one `MergeReason::CrossSourceCorroboration` node via `ProvenanceStore::merge`, and disagreeing ones are never resolved by silently picking a side — both values are retained (`FactRecord::is_disputed`), and the caller gets back an `AnomalyDetail` flagged `AnomalyFlags::SOURCE_DIVERGENCE` to fold into its own output. Documented limitation: `ProvenanceStore::confidence`'s chain folding takes the worst case across a merge chain (the right call for `Reconciliation`), so corroboration today surfaces *that* independent sources agree without numerically boosting confidence above the weakest one — giving `MergeReason` its own folding semantics is a deliberately separate, not-yet-made change.
- `ParallelPipelineBuilder::context(TriageContext)`: a pipeline-wide default context, adopted by every `StandardParallelTask`/`AnalysisModule` that doesn't set its own via `ParallelPipelineTask::adopt_shared_context` (new, default no-op trait method). Fixes a correctness gap where, without this, each task/module that left `.context()` unset fell back to its own independent `TriageContext::default()` — and therefore its own independent `ProvenanceStore` — so a record reaching a sink on the main thread carried a `ProvenanceId` no single store handle could resolve; `data.confidence(&store)` was effectively unavailable in parallel mode. `TriageContext` is now `Clone` (deliberately: `forensic`/`shared` clone as independent owned data, but `provenance_store` is an `Arc` handle, so every clone shares the same underlying store). `ParallelPipeline::provenance_store()` and `ParallelPipelineResult::provenance_store` expose the shared store, when one was configured.
- Native `ResourceProvider` implementations for `VfsProvider`, `RegistryProvider`, `EventLogProvider`, and `DatabaseProvider`; `BridgeResourceProvider` remains available for legacy third-party bridge providers.
- `EventLogReader` trait (`src/traits/events.rs`): abstract interface for querying Windows event logs with filtering, pagination, and fallible iteration. Includes `EventLogQuery` builder (filter by event ID, time range, provider, severity level, channel), `EventLogIterator` (fallible `next() -> ForensicResult<Option<EventRecord>>`), `EventRecord` (record_id, event_id, timestamp, provider, channel, level, computer, user_sid, extensible `data` map), and `EventLevel` enum (Critical=1..Verbose=5). `EventRecord` implements `Into<ForensicData>` mapping standard fields to ECS names.
- `EventLogReader` ergonomic wrappers on `dyn EventLogReader`: `query_all()` and `query_channel(channel)`.
- `TestingEventLogReader` in `src/utils/testing.rs`: in-memory mock implementing `EventLogReader` for unit testing. `basic_event_log()` convenience constructor populates sample Security and System events.
- `ForensicBridge` module (`src/bridge/`): channel-based multi-threaded bridge exposing all artifact domains as navigable trees for UI consumers (VSCode extensions, web frontends, etc.):
  - `ForensicProvider` trait: object-safe interface with `name()`, `children()`, `read()`, `metadata()` methods supporting pagination and cooperative cancellation.
  - `CancellationToken`: thread-safe `Arc<AtomicBool>` cooperative cancellation for long-running operations.
  - `BridgeValue`: recursive value enum (`Null`, `Bool`, `I64`, `U64`, `F64`, `Text`, `Timestamp`, `Binary`, `Array`, `Map`). Implements `From<Field>` and `From<RegValue>`. Serializes to JSON via serde feature.
  - `NodeEntry` / `NodeType`: tree node model (`Container`, `Leaf`, `Virtual`).
  - `BridgeRequest` / `BridgeResponse`: channel-based protocol (ListProviders, Children, Read, Metadata, Actions, Shutdown).
  - `BridgeClient`: cloneable `Send` handle to the bridge worker thread. Methods: `list_providers()`, `children()`, `children_page()`, `children_cancellable()`, `read()`, `metadata()`, `actions()`, `shutdown()`, configurable timeout via `request_timeout()`.
  - `ForensicBridgeBuilder` / `ForensicBridge`: builder spawns a dedicated worker thread owning all providers; returns a `BridgeClient`.
  - `RegistryProvider`, `VfsProvider`, `EventLogProvider`, `DatabaseProvider`: concrete `ForensicProvider` implementations wrapping each artifact trait. `RegistryProvider`/`VfsProvider` hold their `Arc<dyn Registry>`/`Arc<dyn FileSystem>` directly (both traits are `&self`-based, so no lock is needed); `EventLogProvider`/`DatabaseProvider` still wrap their reader behind a `Mutex`. `VfsProvider` now dispatches its registered hooks from `children()`/`read()`, the same way `RegistryProvider` already did — a hook registered via `add_hook()` on a `VfsProvider` was previously never consulted.
  - `ProviderHook` trait (`src/bridge/hooks.rs`): postprocessing hooks that inject virtual parsed children into bridge tree nodes (e.g., parsed shellbag data inside registry binary values). Two-stage matching: `matches_path()` (fast) then `matches_value()` (content inspection). Virtual path convention: `[hookname]` bracketed segment avoids collisions with real children. `virtual_children()` now takes a `virtual_path` parameter (`""` for the hook's own root, a nested sub-path otherwise) so hooks can express real multi-level trees instead of only ever listing their root — mirrors how `read_virtual()` already self-routes on its `virtual_child` parameter.
  - Hook utilities: `virtual_segment(name)`, `is_virtual_segment(s)`, `split_virtual_path(path)`, `inject_hook_children()`, `collect_hook_actions()`.
  - `ForensicProvider::actions()` / `ResourceProvider::actions()`: per-node discovery of applicable command/tool IDs, so parsers and analyzers can attach custom commands to specific nodes/leafs (via `ProviderHook::action_ids()`/`virtual_action_ids()`) instead of being limited to the one default read. Purely a discovery link to already-registered `ForensicTool` IDs — invocation still goes through `CapabilityRegistry`'s existing `invoke_tool()`. `ScopedCapabilityRegistry::list_node_actions()` surfaces this on the capabilities/MCP side, filtered by the same access policy as `list_tools()`/`list_resources()`.
  - `TestingProviderHook` (`src/utils/testing/hooks.rs`) is now nesting-aware (`with_child(at, entry)` keyed by virtual path) and gained `with_action()`/`with_virtual_action()` for testing the new action-discovery methods.
- `ForensicTimestamp`: Bitpacked u64 timestamp (8 bytes, microsecond precision, year 0-4095) with constructors for Windows FILETIME, Unix seconds/millis/micros, OLE Automation dates, WebKit/Chrome, HFS+, and Cocoa timestamps. Full bidirectional conversion with `Filetime`.
- `ForensicError::with_path()`/`with_offset()`/`path()`/`offset()`: attach and read back an `FPathBuf` and/or byte offset on any error via an additive `Contextualized` wrapping variant, without restructuring existing constructors.
- `ParallelPipeline::run_with_cancellation()`: cooperative cancellation for built-in parallel tasks using `CancellationToken`.
- `ArtifactParserFactory` (`src/traits/forensic.rs`), replacing `ArtifactParser`: a stateless, `&self` parser factory shared behind one `Arc` across the serial pipeline, every parallel worker, and every `AnalysisModule` that needs it. `open()` returns a `ParserRun`, either `Pull(ArtifactStream)` (an owned iterator, the common case — no lifetime tied to `self` or to `TriageSources`) or `Push(PushDriver)` (a closure that drives its own loop and pushes into a `ParserOutput`), the sanctioned way to express a parser backed by a reader that returns borrowed cursors (a registry key, a database row cursor, an event-log iterator) without a self-referential struct or an `Option<Reader>` field.
- `ParserDescriptor` (`id`, `title`, `description`, `version`, `artifacts`): a parser's stable identity and artifact declaration, returned by `ArtifactParserFactory::descriptor()` as a `&self`-borrowed value — no per-call allocation, and a factory can hold a `static` descriptor.
- `ParseContext` (`src/pipeline/context.rs`): what a parser sees during one `open()` call — `sources()`/`vfs()`/`registry()`, `host()`, `acquisition()` (explicit override, else derived from the VFS's `SourceKind`, else the conservative `Acquisition::LiveApi` floor — never defaults to `ImageRead`), `cancellation()`, and `register_source(SourceKey) -> SourceHandle`. `register_source` interns against **this run's own** `ProvenanceStore`, closing the class of bug where a caller-injected `SourceHandle` minted against a different store than the one the pipeline resolves confidence against would silently misattribute provenance (`ProvenanceId` is a dense index, so a foreign handle can resolve to a plausible-looking *wrong* record, not just degrade to `Confidence::Unknown`).
- `ParserRegistry` (`src/pipeline/registry.rs`): ID-keyed store of parsers, mirroring `CapabilityRegistry` — the backing store `AccessRequirements::parser(id)` had been authorizing against nothing.
- `OwnedRegKey` (`src/traits/registry/raw.rs`): `Arc`-owning counterpart to `RegKey<'r>` for a parser that must own its reader (rather than borrow one handed to it by lifetime) and still deliver an owned `ParserRun::Pull` stream. Same guarantees as `RegKey`, enforced by ownership instead of a lifetime parameter.
- `impl From<SourceKind> for Acquisition` and `TriageSourcesBuilder::acquisition()`/`TriageSources::acquisition()`: the explicit-override-else-derived resolution `ParseContext::acquisition()` uses.
- `TriagePipeline::run_with_cancellation()`: cooperative cancellation for the serial pipeline (previously parallel-only), checked before each parser and between records, and exposed to `Push` parsers via `ParseContext::cancellation()`.
- `TriagePipelineBuilder::parsers_from(&ParserRegistry)` / `ParallelPipelineBuilder::parsers_from(&ParserRegistry)`: bulk-register every factory currently in a registry.
- `ForensicData` helper methods: `remove()`, `contains_key()`, `get_date()`, `extend_from()`, `len()`, `is_empty()`.
- `ForensicContext::metadata`: Extensible `BTreeMap<Text, Text>` for custom analysis context.
- `From<bool>`, `From<Filetime>`, `From<ForensicTimestamp>` implementations for `Field`.
- `ProgramExecution` enriched with `arguments`, `working_directory`, `run_count` fields.
- `FileSystemActivity::Rename`, `FileSystemActivity::Read`, `FileSystemActivity::Write` variants.
- `ForensicActivity::extras`: Extensible `BTreeMap<Text, Text>` for additional context.
- `ForensicData::anomalies()`/`confidence(&ProvenanceStore)`: a record now carries the `Anomalies` folded in by `set_parsed`, instead of the caller having to thread them through separately.
- `Anomalies::merge()`: folds another instance's flags/details into this one.
- `CapabilityValue` conversions for `Confidence`, `Anomalies`, and `Finding` (`src/capabilities/value.rs`): pipeline findings and evidentiary confidence/anomaly data can now flow into MCP tool/resource output without every server author hand-rolling the mapping.
- `FindingCategory::ProcessingError` and `Finding::from_error()`: a crashed parser/enricher/analyzer now produces a finding (evidence went unexamined), not just a log line — `TriagePipeline`/`ParallelPipeline` do this automatically for every stage failure.
- `AnomalyTally` (`src/pipeline/finding.rs`): accumulates per-flag anomaly counts across a parser run and lowers them into one aggregate `Finding` per flag observed, instead of one finding per anomalous record. Wired automatically into `TriagePipeline`/`ParallelPipeline`.
- `Walk`/`WalkOptions::skip_errors`: an unreadable subtree is now yielded once as a `ForensicResult::Err` item (in addition to the existing `warn!` log) instead of being silently swallowed.
- Widened the `Artifact` taxonomy (`src/artifact.rs`) with common artifacts: `WindowsArtifacts::{JumpLists, LnkFiles, Bits, WmiRepository, PowerShellHistory, RdpCache, Timeline}`, `RegistryArtifacts::{AmCache, Services, UserAssist, Bam, TypedPaths, RecentDocs}`, `WindowsEvents::PowerShell`, `LinuxArtifacts::{Journal, Accounts, Ssh}`, and a real `MacArtifacts` taxonomy (`FsEvents`, `Spotlight`, `UnifiedLogs`, `Tcc`, `LaunchAgents`, `LaunchDaemons`, `KnowledgeC`) replacing the previous `Other`/`Unknown`-only stub.

- Recovery seam for databases (`src/traits/db.rs`): `ForensicDb::as_recovery() -> Option<&dyn RecoverRows>`, mirroring `Registry::as_recovery()` and `FileSystem::as_unallocated()` — until now a backend's ability to recover deleted rows was invisible to any triage code holding a `dyn ForensicDb`, reachable only by knowing the concrete type, so recovery work in a downstream crate could not be consumed generically. `RecoverRows: ForensicDb` exposes `recovered_rows()` (required) plus `slack_rows()`/`row_history()` (defaulted to none), and `EmptyRows` is the zero-column cursor those defaults return. Recovered rows travel through the ordinary `ForensicRows` cursor rather than a parallel API, so every existing consumer keeps working.
- `ForensicRows::allocated()`/`recovery()`/`locus()` (all defaulted): what marks a recovered row apart from an allocated one. `allocated()` mirrors `KeyEntry::allocated`; `recovery()` derives from it by default so a backend overriding only the boolean still reports a truthful `Recovery` instead of the `Allocated` a bare default would claim; `locus()` is the generic path by which a recovered row reaches `EventId::new` with an identity distinct from the allocated read of the same structure. `AuthorizedForensicRows` forwards all three rather than inheriting the defaults — authorization filters *which* rows are visible, it must not relabel where the visible ones came from.
- `Locus::Record { page, slot }` (`src/provenance/model.rs`): a generic paged/slotted record address (an ESE page + tag, a SQLite page + cell index, a B-tree page + slot), so core does not grow one variant per database format and a recovered row's byte-exact address has somewhere to go. `Locus` also gains serde support, which its neighbours `Acquisition`/`Recovery`/`MergeReason` already had.
- `Mounted::FileSet(FileSet)`/`MountKind::FileSet` (`src/traits/format.rs`): a forensic "file" is often a file *set* — an ESE database plus its `.log` generations and `.chk`, a hive plus `.LOG1`/`.LOG2`, a SQLite database plus `-wal`/`-shm` — and reading only the primary silently discards the most recent transactions. `FileSet`/`FileSetMember`/`FileSetRole` (`Primary`/`Log`/`Checkpoint`/`Sidecar`/`Other`) report the group with roles attached, so a consumer never re-derives "which one is the database and which are logs" from filenames. Like `Mounted::File` it carries addresses, not open handles, and is terminal — the resolver does not recurse into a set.
- `MountContext::parent_dir()`/`siblings()`/`sibling_locator()`: the companion-discovery mechanics that two downstream crates (an ESE parser and `frnsc-hive`) had each hand-rolled. `MountContext` already carried both the target's `FileSystem` and its `EvidenceLocator` precisely for this; these turn the parent-locator/`read_dir`/filter dance into one call, leaving a factory to write only the format-specific naming rule. All three decline for a target that is not a filesystem path (an archive entry, a stream, a carved offset) rather than guessing at the enclosing container's directory.
- `forensic_rs::recovery` (`src/recovery/mod.rs`): format-agnostic scaffolding for deleted/slack/carved records, and — most of the point — the soundness checklist as module documentation every implementer inherits rather than rediscovers. `Recovered<T>` pairs a value with its `Recovery` and `Locus` (no `Deref`, for the same reason `Tracked<T>` has none). `slack_regions(total, used)` is the "used range vs. total range" complement, clipping, sorting and merging its inputs first, over the existing `Region`. `looks_like_padding(bytes, min_len)` encodes as code the rule two crates each learned from a failing test: a decoded zero is indistinguishable from unwritten padding, so "it parsed" is not an admission bar.
- `ProvenanceJsonlSink` (`src/pipeline/sinks.rs`): the provenance-preserving export path that did not exist. `SpillStore` is scoped to making bytes seekable for one run, and `ForensicData`'s own `Serialize` emits only its field map — so a naive `JsonlTimelineSink` export produced a file whose rows had no provenance, with nothing failing at compile time or run time to say so. This sink writes each record paired with its `ProvenanceId`, `Confidence` and anomaly names, and emits the matching `ProvenanceSideTable` to a sidecar writer at `finalize()`; both halves are needed, since an id without its table is meaningless (which is why `ProvenanceId` has no `Serialize`). Output is byte-identical across runs over the same store.
- `AnomalyFlags::names()`: the set flags as stable, machine-readable names, for reporting boundaries that must say *which* anomalies fired without pattern-matching every constant.
- `Locus::PageOffset { page, offset }` (`src/provenance/model.rs`): a byte-slot carved from a paged container's unallocated space, where no slot or tag governs the record. `Locus::Record`'s `slot` is mandatory because a live record always has one; page-slack carving found no such thing, and forced flattening it to `RawOffset` throws away the page a second examiner would want. Distinct from `RawOffset` too, which has no page at all.
- `RecoveryReport` (`src/recovery/mod.rs`) and `ForensicRows::scan_report()` (defaulted to `None`): scan-level diagnostics — units walked, candidates found/admitted/rejected/unreadable — that a `RecoverRows` cursor can report alongside its rows. Two independent crates (an ESE table-row carver, a registry hive-cell carver) were already computing these counts by hand with nowhere to put them; a caller could learn a recovered row's own trustworthiness but never how hard the scan behind it looked, which is itself case-relevant.

### Changed

- **Breaking**: `ForensicTimestamp` is now the canonical 16-byte, 16-byte-aligned timestamp with nanosecond precision, validated parts, optional UTC-offset metadata, provenance flags, and portable endian-specific byte encodings. `Timestamp128` aliases it. Framework timestamp carriers, including `Field::Date`, database values, VFS metadata, activities, timelines, event records, and registry metadata now retain this representation. `Filetime` remains an input-format adapter.
- `VMetadata` timestamps migrated from `Option<usize>` (seconds) to `Option<ForensicTimestamp>` (microsecond precision).
- **Breaking (RFC 0001 core trait redesign)**: `FileSystem`/`Registry` are rebuilt around a minimal, mechanical, `Send + Sync`, `&self`-based core trait per resource, an object-safe blanket "ext" trait for ergonomics, opt-in capability traits, and factory traits for construction. This replaces the `&mut self`-based `VirtualFileSystem`/`RegistryReader` traits entirely (not deprecated — removed) and is the headline breaking change of this release:
  - `FPath`/`FPathBuf` (`src/core/path.rs`): a `/`-normalized, drive-aware, case-preserving evidence-path type distinct from `std::path::Path` (which carries host, not evidence, semantics). Case-insensitive comparison goes through `path_eq(a, b, CaseSensitivity)`, driven by the filesystem being analyzed, never by the path text itself.
  - `FileSystem` (core, `&self`, `Send + Sync`): `open()`, `metadata()`, `read_dir()` (returns a lazy `Box<dyn Iterator<Item = ForensicResult<DirEntry>>>`), `source() -> SourceKind` (`Live`/`Image`/`Triage`/`Memory` — replaces the old bare `is_live(): bool`, which couldn't distinguish "absent from the evidence" from "never collected"), `case_sensitivity() -> CaseSensitivity`. `Arc<dyn FileSystem>` can now be shared across worker threads, which is what makes genuinely parallel image scanning possible — the old `&mut self` design could not do this.
  - `FileSystemExt` (blanket-impl'd convenience layer): `read_all()`, `exists()`, `walk()` (a real lazy, `&self`-based streaming DFS with loop/hardlink detection via `FileId`, replacing `walk_dir`/`walk_dir_strict`/`walk_dir_best_effort`), `glob()`/`glob_iter()` (metachar-prefix-scoped, never enumerates a whole drive for a pattern like `C:/Users/*/NTUSER.DAT`).
  - `DirEntry`, `VMetadata` (now carrying `MacbTimes`, `FileAttributes`, optional `FileId`, `allocated_size`), `AlternateStreams` and `Unallocated` capability traits (opt-in via `FileSystem::as_streams()`/`as_unallocated()`), `MountTable`/`OverlayFs` (longest-prefix and first-match layered filesystem composition). (An early `FileSystemFactory` trait for sniffing and mounting nested filesystems was introduced here and superseded before release by the unified `FormatFactory` — see below.)
  - `Registry` (core, `&self`, `Send + Sync`): `root(PredefinedHive)`, `open_raw`/`close_raw`/`read_raw`/`values_raw`/`keys_raw`/`info_raw`, all keyed by an opaque, non-`Clone` `RawKey`. `RegKey<'r>` is a lifetime-tied RAII guard (private fields, `!Send`/`!Sync`) that closes on drop — a `RegKey` cannot outlive its `Registry`, cannot cross readers, and `RawKey` cannot be duplicated, all enforced at compile time (proven by `trybuild` fixtures in `tests/compile_fail/`). This replaces `RegKeyHandle`, which was move-only but not lifetime-tied to its reader, making cross-reader misuse and use-after-reader-drop *runtime* errors instead of compile errors.
  - `RegistryExt` (blanket convenience layer): `key(path)`/`value(path, name)`/`keys_at(path)`/`values_at(path)` take a single hive-prefixed path string (`"HKLM\Software\..."`, accepting both short and long hive forms, case-insensitively) instead of a separate `(hive, key_path)` pair; `for_each_user_hive()` expands `*` over `HKEY_USERS` SIDs.
  - `PredefinedHive` replaces `RegHiveKey`; the old `Hkey(isize)` raw-seed-handle variant has no equivalent — seeding a backend from an externally-supplied raw handle is now a backend-constructor concern, not part of this enum.
  - `windows::system_root()`, `windows::users()`, `windows::build()` (`src/traits/registry/windows.rs`): free functions replacing the old `RegistryReader::get_system_root()`/`list_users()`/`windows_build()` default trait methods — Windows analysis semantics derived from registry operations, not registry primitives. `windows::users()` returns a richer `UserProfile { sid, profile_path, name }` correlating `ProfileList` against `HKEY_USERS`; `windows::build()` returns a richer `WindowsVersion { build, major, minor, display_version, product_name }` instead of a bare `u32`.
  - `RegValue` expanded from 6 to 13 variants (now `#[non_exhaustive]`): added `DWordBigEndian`, `Link`, `ResourceList`, `FullResourceDescriptor`, `ResourceRequirementsList`, `Unknown { ty, data }` (preserves unrecognized/corrupt values as evidence instead of discarding them). `RegValue::raw_bytes()` gives the on-disk byte representation uniformly across every variant.
  - `RecoverDeleted` capability trait (`deleted_keys()`/`deleted_values()`) and `KeyEntry.allocated: bool` — plumbing for future hive-slack recovery; no backend implements it yet.
  - Every in-repo consumer (`TriageSources`, `ParallelPipeline`, the `capabilities` authorization layer, the `bridge` providers, testing factories) now holds `Arc<dyn FileSystem>`/`Arc<dyn Registry>` instead of `Box<dyn VirtualFileSystem>`/a `Mutex`-wrapped registry reader — construction is `Arc::new(...)`, not `Box::new(...)`, and sharing a source across parallel workers is a plain `Arc::clone()`.
  - Removed entirely (not deprecated): `VirtualFileSystem`, `VDirEntry`, `RegistryReader`, `RegHiveKey`, `RegKeyHandle`, `RegistryVisit`, `RegistryOpenOptions`, `RegistryAccess`, `Wow64View`, `FromRegistryValue`, `RegistryKeyInfo`, the `HKLM`/`HKU`/`HKCU`/`HKCR`/`HKC` constants, and `TestingRegistry`'s `mount_file()`/`mount_fs()` stubs.
- **Breaking**: `RegistryError::{KeyNotFound, ValueNotFound}.key` is now `PredefinedHive` instead of `RegHiveKey`.
- **Breaking**: `ForensicError` and its 7 category enums (`BufferError`, `FormatError`, `CompressionError`, `DataAccessError`, `RegistryError`, `CastError`, `TimestampError`) are now `#[non_exhaustive]`.
- **Breaking**: `ForensicActivity::origin`: the `Artifact` the activity was detected in (from the 0.13 `artifacts` branch). Struct literals must set it.
- `TestingRegistry` matches key and value names case-insensitively, as Windows does, and treats a
  hive's long and short names as one tree (`HKEY_USERS\...` and `HKU\...`). Re-adding a key or
  value in another case reuses it; listings keep the first spelling. The registry conformance
  battery now asserts both.
- `RegistryExt::for_each_user_hive` takes an `on_error: &mut dyn FnMut(&str, ForensicError)`
  callback and visits SIDs in sorted order. A user whose key can't be opened, or whose callback
  fails, goes to `on_error` and the loop continues; it used to stop at the first such user and
  silently skip the rest. `windows::users` now returns the users it could read and logs the
  failures, instead of failing as a whole.
- `dictionary::FILE_OWNER` is now the ECS `file.owner`; it was `file.OWNER`. Nothing in the
  ecosystem referenced it.
- `MountResolver::resolve` now probes before it checks budgets, since which budgets apply depends
  on the winning factory's `hop_cost()`. Content interning now hashes in 64 KiB chunks instead of
  materializing the whole file through the `SpillStore`, so a digest-configured resolver no longer
  refuses every file over `materialize_in_memory_limit` (32 MiB by default). Only a file that
  cannot seek is still spilled.

- **Breaking**: `TriageSources` no longer stores one pre-opened `EventLogReader` or `ForensicDb`. Parsers discover event-log and database files through the VFS and open each one with an injected reader factory. This keeps evidence acquisition separate from artifact decoding.
- **Breaking**: The crate now uses Rust 2024 edition and requires Rust 1.88 or newer (it relies on trait-object upcasting, stable since 1.86, and 1.88 allows `if let ... && let ...` chains).
- **Breaking**: `ArtifactParser` (the `&mut self`, `fn parse<'a>(&'a mut self, sources: &'a mut TriageSources) -> ForensicResult<Box<dyn Iterator<...> + 'a>>` trait) is removed entirely, not deprecated — replaced by `ArtifactParserFactory` (see Added, above). The old signature tied a parser's own lifetime to `TriageSources`' lifetime, forcing any parser that discovers and opens its own reader (rather than borrowing one already open in `TriageSources`) into a self-referential `Option<Reader>` field plus `&mut self` self-mutation to fake lazy initialization. `RegistryParser` (zero implementors, zero consumers) is removed with it. Migration: fold `name()`/`description()`/`version()`/`supported_artifacts()` into one `ParserDescriptor`; move `&mut self`-held construction state into a local inside `open()`; a parser that returned `Box::new(records.into_iter())` returns `ParserRun::pull(records.into_iter())` unchanged. `TriagePipelineBuilder::parser()`/`StandardParallelTaskBuilder::parser()`/`AnalysisModuleBuilder::parser()`/`ParallelPipelineBuilder::parser()` now all take `Arc<dyn ArtifactParserFactory>` instead of `Box<dyn ArtifactParser>` — the same instance is now shared, not reconstructed, across every worker/module that uses it.
- **Breaking**: `ParallelPipelineBuilder::parser_factory()`/`parser_factory_with_artifacts()` and the `ParserFactory` type alias are removed — auto-matching now compares each registered parser's `ParserDescriptor::artifacts` directly (no construction needed to read metadata), via the new `ParallelPipelineBuilder::parser(Arc<dyn ArtifactParserFactory>)`.
- **Breaking**: `TriagePipeline::run()`/`TriagePipelineBuilder::parser()` — `run()` now takes `&TriageSources` instead of `&mut TriageSources` (existing `.run(&mut sources)` call sites still compile; `TriageSources` never had a `&mut self` method, so the old signature was a false constraint).
- **Breaking**: `utils::testing::{TestParser, TestParserBuilder}` renamed to `TestParserFactory`/`TestParserFactoryBuilder` and reshaped onto `ArtifactParserFactory` — the builder API (`description()`, `version()`, `with_artifact()`, `with_record()`, `with_records()`, `with_result()`, `with_results()`, `parseable()`) is unchanged, plus a new `push_mode(bool)` to exercise `ParserRun::Push`. `open()` now clones its fixture records instead of draining them, so the same built factory can be `open()`ed more than once (an `Arc`-shared factory used by several parallel modules previously would have silently yielded nothing on the second call).
- **Breaking**: `IntoTimeline` iterator item changed to `ForensicResult<TimelineData>`.
- **Breaking**: `IntoActivity` iterator item changed to `ForensicResult<ForensicActivity>`.
- **Breaking**: `Field` `TryInto` impls now return `ForensicError` instead of `&'static str`.
- **Breaking**: `VMetadata::created()`, `accessed()`, `modified()` now return `ForensicTimestamp` instead of `usize`.
- **Breaking**: Registry keys are opened and read through `RegKey<'r>`, a lifetime-tied RAII guard that closes exactly once on drop and cannot outlive the `Registry` (or reader) that opened it — see the RFC 0001 entry above.
- `VfsProvider` metadata now returns `BridgeValue::Null` for unavailable timestamps instead of fabricating Unix epoch values.
- `Field` conversions to `u64` and `i64` now reject lossy signed, floating-point, non-finite, and out-of-range conversions.
- **Breaking**: `Analyzer::analyze()`/`finalize()` now take an `out: &mut Vec<Finding>` accumulator and return `ForensicResult<()>`, instead of returning `ForensicResult<Vec<Finding>>`. Findings pushed to `out` before a `?` bails out with `Err` are still delivered to the sinks — previously they were discarded along with the error.
- **Breaking**: `ForensicData::set_parsed()` now folds the value's `Anomalies` into the record (see `Self::anomalies()`) and returns only `ProvenanceId`, instead of handing back a droppable `(Anomalies, ProvenanceId)` tuple. `Parsed<T>` is now `#[must_use]`.
- **Breaking**: `Artifact`, `WindowsArtifacts`, `WindowsEvents`, `RegistryArtifacts`, `LinuxArtifacts`, `LinuxService`, `MacArtifacts`, `CommonArtifact`, and `WebBrowsingArtifact` are now `#[non_exhaustive]`, so this catalog can keep growing without every addition being a semver-breaking change for downstream `match` expressions. Any exhaustive match on these enums outside this crate now needs a wildcard arm.

- **Breaking**: `Mounted` and `MountKind` are now `#[non_exhaustive]`, so future mount kinds stop being semver-breaking. Any exhaustive match on either outside this crate now needs a wildcard arm. Done alongside adding the `FileSet` variant (see Added), which is itself the change that would otherwise have broken such matches.
- **Breaking**: `RecoverDeleted::deleted_keys()`/`deleted_values()` (`src/traits/registry/raw.rs`) now return `Vec<Recovered<RecoveredKey>>`/`Vec<Recovered<RecoveredValue>>` instead of the bare structs. `frnsc-hive` is the one implementor, and its scanner already tracks a real cell offset for every candidate; the bare structs gave it nowhere to put it, so a carved registry key or value graded exactly as trustworthy as a live read — the same false-confidence gap `RecoverRows`/`ForensicRows::locus()` closed on the database side one release earlier, now closed here too. `RecoveredKey`/`RecoveredValue` themselves are unchanged; `parent_hint`/`key_hint` stay on them, since those are name hints, not addresses, and `Locus` does not replace them.
- **Breaking**: `MemorySpillStore` no longer derives `Default`; it has a hand-written one returning `Limits::default().materialize_in_memory_limit` (32 MiB). The derive gave `limit: 0` over a struct whose only field is a byte budget, so `MemorySpillStore::default()` silently refused every non-empty stream. A store that refuses on purpose is now spelled `MemorySpillStore::new(0)` at the call site. `MemorySpillStore` stays `Default`, so this changes behavior rather than breaking compilation.
- `Confidence` now derives `Serialize` (not `Deserialize`) under the `serde` feature, so a computed confidence can travel outward into a report. Reading one back in would let a wire format assert a trust level no provenance chain supports; reconstruct it via `ProvenanceStore::confidence` instead.
- `impl Serialize for ForensicData` and `JsonlTimelineSink` now document that they drop provenance, anomalies and confidence, and point at `ProvenanceJsonlSink`; `JsonlTimelineSink` also logs this once per sink (an engineer-facing diagnostic, not a `Finding` — nothing about the evidence is wrong, the export format simply cannot carry provenance). The `Serialize` impl deliberately does not refuse: it cannot tell an evidentiary export from a debug field dump, and both are legitimate.
### Removed

- `FileSystemFactory` (`traits::vfs`) and `traits::factories` (`ForensicDbFactory`, `EventLogReaderFactory`, `RegistryReaderFactory`): all four were introduced earlier in this unreleased version and are removed before release, superseded by the unified `FormatFactory` (see Added). They had zero production consumers in the crate at the time of removal.
- `src/notifications/` (`Notifier`, `Notification`, `NotificationType`, `Priority`, `notify!`/`notify_low!`/`notify_info!`/`notify_informational!`/`notify_medium!`/`notify_high!`/`notify_critical!`, `initialize_notifier()`, `testing_notifier_dummy()`): removed entirely, not deprecated. It was a thread-local channel that silently dropped every message unless a receiver was explicitly installed (`Notifier::default()` opened a channel and immediately dropped the receiver), had zero call sites in `src/`, and duplicated `Finding`/`FindingSeverity`/`FindingCategory` less safely. Forensic alerts go through `Finding` (routed to every `TriageSink`, can't silently no-op) instead.

### Fixed

- `ContainerFs` turned every `metadata` failure into "maybe this path runs through a
  container", then "Path not found": a permission refusal (a confined folder refusing a symlink
  out of it) reached the caller without its reason. A `PermissionDenied` I/O error now passes
  through.
- A parser that panicked in `TriagePipeline::run` (the serial pipeline, which locked runs use)
  unwound through the whole run: no other parser ran and the caller wrote no summary or
  manifest. A panic in `can_parse`, `open`, a pull stream or a push drive is now caught and
  becomes that parser's error ("parser 'x' panicked while …"), routed like any parser failure;
  the records it emitted before panicking are kept. `ParallelPipeline` already caught panics per
  task. A stack overflow, an allocation failure or a hang is not a panic and still stops the run.

- `xpress_huff` ignored the 32-bit match length that a 16-bit length of 0 announces ([MS-XCA]
  2.2.4), so such a match was decoded as 3 bytes, and a match was cut to the output size only
  after it had been written out. It now reads the 32-bit length, rejects a length under 15, and
  stops a match at the output size. Found by comparing with the MIT-licensed ys-prefetch-parser
  fork of frnsc-prefetch (Yamato Security, `7dd4b36`).

- `windows::users` expands a leading `%SystemDrive%` (and `%windir%`) in `ProfileImagePath`, as
  Vista and later write it; profile paths used to keep the literal variable.
- `Glob` no longer drops walk errors silently: it collects them (`Glob::errors`,
  `FileSystemExt::glob_report`). `glob()` itself stays lenient.
- `lznt1::decompress` panicked on hostile input:
  - on a lone trailing byte (the header read);
  - on a copy token as the first item of a chunk (`produced - 1` underflow);
  - on a copy token straddling the chunk end.

  It also let back-references reach into earlier chunks and decoded a `0x0000` header (NTFS
  compression-unit padding) as data. Every read is now bounds-checked, back-references stay in
  the current chunk, and a zero header ends the stream.
- `lz77::decompress` (plain Xpress, `COMPRESSION_FORMAT_XPRESS`) panicked on hostile input: it
  indexed past the input on a cut literal, flags word, match or length, underflowed on a
  back-reference before the start of the output, and decoded padding after the data until it
  ran off the end. Every read is now bounds-checked, back-references reach only the output this
  call produced, and the new `lz77::decompress_bounded` stops at an output bound (a
  memory-compression page is 4096 bytes followed by padding).
- `xpress_huff::decompress` panicked on an input of 256 to 259 bytes (a Huffman table without
  the bit stream's header), on an over-subscribed Huffman table (more tree nodes than the table
  allows), on a back-reference before the start of the output, and when a match overshot the
  output size. These are errors now; symbol decoding is bounded by the 15-bit code length, and
  a non-empty `out_buf` is appended to as documented.
- Fuzz target `decompress` (plain LZ77, Xpress Huffman, LZNT1).

- `ContainerFs::read_dir` on a container nested inside a mounted container (`disk.001/media`)
  returned the bare file instead of listing its contents: only a container on the base
  filesystem was looked inside. Now any file the descent policy considers a container is, at any
  depth; `PathAttributes` on a nested ordinary file still answers for the file itself.
- `ChRootFileSystem` stripped every `:` from path segments, so an NTFS stream path such as
  `$Extend\$UsnJrnl:$J` could not be reached through a chroot. Only a drive marker is dropped now
  (a whole `X:` segment, or one trailing `:`); a colon inside a segment is kept.
- `ContainerFs` forwarded only `as_attributes`, so NTFS alternate data streams and a split
  image's `MediaMap` could not be reached through `disk.raw/p1/...` paths. It now forwards
  `as_streams`, `as_media_map` and `as_deleted` to whichever filesystem holds the path; a holder
  without the capability gives an explicit error (or `Ok(None)` for `to_parent`), never an empty
  answer. `as_unallocated` is not forwarded, because it takes no path to pick a filesystem by.
- `ChRootFileSystem` forwarded no capabilities at all. It now forwards all five, each only when
  the wrapped filesystem has it, mapping paths through the chroot. A deleted entry whose path
  lies outside the root keeps its name but gets no path.
- `ContainerInventoryParser` declared no artifact. An empty list means "every artifact", so
  `ParallelPipelineBuilder` injected it into every auto-matched `AnalysisModule`. It now declares
  `CommonArtifact::ContainerInventory`, and its records carry that instead of
  `CommonArtifact::Other("container_inventory")`.
- `TriagePipeline` called `Analyzer::finalize` after every parser instead of once per run, so a
  cross-parser analyzer could not tell "not seen yet" from "absent" and aggregate findings fired
  once per parser. It now finalizes once, after the last parser, like `ParallelPipeline`'s
  `AnalysisModule` (still skipped when the run halts).
- `JsonlTimelineSink`, `JsonlFindingSink` and `ProvenanceJsonlSink` dropped write errors
  (`let _ = write_all(b"\n")`) and turned serialization failures into a counter while still
  returning `Ok`. Each line is now serialized in memory first, so a failure leaves no partial
  line, and any serialization or write failure is returned as an `Err` (and still counted).
- `examples/triage_pipeline.rs`'s `AutorunParser`, which downstream authors copy, broke the
  review rules: it hardcoded the host and `Acquisition::LiveApi`, invented a `@timestamp`, put
  the SID in `user.name` and dropped registry errors. It now uses `ctx.host()` and
  `ctx.acquisition()`, writes the SID to `user.id`, keeps the Run key's last write as its own
  field instead of a timestamp, and emits failures as `Err` items (a missing key is skipped).
- `TestingRegistry` reported a missing key, missing value or unknown handle as
  `ForensicError::other(..)`, so code tested against it could not tell "absent" from "failed".
  It now returns `RegistryError::KeyNotFound`, `ValueNotFound` and `InvalidHandle`, like
  frnsc-hive. `MountedCell::add_key` recursed forever on a path with no separator.
- `get_env_vars_of_users` read `ProgrammFilesDir` (misspelled), so `ProgramFiles` was always the
  default `C:\Program Files`. It also panicked on a `SystemRoot` or profile path whose second
  byte is not a character boundary, and a single unreadable user hive made it fail for every
  user.
- Binary offset validation is overflow-safe, and new fallible endian-explicit unpack helpers prevent truncated artifact data from panicking.
- `ForensicError` now preserves original `std::io::Error` values created through `From<std::io::Error>` or `io_error_with_source()`, exposing them through `Error::source()`.
- Parallel pipeline worker panics are reported as task errors without preventing healthy tasks from completing.
- `Artifact`'s `Display`/`FromStr` string protocol (`src/artifact.rs`) no longer silently loses or mangles data on round-trip: `RegistryArtifacts::ShimCache` displayed as `"InitD"`; `Artifact::MacOs` displayed with tag `"Mac::"` while parsing only recognized `"MacOs::"` (every macOS artifact silently became `Artifact::Other`); `LinuxArtifacts::Unknown` displayed as `"Log::Unknown"`; `LinuxArtifacts::Service(_)` failed to parse back (wrong substring was forwarded to the nested parser); and free-form `Other(String)`/bare unrecognized tags without a `"::"` separator were coerced into `Unknown` or an empty string instead of preserving the original text (`WindowsArtifacts`, `LinuxArtifacts`, `CommonArtifact`, `OtherOS`).
- `utils::win::decompress`: `CompressionAlgorithm::CompressionFormatLznt1` was dispatched to the plain-LZ77 decoder (there was no LZNT1 decoder at all) and `CompressionFormatXpress` to the Huffman decoder instead of plain LZ77 — both swapped. Added a real `lznt1` decoder (verified against libyal/libfwnt's documented LZNT1 algorithm) and fixed the dispatch. Also fixed `CompressionFormatNone`, which panicked via `Vec::copy_from_slice` unless the output buffer already matched the input length.
- Added `Registry::open_child_raw` (and `RegKey`/`OwnedRegKey::open_child`) for reopening an already-enumerated child by its exact, literal name. `open_raw`/`.open()` treat their `name` argument as a possibly multi-segment path and split on `/`/`\`, which silently mis-resolves a child whose *own* name legitimately contains those characters (e.g. AmCache `InventoryDriverBinary` entries, keyed by full lowercase driver file paths) — every such child previously failed to open with a spurious `KeyNotFound`. Defaults to `open_raw` for backends that don't override it.
- `MountResolver`: `Limits::max_expansion_ratio`'s denominator was a single process-wide value pinned by whichever `EvidenceLocator` happened to resolve *first*, so every larger, unrelated container resolved afterward had its expansion ratio measured against the wrong root and could be refused for a reason unrelated to its own bytes. Now scoped per resolution chain (keyed by the locator's first segment).
- `MountResolver::resolve`: the mount cache was consulted before the `want: Option<MountKind>` filter, so a locator resolved once as one `MountKind` could silently satisfy a later call asking for a *different* kind at the same locator, with the mismatched accessor (e.g. `as_object()`) then returning `None` with no indication the resolver had even run. A cache hit is now only honored when its kind matches `want`.

### Deprecated

- `ForensicError::bad_format_str()` / `bad_format_string()` — use `ensure_format!` macro instead
- `ForensicError::missing_str()` / `missing_string()` — use `missing_data!` macro instead
- `VMetadata::created()`, `accessed()`, and `modified()` epoch-substituting accessors; use their corresponding `*_opt()` methods.
- Legacy `u16_at_pos`, `u32_at_pos`, `u64_at_pos`, and big-endian variants; use `read_u*_le_at()` or `read_u*_be_at()`.

## [0.13.1] - 18/02/2025 

### Added

- Improved time and filetime ergonomics
- Added support for MacOS in Github CI

### Fixed

- Added support for MacOS in StdVirtualFS

## [0.13.0] - 05/04/2024 

### Added

- Improved documentation

## [0.12.0] - 04/03/2024 

### Fixed

- Handle missing timestamps: https://github.com/ForensicRS/forensic-rs/pull/3

