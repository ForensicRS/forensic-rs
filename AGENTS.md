# forensic-rs Agent Guide

> Building or reviewing a tool that *depends on* forensic-rs, rather than contributing to this repo? Use [`docs/agent-guide/`](./docs/agent-guide/README.md) instead — it has a downstream-focused review skill and new-repo scaffolding templates.

## Project Overview

**forensic-rs** is a Rust framework for building reusable forensic artifact analysis tools. The core design principle is **decoupling analysis logic from data access**: an analyzer that reads registry keys should work identically whether it talks to a live Windows registry, a parsed hive file, or a mock in a unit test — without any code changes.

The framework achieves this through **trait-based polymorphism** across three artifact domains:
- **Windows Registry** — `Registry` (core) / `RegistryExt` (ergonomic path-based layer) traits
- **Databases** — `ForensicDb` / `ForensicRows` / `ForensicValue`
- **Virtual Filesystems** — `FileSystem` (core) / `FileSystemExt` (ergonomic layer) / `VirtualFile` traits

Both the Registry and Filesystem domains follow the same four-layer pattern:
1. **Core** — a minimal, mechanical, `&self`-based, `Send + Sync` trait implemented by backends (`Registry`, `FileSystem`). Object-safe so `Arc<dyn Registry>`/`Arc<dyn FileSystem>` can be shared across worker threads.
2. **Ext** — a blanket-impl'd trait with the ergonomic convenience API callers actually use (`RegistryExt::key()`/`value()`, `FileSystemExt::read_all()`/`exists()`/`walk()`/`glob()`). A backend author never implements these directly.
3. **Capability** — an authorization-checking wrapper around a core trait object (`AuthorizedRegistryReader`, `AuthorizedVirtualFileSystem`, in `src/capabilities/source_guards.rs`) used by the MCP capability layer (`src/capabilities/`) to enforce per-caller path/source grants.
4. **Factory** — opens a derived reader from evidence discovered through the filesystem, via one unified `FormatFactory` trait (`name()`, `yields() -> MountKind`, `probe()`, `mount()`) producing a `Mounted` value (`FileSystem`/`Registry`/`Database`/`EventLog`/`Object`/`File`). See "Stacking File Systems" below.

**Current version**: 0.14.0
**Repository**: https://github.com/ForensicRS/forensic-rs
**License**: MIT

---

## Module Structure

```
src/
  lib.rs              — Module declarations + `prelude` with all public re-exports
  component.rs        — ComponentKind, ComponentRef: versioned identity of every output-shaping component, for run manifests (ADR-0004)
  traits/             — Core abstraction traits (the "interfaces" of the framework)
    vfs.rs            — FileSystem, FileSystemExt, VirtualFile, VMetadata, DirEntry, VFileType, SourceKind, CaseSensitivity
    forensic.rs       — ArtifactParserFactory, ParserDescriptor, ParserRun, ParserOutput, OutputFlow, ArtifactStream, PushDriver, IntoTimeline, IntoActivity, Requirement, Resolution, UnavailableReason, SchemaFingerprint, TargetSpec, KeySpec, ChannelSpec, ArtifactRef
    format.rs         — FormatFactory, Mounted, MountKind, ProbeScore, MountContext, StructuredObject, FileSet/FileSetMember/FileSetRole (unified sniff-and-mount contract, replacing the old vfs.rs FileSystemFactory and traits/factories.rs)
    digest.rs         — Digest, DigestAlgorithm, ContentAddress (content-hashing contract, no hashing dependency taken)
    db.rs             — ForensicDb, ForensicRows, ForensicValue, ForensicRow, RowIterator, RecoverRows, EmptyRows (ForensicDb::as_recovery() capability probe; allocated()/recovery()/locus()/scan_report()/incomplete_scan() on a row cursor)
    events.rs         — EventLogReader, EventLogIterator, EventLogQuery, EventRecord, EventLevel
    registry/         — mod.rs: RegValue (13 variants), RegValueType; string.rs: RegString, RegMultiString, RegEncoding (names and strings as stored, plus their decoded text); raw.rs: Registry, RegistryExt (incl. expand_key_pattern()), RegKey, RawKey, PredefinedHive; windows.rs: system_root(), users(), build(), program_files(), program_files_x86(), program_data(), all_users_profile() free functions
      extra/          — Registry helpers (e.g., get_env_vars_of_users())
  capabilities/       — MCP-facing authorization layer: gate access to sources, expose them as discoverable tools/resources
    access.rs         — AccessContext, AccessKind, AccessRequest, AccessDecision, AccessAuditEvent, AccessAuditSink, AccessPolicy, AuditedAccessPolicy, AllowAllPolicy, DenyAllPolicy
    source_guards.rs  — AuthorizedVirtualFileSystem, AuthorizedRegistryReader, AuthorizedEventLogReader, AuthorizedForensicDb (path/policy-checking wrappers around the core source traits)
    registry.rs       — CapabilityRegistry, ScopedCapabilityRegistry (caller-scoped discovery/invocation of tools and resource providers)
    tools.rs          — ForensicTool, ToolDescriptor, ToolHints, ToolContent, ToolResult, InvocationContext, ProgressReporter, CapabilityError
    resources.rs      — ResourceProvider (the only provider trait: children, children_page, read, metadata, actions, probe_value), ResourceId, ResourceEntry, ResourceMetadata, ResourceContent, ResourceKind, Page/PageRequest, HOOK_PROBE_LEN
    providers.rs      — RegistryProvider, VfsProvider, EventLogProvider, DatabaseProvider (built-in ResourceProviders over the core traits)
    hooks.rs          — ProviderHook trait, VirtualEntry, HookedProvider (attaches hooks to any ResourceProvider, serves `[hookname]` virtual paths), virtual_segment(), split_virtual_path(), inject_hook_children(), collect_hook_actions()
    schema.rs         — ValueType, ValueSchema, ObjectSchema (native JSON-Schema-like model for tool/resource inputs and outputs)
    value.rs          — CapabilityValue (lossless, protocol-neutral value type exchanged by tools/resource providers)
    pipeline.rs       — PipelineSourceKind, AccessRequirements, AuthorizedSourceFactory, PipelineTaskFactory, PipelineTaskTool (authorization prerequisites for wiring an Analyzer into a capability tool)
  catalog/            — Artifact locations: where on a host an artifact lives, in the ForensicArtifacts definition vocabulary (the data itself lives in frnsc-artifacts; not the same as provenance::Locus)
    mod.rs            — ArtifactSource, ArtifactDefinition, SourceEntry, RegistryValueRef, Os, Separator, ArtifactCatalog (lookup by name or alias)
    slice.rs          — SliceCatalog, CatalogIndexEntry: sorted-slice catalog, built at run time (`new`) or over generated `static` data (`from_static` + `validate`)
    expand.rs         — expand(), Expansion, ExpandedGlob/Key/Value, UnresolvedSource: a definition made concrete for one HostProfile; a missing host fact becomes a search pattern plus a note, never a default
    resolve.rs        — resolve_expansion(), ArtifactResolution, ResolvedFile/Key/Value: an Expansion matched against a FileSystem and Registry
  pipeline/           — Triage orchestration: run Parsers/Analyzers/Enrichers over evidence and route Findings to sinks
    finding.rs        — Finding, FindingSeverity, FindingCategory, AnomalyTally
    traits.rs         — Analyzer, Enricher, TriageSink
    mod.rs            — TriagePipeline, TriagePipelineBuilder, ErrorAction, PipelineResult (serial pipeline orchestration/routing)
    parallel.rs       — ParallelPipeline, ParallelPipelineBuilder, AnalysisModule, PipelineEvent, TaskStats (thread-pool parallel triage pipeline)
    processor.rs      — RecordProcessor, RecordDestination (pub(crate); the one enrich→tally→analyze→route body shared by the serial and parallel drivers)
    context.rs        — TriageContext (shared run context: host/tenant/artifact metadata, shared KV store, ProvenanceStore), ParseContext (what one ArtifactParserFactory::open() call sees: sources, host, acquisition, cancellation, register_source(), the cached host_profile(), resolve()/resolve_files()/resolve_artifact()/locate_artifact_files())
    registry.rs       — ParserRegistry (ID-keyed store of ArtifactParserFactory instances, backing AccessRequirements::parser(id))
    inventory.rs      — ContainerInventoryParser (format-agnostic inventory of CONTAINER-flagged VFS entries, forwarding their PathAttributes)
    registry_collector.rs — RegistryCollector (`core.registry_collector`: the raw keys/values the run's artifact catalog names, uninterpreted)
    sources.rs        — TriageSources, TriageSourcesBuilder (VFS/registry evidence sources available to parsers, plus optional MountResolver/SecretProvider/ArtifactCatalog attachments)
    sinks.rs          — TimelineSink, FindingCollector, JsonlTimelineSink, JsonlFindingSink, ProvenanceJsonlSink (the only sink whose output keeps provenance)
    timeline.rs       — EventId, TimelineStore, InMemoryTimelineStore, TimelineRecordSink: an ordered, deduped timeline (TimelineSink is stats-only; this is the "implement a custom TriageSink" it points to)
  provenance/         — Where a value came from and how much to trust it — tracked separately from the value itself
    model.rs          — Acquisition, Recovery, Locus, SourceKey, MergeReason, DerivedFrom, Provenance, ProvenanceSnapshot
    anomalies.rs       — AnomalyFlags, AnomalyDetail, Anomalies (instance-level, bitflag-based anomaly tracking — "divergence is evidence, not error")
    confidence.rs      — Confidence (trust level computed from a provenance chain)
    parsed.rs          — Parsed<T> (value + Anomalies + ProvenanceId container)
    tracked.rs         — Tracked<T> (field-level provenance for values whose derivation differs from their parent artifact, e.g. a timestamp normalized from a different source)
    store.rs           — ProvenanceStore, SourceHandle (interning arena; mint/derive/merge API)
    ids.rs             — ProvenanceId, SourceId (opaque 4-byte interned handles into a ProvenanceStore)
    serde_support.rs   — ProvenanceSideTable, ExpandedProvenance, expand() (serde-feature-gated provenance-aware serialization)
  recovery/           — Format-agnostic scaffolding for deleted/slack/carved records, and the soundness checklist as module docs
    mod.rs            — Recovered<T>, slack_regions(), looks_like_padding()
  secrets.rs          — Secret, SecretKind, SecretRequest, SecretProvider (externally supplied key material; Secret has no Debug/Serialize/Clone and zeroizes on drop)
  parsing/            — Byte-level parsing helpers shared by binary artifact parsers
    reader.rs         — ByteReader (zero-copy, position-tracking cursor over &[u8])
    from_bytes.rs      — FromBytes (raw-bytes-to-typed-struct trait)
    mod.rs             — read_to_reader()
  bridge/             — Threaded channel transport over capability resources, for UI clients
    mod.rs            — BridgeResponse (Providers, Children, Content, Metadata, Actions, Stopped, Error; origin is a ResourceId)
    client.rs         — BridgeClient: Clone+Send blocking handle; list_providers, children(_page), children_cancellable, read, metadata, actions, with_timeout, shutdown
    server.rs         — ForensicBridge worker (owns a CapabilityRegistry, answers through ScopedCapabilityRegistry), ForensicBridgeBuilder (providers, tools, policy, access context)
    protocol.rs       — BridgeRequest enum (ListProviders, Children, Read, Metadata, Actions, Shutdown)
  core/
    cancel.rs         — CancellationToken (cooperative cancellation for providers, parsers, pipelines)
    escape.rs         — escape_segment, unescape_segment, qualified, GuestSegment, EscapeError: guest names as `/`-path segments (percent-encoding of separators, glob and control/bidi characters, `.`/`..`; long names cut with a `%~<hex>` qualifier)
    path.rs           — FPath, FPathBuf: `/`-normalized, drive-aware, case-preserving evidence paths (replace std::path::Path/PathBuf in FileSystem/Registry APIs)
    locator.rs        — EvidenceLocator, LocatorSegment: structured, typed chain of hops through nested containers (no FromStr, by design)
    limits.rs         — Limits, LimitExceeded, SpillStore, MemorySpillStore: resource budgets for hostile/untrusted evidence containers
    resolver.rs       — MountResolver, MountResolverBuilder: drives FormatFactory probe/mount across every registered factory, caches by EvidenceLocator, enforces Limits
    fs/
      stdfs.rs        — StdVirtualFS: FileSystem over std::fs
      chroot.rs       — ChRootFileSystem: path-remapping FileSystem wrapper (wraps an Arc<dyn FileSystem>)
      mount.rs        — MountTable, OverlayFs: layered filesystem composition
      walk.rs         — Walk, WalkOptions: lazy streaming directory-tree traversal (FileSystemExt::walk)
      glob.rs         — Glob, GlobOutcome: pattern matching over FileSystem paths (`*`, `?`, `[..]`, `**`, bounded `**N`; FileSystemExt::glob/glob_iter/glob_report)
      window.rs       — into_read_at, LockedReadAt, WindowReadAt, ConcatReadAt, ReadAtFile: shared positional byte sources for image/volume factories
      split_raw.rs    — SplitRawFactory, SplitRawFs: `name.001`, `.002`, ... joined into one `media` file (the only image format core ships)
  field/
    mod.rs            — Field enum, Text, FieldAccess, From/TryInto impls
    ip.rs             — Ip enum (V4/V6), IP parsing and utilities
    utils.rs          — IP parsing helpers (ipv4_from_str, is_local_ipv4, etc.)
  utils/
    time.rs           — re-exports ForensicTimestamp and friends from time/timestamp128.rs (the only timestamp type)
    time/
      timestamp128.rs — ForensicTimestamp (alias Timestamp128): 16-byte nanosecond-precision timestamp with TimestampPrecision, TimestampSource, TimestampFlags (see ForensicTimestamp section below)
    unpack.rs         — Binary unpacking helpers (u16/u32/u64_at_pos, safe variants)
    testing/          — Test doubles implementing the crate's traits: TestingRegistry (Registry), InMemoryVirtualFileSystem (FileSystem), TestingEventLogReader, InMemoryForensicDb, TestParserFactoryBuilder (ArtifactParserFactory), TestingFormatFactory (FormatFactory, incl. `memory()`), TestingProviderHook, InMemoryPhysicalMemory (PhysicalMemory), TestingAddressSpace (AddressSpace), TestingMemoryImage (MemoryImage), basic_event_log(); logging.rs: capture_logs()/LogCapture; schema.rs: assert_records_conform(), draft_field_specs(); registry_walk.rs: registry_walk()/assert_registry_walk(); conformance.rs: the FileSystem battery
    win/
      sid.rs          — to_string_sid(), SID constants (LOCAL_SYSTEM, BUILTIN_ADMINS, etc.)
      csidl.rs        — FOLDERID_* constants for 60+ Windows shell folders
      decompress/     — Windows decompression algorithms
        mod.rs        — CompressionAlgorithm enum, decompress() dispatcher
        lz77.rs       — LZ77 and LZNT1 decompression
        xpress_huff.rs — LZ77+Huffman (Xpress Huffman) decompression
  data.rs             — ForensicData container (BTreeMap<Text, Field> + Artifact)
  err.rs              — ForensicError, ForensicResult, validation macros (uses compact_str::CompactString)
  artifact.rs         — Artifact (an open `::`-separated name, e.g. "Windows::Registry::ShellBags") and the well-known-name enums that convert into it (WindowsArtifacts, RegistryArtifacts, LinuxArtifacts, ...)
  context.rs          — ForensicContext: host/tenant/artifact metadata, plain data carried by TriageContext (no thread-local copy)
  investigation.rs    — Investigation, InvestigationId, TenantId: small, opaque identity to seal provenance/coverage reporting against — not case management
  evidence.rs         — EvidenceSet, EvidenceItem, EvidenceItemId: an investigation's ordered set of evidence items, each lazily resolving into a TriageSources view
  collection.rs       — CollectionManifest, ToolIdentity, CollectionError, StaticCollectionManifest: what a collection tool (KAPE, CyLR, ...) says it did and what it failed to collect
  coverage.rs         — CoverageReport, CoverageGap, CoverageGapReason: CollectionManifest targets checked against what's actually present in the evidence
  host_profile.rs     — HostProfile: a host's identity facts (computer name, system root, OS version, users, install locations), every field Option<Tracked<T>> so an unresolved fact never defaults
  entity.rs           — EntityId, EntityKind: content-derived, stable-across-runs identity for correlation subjects (Host, User, Executable, File, Process, ...)
  fact_store.rs       — FactStore, InMemoryFactStore, ObservationOutcome, FactRecord: cross-artifact corroboration — append-only observations, agreement merges provenance, disagreement is retained not overwritten
  logging/            — the `log` crate facade: error!/warn!/info!/debug!/trace!/log! and Level/LevelFilter/set_logger — process-wide; a binary installs the logger, a library never does. Engineer-facing diagnostics only, not forensic alerts (see Findings vs. logs vs. errors below)
  core/cancel.rs      — CancellationToken (cooperative cancellation for pipelines, mounts and providers)
  memory/             — The memory-forensics contract that memory backends implement and analyzers/parsers consume (see "Memory" below)
    addr.rs           — Va, Pa (checked arithmetic only, serde as "0x…"), PageSize
    validity.rs       — Validity, Backing, ReadReport (which bytes of a read are real, run by run)
    physical.rs       — PhysicalMemory, PhysRange, MemoryInputInfo
    space.rs          — AddressSpace, AddressSpaceExt, Translation, SpaceId, InvalidReason
    model.rs          — MemValue, MemLocation, MemRecordMeta, RecordSource, MemRecordKey, MemRecordKind, MemOsInfo, MemProcess, MemThread, MemModule, MemRegion, RegionKind, MemHandle
    image.rs          — MemoryImage, MemoryImageExt, MemorySpec, MemIter
  dictionary.rs       — Elastic Common Schema (ECS) field name constants (~80+)
  activity.rs         — ForensicActivity: user activity event type
```

---

## Public API

The `prelude` in `src/lib.rs` re-exports everything consumers need. Prefer importing from the prelude:

```rust
use forensic_rs::prelude::*;
```

Key prelude exports:
- `ForensicResult<T>`, `ForensicError` — error types
- `ForensicData`, `Field`, `Text`, `FieldAccess`, `Ip` — data/field types
- `FileSystem`, `FileSystemExt`, `VirtualFile`, `DirEntry`, `VFileType`, `SourceKind`, `CaseSensitivity` — filesystem traits/types
- `StdVirtualFS`, `ChRootFileSystem`, `MountTable`, `OverlayFs`, `StdVirtualFile` — filesystem implementations
- `FPath`, `FPathBuf` — evidence path types (replace `std::path::Path`/`PathBuf` in filesystem/registry APIs)
- `Registry`, `RegistryExt`, `RegKey`, `RawKey`, `RegValue`, `PredefinedHive` — registry (path-based `key()`/`value()`, RAII `RegKey`)
- `windows` — free functions (`system_root()`, `users()`, `build()`) for Windows-specific registry semantics
- `FormatFactory`, `Mounted`, `MountKind`, `ProbeScore`, `MountContext`, `StructuredObject`, `FileSet`, `FileSetMember`, `FileSetRole` — unified sniff-and-mount contract that opens a derived reader (or a nested filesystem, or a structured object's children) from evidence discovered through a filesystem
- `EvidenceLocator`, `LocatorSegment` — structured, typed addressing through nested containers (no `FromStr`, by design)
- `MountResolver`, `MountResolverBuilder` — drives `FormatFactory` probing/mounting, caches by `EvidenceLocator`, enforces `Limits`
- `Limits`, `LimitExceeded`, `SpillStore`, `MemorySpillStore` — resource budgets for hostile/untrusted evidence containers
- `Digest`, `DigestAlgorithm`, `ContentAddress` — content-hashing contract (trait only, no hashing dependency)
- `Requirement`, `Resolution`, `UnavailableReason`, `SchemaFingerprint`, `TargetSpec`, `KeySpec`, `ChannelSpec`, `ArtifactRef` — what a parser needs beyond a bare VFS/registry handle, declared on `ParserDescriptor::requirements` and resolved via `ParseContext::resolve()`/`ParseContext::mount()`
- `ArtifactCatalog`, `ArtifactDefinition`, `ArtifactSource`, `SourceEntry`, `Os`, `Separator`, `SliceCatalog`, `Expansion`, `ArtifactResolution`, `ResolvedFile` — artifact locations (`src/catalog/`): a parser declares `Requirement::artifact("WindowsAMCacheHveFile")` instead of hardcoding paths, and `ParseContext::resolve_artifact()` returns every file, registry key and value for this host from the run's catalog (`TriageSourcesBuilder::catalog`). Expanded paths are drive-less and rooted at the evidence root (`\Windows\Prefetch\*.pf`). A parser whose input is files calls `ParseContext::locate_artifact_files()` instead: it also finds them on a collection with its own layout (by the definitions' file names, flagged `FoundBy::FileName`), so it needs no name list of its own. `RegistryCollector` collects, uninterpreted, every registry key and value the catalog names; a dedicated parser interprets them. `catalog::expand` is not in the prelude (it would clash with `provenance::expand`)
- `GlobOutcome` — `FileSystemExt::glob_report()`'s matches plus the walk errors `glob()` skips
- `Secret`, `SecretKind`, `SecretRequest`, `SecretProvider` — externally supplied key material for decrypting evidence-derived ciphertext
- `Investigation`, `InvestigationId`, `TenantId` — small, opaque investigation identity (not case management) that provenance/coverage reporting seals against
- `EvidenceSet`, `EvidenceItem`, `EvidenceItemId` — an investigation's ordered set of evidence items, each lazily resolving into a `TriageSources` view
- `CollectionManifest`, `ToolIdentity`, `CollectionError`, `StaticCollectionManifest` — what a collection tool (KAPE, CyLR, ...) says it did, and what it itself failed to collect
- `CoverageReport`, `CoverageGap`, `CoverageGapReason` — `CollectionManifest` targets checked against what evidence is actually present, with the reason for each gap
- `HostProfile` — a host's identity facts (computer name, system root, OS version, users, `program_files`/`program_files_x86`/`program_data`/`all_users_profile`), every field `Option<Tracked<T>>`
- `EventId`, `TimelineStore`, `InMemoryTimelineStore`, `TimelineRecordSink`, `InsertOutcome` — a stable-identity, ordered, deduped timeline; `TimelineData`/`TimeContext`/`IntoTimeline`/`IntoActivity` (`src/traits/forensic.rs`) are what a timeline event actually holds
- `EntityId`, `EntityKind` — content-derived, stable-across-runs identity for correlation subjects
- `FactStore`, `InMemoryFactStore`, `ObservationOutcome`, `FactRecord`, `FactObservation` — cross-artifact corroboration: append-only observations about an `EntityId`, agreement merges provenance, disagreement is retained not overwritten
- `ForensicDb`, `ForensicTable`, `ForensicRows`, `ForensicValue`, `ForensicRow`, `RowIterator`, `RecoverRows`, `EmptyRows`, `IncompleteScan` — database, including the `as_recovery()` capability probe for deleted/slack/history rows and `scan_report()` diagnostics
- `EventLogReader`, `EventLogIterator`, `EventLogQuery`, `EventRecord`, `EventLevel` — event logs
- `BridgeClient`, `ForensicBridge`, `ForensicBridgeBuilder`, `BridgeResponse` — threaded bridge over capability resources
- `CancellationToken` — cooperative cancellation (`src/core/cancel.rs`)
- `RegistryProvider`, `VfsProvider`, `EventLogProvider`, `DatabaseProvider` — built-in `ResourceProvider`s
- `ProviderHook`, `HookedProvider`, `VirtualEntry` — hooks injecting parsed virtual children into any `ResourceProvider`
- `Artifact` — artifact type categorization
- `compact_str::CompactString` — inline-SSO string, re-exported; use `CompactString::const_new(...)` for `'static` literals to keep them allocation-free
- `ForensicTimestamp` (alias `Timestamp128`), `TimestampPrecision`, `TimestampSource`, `TimestampFlags` — the timestamp type (`src/utils/time/timestamp128.rs`; see ForensicTimestamp section below). The old `Filetime`/`WinFiletime`/`UnixTimestamp` are gone: build a `ForensicTimestamp` from the stored format (`from_win_filetime`, `from_unix_secs`, ...)
- `RegString`, `RegMultiString`, `RegEncoding` — registry names and strings as stored: the bytes, their encoding and the decoded text, with `is_lossy()`. They deref to `str`/`[String]`
- `FieldSpec`, `FieldType`, `Presence`, `FieldViolation` — the fields a parser declares in `ParserDescriptor::with_fields`; `utils::testing::assert_records_conform` checks records against them
- `ErrorKind` — `ForensicError::kind()`: what to do about an error (`NotFound`, `Unsupported`, `Corrupt`, `Io`, `LimitExceeded`, `Cancelled`, `Denied`, `Other`)
- `reg_windows` — `traits::registry::windows` (`users`, `system_root`, `build`, ...), renamed in the prelude so it never collides with a crate's own `windows` module
- Not in the prelude, import from their modules: the capability layer (`capabilities::*`), the bridge (`bridge::*`), `fact_store::*`, `entity::*`
- Logging macros: `error!`, `warn!`, `info!`, `debug!`, `trace!`, `log!` — engineer-facing diagnostics, not forensic alerts
- `Finding`, `FindingSeverity`, `FindingCategory` — structured, severity-ranked forensic alerts (`src/pipeline/finding.rs`), produced by an `Analyzer` and routed to every `TriageSink`
- `TriagePipeline`, `TriagePipelineBuilder`, `ParallelPipeline`, `ArtifactParserFactory`, `ParserDescriptor`, `ParserRun`, `ParseContext`, `ParserRegistry`, `Analyzer`, `Enricher`, `TriageSink`, `TriageContext`, `TriageSources` — pipeline orchestration (`src/pipeline/`): run `ArtifactParserFactory`s/`Analyzer`s/`Enricher`s over `TriageSources`, route `Finding`s to `TriageSink`s
- `Anomalies`, `AnomalyFlags`, `AnomalyDetail`, `Parsed<T>` — cheap, value-carried divergence tracking for parsers (`src/provenance/`; "divergence is evidence, not error"). A parser's own anomaly kinds live in a crate-local enum mapped onto the core bit with the same meaning, recorded with `AnomalyDetail::new(flag, name, message)`; a kind no bit means goes in a record field, never onto a borrowed bit (see the `AnomalyFlags` docs)
- `ProvenanceStore`, `ProvenanceId`, `Provenance`, `Confidence`, `Tracked<T>` — provenance/lineage tracking (`src/provenance/`): where a value came from and how much to trust it
- `Recovered<T>`, `slack_regions()`, `looks_like_padding()` — recovery scaffolding (`src/recovery/`); read that module's checklist before writing any deleted/slack/carved-record parser
- `ForensicTool`, `CapabilityRegistry`, `ResourceProvider`, `AccessPolicy`, `ValueSchema`, `CapabilityValue`, `AuthorizedVirtualFileSystem`, `AuthorizedRegistryReader` — MCP capability layer (`src/capabilities/`): authorization, and exposing sources as discoverable tools/resources
- `FromBytes`, `ByteReader`, `read_to_reader()` — zero-copy byte-cursor parsing helpers for binary artifact formats (`src/parsing/`)
- `PhysicalMemory`, `AddressSpace`, `AddressSpaceExt`, `MemoryImage`, `MemoryImageExt`, `MemorySpec`, `MemValue`, `MemProcess`/`MemThread`/`MemModule`/`MemRegion`/`MemHandle`/`MemOsInfo`, `Va`, `Pa`, `Validity`, `ReadReport` — the memory-forensics contract (`src/memory/`; see "Memory" below)

**Findings vs. logs vs. errors**: if an analyst would want it in the case report, it's a `Finding` (or an `Anomaly` on the value it describes, folded in via `ForensicData::set_parsed`). If only an engineer debugging the tool wants it, it's a log. If the tool can't proceed, it's a `ForensicError`. There is no fourth option — do not add a new notification/alert side-channel; extend `Finding`/`Anomalies` instead.

---

## Coding Conventions

### Error Handling

Always use `ForensicResult<T>` (an alias for `Result<T, ForensicError>`). Never use `unwrap()` in library code — use `?` for propagation.

`ForensicError` has categorized variants. Prefer the constructor methods and macros over constructing error structs directly:

```rust
// Validation macros — return Err early if condition fails
ensure_buffer_size!(buf, required_size);    // buf.len() >= required_size
ensure_buffer_range!(buf, start, end);      // range is valid within buf
ensure_format!(condition, "message {}", x); // generic format check
ensure_min_length!(buf, min_len);
ensure_max_length!(buf, max_len);
ensure_version!(actual_ver, expected_ver);  // version compatibility check
compression_error!("message {}", x);       // returns Err(ForensicError::Compression{..})
invalid_offset!(offset, context);          // returns Err for bad offsets
missing_data!("message {}", x);            // returns Err for absent data

// Direct constructors (use when macros don't fit)
ForensicError::invalid_format("prefetch", "bad signature");
ForensicError::missing_data("SRUM table", CompactString::const_new("absent"));
ForensicError::cancelled("MyParser");
ForensicError::limit_exceeded("MyParser", LimitExceeded::NestingDepth { at: 9, max: 8 });
ForensicError::unsupported("lz4 payload", "built without the lz4 feature");
```

**What to do about an error**: `ForensicError::kind()` returns an `ErrorKind` (`NotFound`,
`Unsupported`, `Corrupt`, `Io`, `LimitExceeded`, `Cancelled`, `Denied`, `Other`), looking through
`with_path`/`with_offset` context. Tell an expected absence from a failure with
`e.is_not_found()` (or `kind() == ErrorKind::NotFound`), never by matching a bare variant: a
wrapped error no longer matches it.

**Error categories** (ForensicError variants):
- `Buffer` — out of bounds, insufficient space
- `Format` — invalid file format, magic, version, corrupt data
- `Compression` — decompression algorithm failures
- `DataAccess` — filesystem, I/O errors
- `Registry` — registry key/value not found, access errors
- `Cast` — type conversion failures
- `Timestamp` — invalid time values
- `Io` — generic I/O
- `Cancelled`, `LimitExceeded`, `Unsupported` — cancellation, a `Limits` budget, a recognized input this build cannot handle
- `Contextualized` — another error plus a path and/or offset (`with_path`, `with_offset`)
- `Other` — fallback

### String Types

```rust
// Text = Cow<'static, str>. Use for zero-copy field names and values.
// Prefer borrowed static strings when possible:
let name: Text = Text::Borrowed("process_name");
let name: Text = Text::Owned(runtime_string);

// CompactString: for error messages and other metadata.
// Use const_new for 'static literals (zero-cost, any length);
// .into()/From for dynamic content (inline up to 24 bytes, heap beyond):
let msg = CompactString::const_new("file not found");
let msg = CompactString::from(format!("key '{}' not found", key_name));
```

### Data Containers

`ForensicData` stores artifact fields in a `BTreeMap<Text, Field>` — ordered storage matters for forensic reproducibility. Use the typed accessor methods to safely read and (lazily) convert fields:

```rust
// Every record needs a host, an artifact and a real ProvenanceId (from ctx.register_source(..).mint(..)).
let mut data = ForensicData::new(ctx.host(), WindowsArtifacts::Prefetch.into(), provenance);
data.insert(Text::Borrowed("pid"), Field::U64(1234));

// Read with in-place type coercion:
let pid: Option<u64> = data.get_u64("pid");
let name: Option<&str> = data.get_str("process_name");
```

### Memory Bounds

Resident memory must not scale with the evidence: not with the number of files, records, paths or entries ([ADR-0008](docs/adr/0008-bounded-memory.md)). Evidence is routinely multi-GB ($MFT, EVTX, Windows.edb) and runs hold millions of records. What may be resident: fixed budgets (`Limits`), bounded caches, one unit of work (a chunk, a page, one directory listing), tables per artifact kind, and the small side of a join. In order of preference:

1. **Stream.** Return iterators, not `Vec`, for anything evidence-sized. Parsers use `ParserRun::push` or a lazy pull, never collect every record first. Walk with `walk()`/`glob_iter()` lazily; never `walk(..).collect()`. Read big files in chunks through `ReadAt`, not `read_to_end`.
2. **Intern.** Identical values get one entry (provenance mints per source, not per record).
3. **Read through a bounded cache** of file accesses instead of copying evidence into memory.
4. **Spill** to a caller-provided work directory, only for unbounded data that must be read back at random. Growable stores are traits with an in-memory implementation here; file-backed ones live downstream.

Joins hold the small side and stream the large one (order the producers so the small side arrives first) instead of buffering both.

### Field Types

The `Field` enum is the union type for all artifact field values:

```rust
#[non_exhaustive]
pub enum Field {
    Null,
    Text(Text),               // string data
    Ip(Ip),                   // IPv4 (V4(u32)) or IPv6 (V6(u128))
    U64(u64),
    I64(i64),
    F64(f64),
    Date(ForensicTimestamp),  // nanosecond-precision UTC instant
    Array(Vec<Text>),
    Bool(bool),               // a flag (never U64(0|1): a flag is not a count)
    Bytes(Vec<u8>),           // raw bytes as read; lowercase hex in JSON
}
```

Use `From`/`Into` implementations for ergonomic construction:
```rust
let f: Field = "hello".into();              // Field::Text(...)
let f: Field = 42u64.into();                // Field::U64(42)
let f: Field = true.into();                 // Field::Bool(true)
let f: Field = raw_bytes.to_vec().into();   // Field::Bytes(...)
let f: Field = Ip::V4(0xC0A80101).into();   // Field::Ip(...)
let f: Field = my_forensic_ts.into();       // Field::Date(...)
```

### Naming Conventions

| Kind | Pattern | Examples |
|------|---------|---------|
| Traits | Concept noun, `Ext` suffix for the ergonomic layer | `FileSystem` / `FileSystemExt`, `Registry` / `RegistryExt`, `ArtifactParserFactory` |
| Structs | PascalCase | `ForensicData`, `ChRootFileSystem`, `StdVirtualFS` |
| Enums | PascalCase | `Field`, `RegValue`, `Artifact`, `CompressionAlgorithm` |
| Enum variants | PascalCase | `CompressionFormatLznt1`, `RegValue::DWord` |
| Constants | SCREAMING_SNAKE_CASE | `FOLDER_ID_DESKTOP`, `LOCAL_SYSTEM` |
| Functions | snake_case | `filetime_to_unix_timestamp`, `to_string_sid` |
| Macros | snake_case! | `ensure_buffer_size!`, `compression_error!`, `warn!` |

### Module Organization

- Each feature area lives in its own subdirectory or file under `src/`
- Complex modules use `mod.rs` with sub-files for implementations
- Internal-only helpers can live in the same file as their consumers
- All public items should be accessible via `use forensic_rs::prelude::*`
- Add items to the `prelude` in `src/lib.rs` when they are part of the intended public API

---

## Trait Design Patterns

### Trait Objects and `dyn` dispatch

The framework heavily relies on trait objects (`Box<dyn Trait>`) for runtime polymorphism:

```rust
// Core traits are object-safe by design — avoid generics in trait methods.
// Both are `&self`-based (not `&mut self`), so `Arc<dyn FileSystem>` /
// `Arc<dyn Registry>` can be shared across worker threads.
fn analyze(vfs: &dyn FileSystem, registry: &dyn Registry) { ... }
```

### Ergonomic Convenience via Blanket-Impl'd `Ext` Traits

Rather than inherent methods on `impl dyn Trait` blocks, ergonomic convenience methods live on a separate `Ext` trait that is blanket-impl'd for every implementor of the core trait. This keeps the core trait minimal and object-safe while giving every caller a rich API for free:

```rust
// In src/traits/vfs.rs:
pub trait FileSystemExt: FileSystem {
    fn read_all(&self, path: &FPath) -> ForensicResult<Vec<u8>> { ... }
    fn exists(&self, path: &FPath) -> bool { ... }
    fn walk(&self, root: &FPath, opts: &WalkOptions) -> Walk<'_, Self> { ... }
    fn glob(&self, pattern: &str) -> ForensicResult<Vec<FPathBuf>> { ... }
}
impl<T: FileSystem + ?Sized> FileSystemExt for T {}
```

A backend author implements only the minimal core trait (`FileSystem`, `Registry`); every consumer automatically gets the `Ext` methods on `&dyn FileSystem`, `Arc<dyn FileSystem>`, a concrete backend, etc. — no manual wiring required. `RegistryExt` follows the same pattern over `Registry`.

### Stacking File Systems

`FileSystem` supports nesting without any special core-trait methods, since `Arc<dyn FileSystem>` is the common currency type: `MountTable`/`OverlayFs` (`src/core/fs/mount.rs`) compose several filesystems into one layered view; `ChRootFileSystem` wraps an `Arc<dyn FileSystem>` and remaps paths under a different root.

Nesting *through* a container — a ZIP, an E01 volume, a SQLite database, a PE's embedded resources — is a different problem: "inside" is really three relationships (containment, interpretation, embedding), and a `FormatFactory` (`src/traits/format.rs`) covers all three through one `probe()`/`mount()` contract, producing a `Mounted` value. `MountResolver` (`src/core/resolver.rs`) drives probing across every registered factory, picks a winner deterministically (highest `ProbeScore`, tied broken by factory name — never registration order), and caches by `EvidenceLocator` (`src/core/locator.rs`) rather than a string path, so an arbitrary depth of nesting is a distinct, correctly-scoped cache entry at every hop instead of colliding on a flat key. `Limits` (`src/core/limits.rs`) bound nesting depth, total expanded bytes, entry count, and expansion ratio across the whole resolution, shared rather than per-container, so many small containers can't each individually pass a check and still sum to an unbounded expansion.

### Storage Media: Images and Volume Systems

A disk image, a volume system and a filesystem are each one containment hop, stacked: an
image-format factory (E01, VMDK, split raw) mounts a `FileSystem` holding a single `media` file;
a volume-system factory (MBR, GPT) probes that file and mounts one file per partition; a
filesystem factory (NTFS, ext4) probes a partition and mounts the real tree. Every hop yields
`Mounted::FileSystem`, so `ContainerFs` makes `case.E01/media/p2/Windows/System32/config/SYSTEM`
an ordinary path and artifact parsers never know an image was involved.

Rules for writing one of these factories:

- Return `HopCost::View` from `hop_cost()` when the mount addresses its input in place (or up to a
  size the input itself declares). The default, `Expansion`, charges the whole input against the
  zip-bomb budgets and refuses any real disk.
- Hold the parent as `Arc<dyn ReadAt>` (`core::fs::window::into_read_at`), never as a
  `Box<dyn VirtualFile>`: build partitions with `WindowReadAt`, segments/extents with
  `ConcatReadAt`, and hand out `ReadAtFile` from `open()`. Workers then read concurrently with
  no lock per read.
- Name volumes with `LocatorSegment::Volume` and snapshots with `LocatorSegment::Snapshot`, not
  `Offset`.
- Implement `MediaMap` (`as_media_map()`) so a byte found inside the view can be traced back to
  the original image, and surface format facts (stored hashes, partition GUIDs, a missing
  segment) through `PathAttributes` under the format's own namespace (`raw.*`, `ewf.*`,
  `vsys.*`). A damaged or incomplete image still mounts; the damage is reported, never a reason
  to refuse the rest.

### Default Implementations

Use default method bodies in trait definitions for opt-in behavior that may not apply to all implementations — e.g. `FileSystem`'s capability probes default to "not supported":

```rust
fn case_sensitivity(&self) -> CaseSensitivity {
    CaseSensitivity::Insensitive  // Default: conservative — most backends are case-insensitive (NTFS, FAT)
}
fn as_streams(&self) -> Option<&dyn AlternateStreams> {
    None  // Default: no Alternate Data Streams support unless a backend overrides this
}
```

---

## Testing Patterns

### Mock Implementations

Implement traits directly on test-local structs rather than using mocking libraries:

```rust
struct MockRegistry {
    data: BTreeMap<String, RegValue>,
}
impl Registry for MockRegistry { ... }
```

`src/utils/testing/registry.rs` provides `TestingRegistry` — a pre-built mock implementing `Registry`, seeded with a sample user profile hierarchy. Use it in tests for registry-dependent code:

```rust
use forensic_rs::utils::testing::TestingRegistry;
let registry = TestingRegistry::new();
let key = registry.key(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion")?;
```

`src/utils/testing/vfs.rs` similarly provides `InMemoryVirtualFileSystem`, implementing `FileSystem`, for filesystem-dependent code that shouldn't touch the real disk.

Also available: `TestingEventLogReader` with `basic_event_log()` for event log tests, `capture_logs()` for asserting on log output, `assert_records_conform()` for a parser's declared fields, and `assert_registry_walk()` for any `Registry` backend (it reopens and re-reads everything a listing returns).

```rust
use forensic_rs::utils::testing::basic_event_log;
let reader = basic_event_log();
let mut iter = reader.query_all().unwrap();
while let Some(record) = iter.next().unwrap() {
    // process record
}
```

### In-Memory Databases

For `ForensicDb` consumers, use `utils::testing::InMemoryForensicDb`/`InMemoryTable`.

### Filesystem Tests

Use `std::env::temp_dir()` for temporary files in VFS tests. Clean up after the test or use unique file names to avoid conflicts.

### Capturing Logs

Logging is process-wide (the `log` facade). `capture_logs()` installs one shared capture logger
for the test binary and returns a view of everything logged after it, from any thread. Tests run
in parallel in one process, so assert on a marker unique to your test, not on counts:

```rust
let capture = forensic_rs::utils::testing::capture_logs();
warn!("my-test-marker {}", value);
assert_eq!(capture.containing("my-test-marker").len(), 1);
```

### Test Module Convention

Place unit tests in `#[cfg(test)]` modules at the bottom of each source file:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    // ...
}
```

Integration tests (those requiring multiple modules) belong in `tests/`.

---

## Memory

`src/memory/` is the contract between memory backends and everything that consumes memory
evidence. forensic-rs owns the contract and ships no backend: a backend (a dump-file engine, a
live connector) implements it, and analyzers, parser factories and tools are written against it
so they work on any backend.

- **Layers.** `PhysicalMemory` (the capture) → `AddressSpace` (kernel and per-process views,
  `Translation` per page) → `MemoryImage` (typed records: `MemOsInfo`, `MemProcess`, `MemThread`,
  `MemModule`, `MemRegion`, `MemHandle`). Consumers take `&dyn MemoryImage`. Paging files
  supplied next to the capture are `PagingFile`s in a `PagingFiles` set, keyed by the OS's
  paging-file number; a backend reads `Translation::PageFile` pages from it.
- **Reads report validity.** Every read returns a `ReadReport`; bytes without data are
  zero-filled and reported, never silently zeros. `AddressSpaceExt` reads give a `MemValue` that
  is `Known` only when every byte is real data.
- **Never fabricate.** A field that could not be read is `MemValue::Unavailable(validity)`; a
  field the backend does not extract is `MemValue::Unsupported`; an optional fact that is absent
  is `Known(None)`. On export to `ForensicData` an unavailable field is omitted and listed in
  `memory.unavailable` with its validity. Likewise, a record kind a backend does not provide is
  left out of `MemoryImage::kinds()` and its method returns an error, never an empty iterator.
- **Provenance.** Records carry a `MemRecordMeta`: a `ProvenanceId` minted with
  `Acquisition::Memory` and the `Recovery` matching how the record was found (`Allocated` for an
  OS list walk, `Carved` for a scan), `Anomalies` for broken invariants (back-links, loops,
  `SOURCE_DIVERGENCE` between list and scan, `INFERRED_LAYOUT` for non-symbol layouts), the
  `RecordSource`s, and the record's validity (a required argument: no default can be honest).
  `MemoryImage::provenance()` is the store those ids resolve in. Parsers re-mint against the
  pipeline's store from `ParseContext` as usual. Liveness is `PhysicalMemory::is_live` only.
- **Bounded reads.** `AddressSpaceExt::read_bytes` refuses more than `MAX_READ`; string readers
  return `Bounded<T>` and say when the bound cut them. A kind a backend does not provide is a
  `ForensicError::is_unsupported` error.
- **Determinism.** `MemoryImage` iterators yield records sorted by `MemRecordKey`.
- **Plumbing.** A backend's `FormatFactory` yields `Mounted::Memory` (`MountKind::Memory`);
  parsers declare `Requirement::Memory(MemorySpec)` and get it from `ParseContext::resolve` when
  the run has `TriageSourcesBuilder::memory`. Exported records use
  `CommonArtifact::Memory(MemoryArtifact::…)`, `Locus::Memory`/`Locus::Physical`,
  `LocatorSegment::AddressSpace`, the `process.*`/`dll.*`/`memory.*` dictionary fields, and
  `EntityId::{process, thread, module, driver, handle}` for correlation. The in-memory
  registry is `MemoryImage::as_registry` (owned): a memory-only run passes it to
  `TriageSourcesBuilder::registry`, and `Registry::hive_source` names the hive in each key's
  provenance. Files recovered from memory are `MemoryImage::as_files` (owned), a run's `vfs`
  the same way; they are sparse (holes read as zeros, `SPARSE`, `allocated_size`).
  `MemoryImage::source_key` is the capture's own source (its file or hash): parsers mint memory
  records from it, and `HostProfile::resolve_from_context` uses it for a memory-only run.
  Memory records carry where they were read from (`memory.space`, `memory.va`, `memory.pa`);
  a timeline of them uses `TimelineRecordSink::with_locus(memory::record_locus)`, or every
  record of a capture (one source) is one event.
- **Hostile input.** Memory images are attacker-controlled. Backends bounds-check, bound counts
  and iterations, detect cycles, and never panic; `Va`/`Pa` have no wrapping arithmetic.
- **Testing.** `InMemoryPhysicalMemory`, `InMemoryPagingFile`, `TestingAddressSpace` and `TestingMemoryImage`
  (`prelude::testing`) build images by hand; `tests/memory_contract.rs` shows a
  backend-independent analyzer and parser factory end to end.

## Recovery, File Sets, and Provenance-Preserving Export

Three seams a downstream artifact parser reaches for, added together because
the same ESE-parser retrospective surfaced all three, and two of them were
already being reinvented per crate.

### Capability probes are how optional power is discovered

The framework has one shape for "this backend can do more than the base
trait," and it is now uniform across all three domains:

```rust
fn as_unallocated(&self) -> Option<&dyn Unallocated>   // FileSystem
fn as_recovery(&self)    -> Option<&dyn RecoverDeleted> // Registry
fn as_recovery(&self)    -> Option<&dyn RecoverRows>    // ForensicDb
```

Always add optional capability this way, never as an inherent method on the
concrete backend. An inherent method is invisible to a caller holding
`dyn ForensicDb` — which is every generic triage tool — so the feature might
as well not exist for them.

### A recovered row must say so

`ForensicRows` has three defaulted methods; override them together:

```rust
fn allocated(&self) -> bool                 // false for deleted/slack rows
fn recovery(&self)  -> Recovery             // defaults consistently with allocated()
fn locus(&self)     -> Option<Locus>        // Locus::Record { page, slot } for paged formats
```

`recovery()` is what a caller feeds to `SourceHandle::mint`/
`ProvenanceStore::derive`. An unreported recovery is not a missing detail —
`Confidence` is computed from the provenance chain, so a recovered row that
travels unlabelled makes a *false claim* of allocated-read confidence.
`locus()` is what gives it a timeline identity distinct from the allocated
read of the same structure; without it, every row collapses onto `Locus::Api`
and the two dedupe into one event.

### A scan that lost data must say so

A backend that skips damaged rows, cells or pages and carries on overrides
`ForensicRows::incomplete_scan()` (`IncompleteScan::from_counts(skipped, truncated)`,
`None` when clean). A log line is not enough: it does not reach the run's output. A parser
reading through the trait asks after the cursor ends and puts
`note.into_error(format, scope)` in its record stream, after the rows it did read; the
pipeline turns that into an error finding. A wrapper cursor forwards the method.
`scan_report()` is different: how much ground a *recovery* scan covered.

### `RecoverDeleted` follows the same rule, one level up

The registry side cannot attach `recovery()`/`locus()` to a cursor the way
`ForensicRows` does — `deleted_keys()`/`deleted_values()` return a `Vec` up
front, not a lazily-advanced cursor — so the label goes on the *value*
instead: both return `Vec<Recovered<T>>`, not the bare `RecoveredKey`/
`RecoveredValue`. Same rule, different attachment point, because the shapes
differ. `Recovered::locus()` for a hive backend is `Locus::Hive { cell,
value_index }`; a recovered key has no value index of its own; document
what you put there rather than leaving a reader to guess.

### Read `src/recovery/`'s checklist before writing a carver

`forensic_rs::recovery`'s module docs carry the soundness rules, and they
exist because two crates independently learned them the hard way. The one
that bites hardest: **"not `Nil`" is not an admission bar.** A decoder
succeeding proves the bytes were *parseable*, never that a record *was there*
— a run of zeros decodes to a perfectly valid zero. Gate on content with
`looks_like_padding`, not on decode success. `slack_regions(total, used)`
does the used-vs-total complement so you do not re-derive that arithmetic.
Return your own scan's counters as a `RecoveryReport` from
`ForensicRows::scan_report()` rather than logging them and moving on — "how
hard did the scan look" is case-relevant, and this is the one place every
backend's counters end up shaped the same way. If a candidate has a page but
no governing slot or tag, that is `Locus::PageOffset { page, offset }`, not
`Locus::Record` with a fabricated `slot`.

### An artifact is often a file set, not a file

An ESE database is `.dat` + `.log`×N + `.chk`; a hive is the hive +
`.LOG1`/`.LOG2`; SQLite is `.db` + `-wal` + `-shm`. Reading only the primary
silently discards the most recent transactions, so which companions exist —
and which are missing — is itself evidence.

Report the group as `Mounted::FileSet(FileSet)` with a `FileSetRole` on each
member, and discover it with the `MountContext` helpers rather than by hand:

```rust
fn mount(&self, _f: Box<dyn VirtualFile>, ctx: &MountContext<'_>) -> ForensicResult<Mounted> {
    let mut set = FileSet::new(ctx.locator().clone());
    for entry in ctx.siblings()? {                    // lists the target's own directory
        let Some(name) = entry.file_name() else { continue };
        if name.ends_with(".log") {
            if let Some(loc) = ctx.sibling_locator(name) {
                set.push_mut(FileSetRole::Log, loc);  // addresses, not open handles
            }
        }
    }
    Ok(Mounted::FileSet(set))
}
```

Write only the naming rule — the format-specific part. `parent_dir()`,
`siblings()` and `sibling_locator()` all decline (`None`/empty) when the
target is not a filesystem path, because substituting an enclosing
container's directory would point discovery at the wrong evidence.

### Exporting: `ForensicData`'s `Serialize` is lossy by design

It emits only the field map. `provenance` and `anomalies` are dropped, and
therefore so is `confidence` — silently, with nothing failing at compile time
or run time. That is fine for a scratch field dump and wrong for output an
examiner keeps.

| Goal | Use |
|---|---|
| Output an examiner keeps | `ProvenanceJsonlSink` (records + `ProvenanceSideTable` sidecar) |
| Scratch field dump | `JsonlTimelineSink` (logs a one-time warning) |
| Whole-store export | `ProvenanceStore::to_side_table()` |

An id without its side table is meaningless — which is exactly why
`ProvenanceId` has no `Serialize` of its own — so `ProvenanceJsonlSink` takes
both writers and emits the table at `finalize()`.

---

## Windows Decompression

The `utils::win::decompress` module implements the [MS-XCA](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-xca/) decompression specification:

```rust
use forensic_rs::utils::win::decompress::{CompressionAlgorithm, decompress};

let mut output = Vec::new();
decompress(&compressed_data, &mut output, CompressionAlgorithm::CompressionFormatLznt1)?;
```

Supported algorithms:
| Variant | Format ID | Notes |
|---------|-----------|-------|
| `CompressionFormatNone` | 0x0000 | No-op |
| `CompressionFormatDefault` | 0x0001 | Not supported (returns error) |
| `CompressionFormatLznt1` | 0x0002 | LZNT1 |
| `CompressionFormatXpress` | 0x0003 | LZ77 |
| `CompressionFormatXpressHuff` | 0x0004 | LZ77 + Huffman |

---

## Windows Utilities

### SID Conversion (`src/utils/win/sid.rs`)

```rust
use forensic_rs::utils::win::sid::{to_string_sid, LOCAL_SYSTEM, BUILTIN_ADMINS};

let sid_str = to_string_sid(&sid_bytes)?;  // e.g. "S-1-5-18"
```

Available SID constants: `LOCAL_SYSTEM`, `BUILTIN_ADMINS`, `BUILTIN_USERS`, `BUILTIN_GUESTS`.

### Shell Folder IDs (`src/utils/win/csidl.rs`)

60+ `FOLDERID_*` constants for well-known Windows shell folder paths (Desktop, Documents, Downloads, AppData, etc.):

```rust
use forensic_rs::utils::win::csidl::FOLDER_ID_APPDATA;
```

### Registry Environment Variables (`src/traits/registry/extra/env_vars.rs`)

```rust
use forensic_rs::traits::registry::extra::get_env_vars_of_users;

let user_envs = get_env_vars_of_users(&registry)?; // registry: &dyn Registry
// Returns UsersEnvVars, keyed by user SID
```

---

## Binary Unpacking (`src/utils/unpack.rs`)

Low-level helpers for reading integers from byte slices at a given offset. Used for parsing binary forensic artifacts:

```rust
use forensic_rs::utils::unpack::{u32_at_pos, u64_at_pos};

let value = u32_at_pos(&buffer, offset)?;  // safe, returns ForensicResult
```

For structured binary parsing, prefer `FromBytes` + `ByteReader` (`src/parsing/`) over raw offset arithmetic when a format has more than a couple of fields — the cursor tracks position for you and composes across nested structs.

---

## ECS Dictionary (`src/dictionary.rs`)

String constants for [Elastic Common Schema](https://www.elastic.co/guide/en/ecs/current/index.html) field names. Use these when populating `ForensicData` to ensure consistent field naming across analyzers:

```rust
use forensic_rs::dictionary::{FIELD_EVENT_ACTION, FIELD_SOURCE_IP, FIELD_PROCESS_PID};

data.insert(Text::Borrowed(FIELD_PROCESS_PID), Field::U64(pid));
```

---

## Feature Flags

| Feature | Default | Effect |
|---------|---------|--------|
| `serde` | enabled | Derives `Serialize`/`Deserialize` on `Field`, `ForensicData`, and related types |

Disable serde in environments where serialization is not needed:

```toml
[dependencies]
forensic-rs = { version = "0.14", default-features = false }
```

---

## CI / Commit Conventions

### CI

GitHub Actions runs `cargo test --verbose` on **ubuntu-latest**, **windows-latest**, and **macos-latest** with the stable Rust toolchain on every push to `main` or `v14` and on every pull request.

### Commit Message Format

Following the project's [CONTRIBUTING.md](CONTRIBUTING.md):

1. **First line**: `<subcrate>: <short description>` (≤ 50 chars, lowercase except proper nouns/code)
   - `forensic-rs: add lznt1 decompression support`
   - `forensic-rs: deprecate bad_format_str in err`
2. **Second line**: blank
3. **Body**: wrap at 72 columns, explain *what* and *why*
4. **Footer**: `Fixes: #1234` or `Refs: #1000, #1100`

---

## Deprecation Policy

When deprecating API:
- Mark with `#[deprecated(since = "X.Y.Z", note = "use replacement() instead")]`
- Keep the deprecated function working for at least one minor release
- Document the replacement in both the deprecation attribute and the CHANGELOG
- Add a migration note in the module-level doc comment if many users are affected

---

## ForensicTimestamp

`ForensicTimestamp` (type alias `Timestamp128`, defined in `src/utils/time/timestamp128.rs`) is a validated, nanosecond-precision forensic timestamp: a 16-byte `#[repr(C, align(16))]` struct (`utc_seconds: i64`, `nanoseconds: u32`, `utc_offset_minutes: i16`, `flags: TimestampFlags`). The stored instant is always UTC — the optional offset only records source display context and never affects chronological comparison. `TimestampFlags` packs a `TimestampPrecision` (`Unknown`/`Days`/`Seconds`/`Milliseconds`/`Microseconds`/`HundredNanoseconds`/`Nanoseconds`) and a `TimestampSource` (`Unknown`/`Unix`/`WindowsFiletime`/`WebKit`/`OleAutomation`/`HfsPlus`/`Cocoa`/`Calendar`/`SystemTime`/`ParsedText`/`Derived`), plus marker bits (`APPROXIMATE`, `NORMALIZED`) — so every timestamp carries how precise it is and where it came from, not just an instant.

```rust
use forensic_rs::prelude::*;

// Infallible constructors for common forensic timestamp formats
let ts = ForensicTimestamp::from_unix_secs(1706969423);
let ts = ForensicTimestamp::from_unix_millis(1706969423596);
let ts = ForensicTimestamp::from_unix_micros(1706969423596123);
let ts = ForensicTimestamp::from_win_filetime(133514430235959706); // Windows FILETIME
let ts = ForensicTimestamp::from_webkit(13351443023595970);       // Chrome/WebKit
let ts = ForensicTimestamp::from_hfs_plus(3_789_814_223);         // macOS HFS+

// Fallible constructors return ForensicResult<Self> — the input can be out of range
let ts = ForensicTimestamp::try_from_unix_nanos(1_706_969_423_596_123_000)?;
let ts = ForensicTimestamp::try_from_ole_date(25569.0)?;                        // OLE Automation
let ts = ForensicTimestamp::try_from_cocoa(728_662_223.0)?;                     // macOS/iOS Cocoa
let ts = ForensicTimestamp::with_ymd_and_hms(2024, 2, 3, 14, 10, 23, 596_000)?; // -> ForensicResult<Self>

// Accessors
ts.year(); ts.month(); ts.day(); ts.hour(); ts.minute(); ts.second();
ts.milliseconds(); ts.microseconds(); ts.utc_offset_minutes(); ts.flags();

// Output conversions
ts.to_unix_secs(); ts.to_unix_millis(); ts.to_unix_micros();
ts.to_win_filetime()?; // -> ForensicResult<u64>; fails if the instant predates the FILETIME epoch

// Fixed-width (de)serialization for on-disk/wire formats
let bytes: [u8; 16] = ts.to_le_bytes();
let ts2 = ForensicTimestamp::from_le_bytes(bytes)?;
```

`ForensicTimestamp` implements `Display` (`"{utc_seconds}.{nanoseconds:09} UTC"`), `Ord`/`PartialOrd` (instant-only comparison — offset and flags are ignored), `Add<Duration>`/`Sub<Duration>` (saturating), and serde `Serialize`/`Deserialize` (feature-gated). Prefer the `try_*` constructors at call sites that must reject out-of-range input rather than silently clamp or panic.

---

## RegKey

`RegKey` is a lifetime-tied RAII guard returned by `RegistryExt::key()`/`RegKey::open()`. It closes the underlying key automatically when it goes out of scope, and the borrow checker enforces that it cannot outlive the `Registry` it was opened from or be mixed up with a key opened from a different reader:

```rust
use forensic_rs::prelude::*;

let key = reader.key(&format!(r"HKU\{}\Volatile Environment", user_sid))?;
let value: String = key.value("ProfileImagePath")?.try_into()?;
// key is closed when it drops; call `key.close()` for an explicit early close
```

Unlike the core `Registry` trait (`Send + Sync`), `RegKey` itself is `!Send`/`!Sync` — it mirrors a thread-confined live handle even though the reader it borrows from is shareable.

---

## Recursive Traversal Helpers

### FileSystemExt::walk (FileSystem)

```rust
let vfs = StdVirtualFS::new();
for entry in vfs.walk(FPath::new("/var/log"), &WalkOptions::default()) {
    let entry = entry?;
    println!("{}: {:?}", entry.path, entry.file_type);
}
```

### Iterating registry keys (Registry)

There is no recursive registry walk built into the core API; `RegKey::keys()` lists one level of child key names, `RegistryExt::for_each_user_hive()` expands a callback over every user SID under `HKEY_USERS`, and `RegistryExt::expand_key_pattern()` expands a glob-style key path (`HKU\*\Software\...\Run`, `...\Extensions\**5`) into the keys that exist:

```rust
let key = reader.key(r"HKLM\SOFTWARE\Microsoft")?;
for entry in key.keys()? {
    println!("Key: {}", entry.name);
}
```

---

## ForensicData Container Methods

`ForensicData` provides the following methods for working with fields:

| Method | Description |
|--------|-------------|
| `insert(name, field)` | Add/overwrite a field |
| `add_field(name, field)` | Add a `&'static str` keyed field |
| `field(name)` | Get field reference by name |
| `field_mut(name)` | Get mutable field reference |
| `has_field(name)` | Check if field exists (legacy) |
| `contains_key(name)` | Check if field exists |
| `remove(name)` | Remove a field, returning its value |
| `get_i64(name)` | Get field as i64 with lazy coercion |
| `get_f64(name)` | Get field as f64 with lazy coercion |
| `get_u64(name)` | Get field as u64 with lazy coercion |
| `get_ip(name)` | Get field as Ip with lazy coercion |
| `get_str(name)` | Get field as &str with lazy coercion |
| `get_array(name)` | Get field as &Vec\<Text\> with lazy coercion |
| `get_date(name)` | Get field as &ForensicTimestamp (Date fields only) |
| `field_as_u64/i64/f64/str/ip/date(name)` | Read-only typed accessors (no coercion of the stored value) |
| `field_as_bool(name)` | Only a `Field::Bool` (a `U64(1)` is not `true`) |
| `field_as_bytes(name)` | Only a `Field::Bytes` |
| `fields_only()` | Serializable field map **without** provenance/anomalies (`ForensicData` itself has no `Serialize`) |
| `extend_from(other)` | Merge fields from another ForensicData |
| `len()` | Number of fields |
| `is_empty()` | Whether container has no fields |
| `iter()` / `fields()` | Iterate over (name, field) pairs |

---

## Activity Model

`ForensicActivity` represents user activity on a device:

```rust
pub struct ForensicActivity {
    pub timestamp: ForensicTimestamp,
    pub user: String,
    pub session_id: SessionId,
    pub activity: ActivityType,
    pub extras: BTreeMap<Text, Text>,  // extensible metadata
}
```

`ProgramExecution` includes:
- `executable: String`
- `arguments: Option<String>`
- `working_directory: Option<String>`
- `run_count: Option<u32>`

`FileSystemActivity` variants: `Open`, `Delete`, `Move`, `Create`, `Rename`, `Read`, `Write`, `Unknown`.

---

## v0.14.0 Breaking Changes

These changes affect downstream code:

1. **Parser factories replace parsers**: `ArtifactParser` (`&mut self`, one `parse<'a>(&'a mut self, sources: &'a mut TriageSources)` tying the parser's lifetime to `TriageSources`') is removed entirely. `ArtifactParserFactory` (`&self`, `Send + Sync`, one `open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun>`) replaces it: `ParserRun::Pull(ArtifactStream)` for the common owned-iterator case, `ParserRun::Push(PushDriver)` for a reader that returns borrowed cursors (registry key, db row cursor, event-log iterator) and must drive its own loop instead of handing back a self-referential stream. `name()`/`description()`/`version()`/`supported_artifacts()` fold into one `ParserDescriptor`; a caller-injected `SourceHandle`/`Acquisition` is replaced by `ParseContext::register_source()`/`acquisition()`, called from inside `open()` against the pipeline's own `ProvenanceStore`. Every builder (`TriagePipelineBuilder::parser`, `StandardParallelTaskBuilder::parser`, `AnalysisModuleBuilder::parser`, `ParallelPipelineBuilder::parser`) now takes `Arc<dyn ArtifactParserFactory>` instead of `Box<dyn ArtifactParser>`. `IntoTimeline` and `IntoActivity` still wrap items in `ForensicResult`.
2. **Field TryInto errors**: `TryInto` impls on `&Field` now return `ForensicError` instead of `&'static str`.
3. **VMetadata timestamps**: `created`/`accessed`/`modified` changed from `Option<usize>` to `Option<ForensicTimestamp>`. Accessor methods return `ForensicTimestamp` instead of `usize`.
4. **`Mounted`/`MountKind` are `#[non_exhaustive]`**: both gained a `FileSet` variant, and both are now `#[non_exhaustive]` so future mount kinds are not semver-breaking. Any exhaustive `match` on either outside this crate needs a wildcard arm.
5. **`MemorySpillStore::default()` changed value**: it was a derived `Default` over a lone byte budget, so `limit` was `0` and the store silently refused every non-empty stream. It now returns `Limits::default().materialize_in_memory_limit` (32 MiB). Compilation is unaffected; a caller that genuinely wanted a refusing store must now say `MemorySpillStore::new(0)`.
6. **New defaulted trait methods**: `ForensicDb::as_recovery()` and `ForensicRows::allocated()`/`recovery()`/`locus()`. All have defaults, so existing backends keep compiling — but a *wrapper* that delegates to an inner `ForensicRows` must forward the three row methods (and `scan_report()`/`incomplete_scan()`) explicitly, or it will silently relabel a recovered row as allocated (this is why `AuthorizedForensicRows` forwards them).
7. **`Field::Bool`/`Field::Bytes`**: `From<bool>` now yields `Bool`, and `field_as_u64`/`TryInto<u64>` do not read it; code that tested `== Some(1)` must use `field_as_bool`. Raw bytes go in `Bytes`, not hex text.
8. **`ForensicData` has no `Serialize`/`Deserialize`**: serialize `data.fields_only()` when dropping provenance is acceptable, or use `ProvenanceJsonlSink`.
9. **`Artifact` is an open name**: `Artifact::Windows(x)` → `Artifact::from(x)`; `Artifact::Unknown` → `Artifact::UNKNOWN`; a pattern match becomes `==`/`is_under()`/`platform()`. A crate names its own with `Artifact::from_static`.
10. **Registry strings are `RegString`**: names (`KeyEntry.name`, value names) and `RegValue::{SZ, ExpandSZ, Link, MultiSZ}` keep their stored bytes. `.as_str()`/`TryFrom<RegValue> for String` are unchanged; build values with `RegValue::new_sz`. The lazy iterators yield `ForensicResult` items; reopen listed entries with `RegKey::open_entry`/`value_of`. `KeyEntry` is `#[non_exhaustive]` (`KeyEntry::new`).
11. **Logging and context**: the channel logger, `initialize_logger`, `testing_logger_dummy` and the thread-local `context()`/`initialize_context` are gone; see `logging` and `context.rs` above.
12. **One provider model**: `ForensicProvider`/`BridgeValue` are gone; implement `capabilities::ResourceProvider`, attach hooks with `HookedProvider`. `CancellationToken` is `core::cancel::CancellationToken`.
13. **Every parser declares its fields**: `ParserDescriptor::with_fields(FIELDS)`; frnsc-pipeline's readiness bench fails one that doesn't.
14. **`RegistryError::{KeyNotFound, ValueNotFound}.key` is `Option<PredefinedHive>`**; the constructors take `impl Into<Option<PredefinedHive>>`.
15. **Every component has a version**: `Analyzer`, `Enricher`, `TriageSink` and `FormatFactory` need `fn version(&self) -> &str { env!("CARGO_PKG_VERSION") }`; `ToolDescriptor` needs `version`; a custom `ParallelPipelineTask` needs `components()`. `TriagePipeline::components()`/`MountResolver::components()` list them for a run manifest (`component.rs`, ADR-0004).
16. **`StdVirtualFS::read_dir` is sorted by path**: a caller that relied on host order gets a stable one; every `FileSystem::read_dir` should return a stable, evidence-only order (ADR-0005).
17. **Provenance mints are interned**: `SourceHandle::mint` returns the same id for the same (source, acquisition, recovery). Don't use a `ProvenanceId` to tell records apart; `record_count()` counts distinct provenance (ADR-0008).
18. **Run errors are an `ErrorLog`**: `result.errors` keeps the first `MAX_KEPT_ERRORS` plus counts by kind (`total()`, `by_kind()`, `iter()` over the kept ones); every error is still a `Finding`. A custom `ParallelPipelineTask` matching `PipelineEvent` needs a wildcard arm.

