//! Public, always-compiled test-double implementations of this crate's core
//! traits, for downstream crates writing tests against `forensic-rs` without
//! hitting real backends (disk, a live registry, a live event log, a real
//! database).
//!
//! Reachable at `forensic_rs::utils::testing::*` or, more discoverably, via
//! `forensic_rs::prelude::testing::*`.

pub mod conformance;
mod db;
mod events;
mod factories;
mod hooks;
pub mod logging;
mod memory;
mod parser;
mod registry;
pub mod registry_walk;
pub mod schema;
mod vfs;

pub use db::{InMemoryForensicDb, InMemoryTable};
pub use events::{TestingEventLogReader, basic_event_log};
pub use factories::TestingFormatFactory;
pub use hooks::TestingProviderHook;
pub use logging::{CapturedLog, LogCapture, capture_logs, init_testing_logger};
pub use memory::{
    InMemoryPagingFile, InMemoryPhysicalMemory, TestingAddressSpace, TestingMemoryImage,
};
pub use parser::{CollectingOutput, TestParserFactory, TestParserFactoryBuilder, collect_run};
pub use registry::{MountedCell, TestingRegistry};
pub use registry_walk::{assert_registry_walk, registry_walk};
pub use schema::{assert_records_conform, draft_field_specs};
pub use vfs::{InMemoryVirtualFile, InMemoryVirtualFileSystem};

use crate::provenance::{Acquisition, ProvenanceId, Recovery, SourceKey};

/// A real, legitimately-minted [`ProvenanceId`] from a throwaway store, for
/// tests that need one but aren't testing provenance itself.
///
/// This is not a forgery bypass: it calls the same public
/// `register_source`/`mint` API any real caller would use, on a fresh
/// throwaway store — it isn't re-exported into the prelude and adds no new
/// path to the mint API surface.
pub fn test_provenance_id() -> ProvenanceId {
    crate::provenance::ProvenanceStore::new()
        .register_source(SourceKey::Synthetic("test".to_string()))
        .mint(Acquisition::LiveApi, Recovery::Allocated)
}
