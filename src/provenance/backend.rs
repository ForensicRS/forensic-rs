//! Where a [`ProvenanceStore`](super::ProvenanceStore) keeps its records and sources.
//!
//! A run interns one source per file it reads and one record per distinct provenance, so a
//! large case holds millions of them. [`ProvenanceBackend`] is the storage seam (ADR-0008):
//! [`MemoryProvenanceBackend`] keeps them in vectors, the default for tests and small runs; a
//! file-backed implementation (downstream, ADR-0002) keeps them on disk behind a bounded
//! cache, and better ones can follow behind the same trait.
//!
//! A backend is plain append-only storage addressed by dense indices. It never mints: the
//! store decides what is interned and builds every `derived_from` chain, so a backend cannot
//! forge provenance. Indices are 0-based and dense, in append order, which is the order a side
//! table is written in.

use std::fmt::Debug;

use super::model::{Acquisition, MergeReason, Recovery, SourceKey};
use crate::err::ForensicResult;

/// What a stored record derives from, by raw record index.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredDerivation {
    None,
    Single(u32),
    Merged(Vec<u32>, MergeReason),
}

/// One provenance record as a backend stores it: its source by raw source index, how it was
/// acquired and recovered, and what it derives from. Serializable (with the `serde` feature)
/// so a file-backed backend can store it in a form that survives new enum variants.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredRecord {
    pub source: u32,
    pub acquisition: Acquisition,
    pub recovery: Recovery,
    pub derived_from: StoredDerivation,
}

/// Append-only storage for a [`ProvenanceStore`](super::ProvenanceStore)'s sources and
/// records.
///
/// Appends return the new entry's index, which must equal the count before the append. Reads
/// return `None` for an index never appended, or one a failing backend cannot read back;
/// a failure is reported by [`health`](Self::health), which the store's users check before
/// trusting a finished run (e.g. when writing the side table).
pub trait ProvenanceBackend: Send + Debug {
    fn append_source(&mut self, key: SourceKey) -> u32;
    fn source(&self, index: u32) -> Option<SourceKey>;
    fn source_count(&self) -> u32;
    fn append_record(&mut self, record: StoredRecord) -> u32;
    fn record(&self, index: u32) -> Option<StoredRecord>;
    fn record_count(&self) -> u32;
    /// The first storage error this backend hit, if any. An in-memory backend never fails.
    fn health(&self) -> ForensicResult<()> {
        Ok(())
    }
}

/// Sources and records in vectors: everything resident. The default backend.
#[derive(Debug, Default)]
pub struct MemoryProvenanceBackend {
    sources: Vec<SourceKey>,
    records: Vec<StoredRecord>,
}

impl MemoryProvenanceBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ProvenanceBackend for MemoryProvenanceBackend {
    fn append_source(&mut self, key: SourceKey) -> u32 {
        self.sources.push(key);
        (self.sources.len() - 1) as u32
    }

    fn source(&self, index: u32) -> Option<SourceKey> {
        self.sources.get(index as usize).cloned()
    }

    fn source_count(&self) -> u32 {
        self.sources.len() as u32
    }

    fn append_record(&mut self, record: StoredRecord) -> u32 {
        self.records.push(record);
        (self.records.len() - 1) as u32
    }

    fn record(&self, index: u32) -> Option<StoredRecord> {
        self.records.get(index as usize).cloned()
    }

    fn record_count(&self) -> u32 {
        self.records.len() as u32
    }
}
