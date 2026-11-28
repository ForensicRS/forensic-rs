//! The interning arena and mutation API for provenance: [`ProvenanceStore`]
//! and [`SourceHandle`].

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard};

use super::anomalies::Anomalies;
use super::backend::{MemoryProvenanceBackend, ProvenanceBackend, StoredDerivation, StoredRecord};
use super::confidence::{Confidence, fold_chain_confidence};
use super::ids::{ProvenanceId, SourceId};
use super::model::{
    Acquisition, DerivedFrom, MergeReason, Provenance, ProvenanceSnapshot, Recovery, SourceKey,
};

#[derive(Debug)]
pub(super) struct ProvenanceStoreInner {
    // Sources and records, addressed by raw id in append order: what makes
    // side-table serialization deterministic. In memory or on disk, per the
    // backend (ADR-0008).
    backend: Box<dyn ProvenanceBackend>,
    // Dedup lookups only — never walked for serialization. Neither holds a
    // second copy of a `SourceKey` (ADR-0008): `source_index` maps a key's
    // fingerprint to the first source with it, confirmed against the backend;
    // the rare second key with the same fingerprint goes in
    // `source_collisions`.
    source_index: HashMap<u64, SourceId>,
    source_collisions: HashMap<SourceKey, SourceId>,
    // A plain mint of the same (source, acquisition, recovery) reuses one
    // record: records grow per source, not per record minted.
    mint_index: HashMap<(SourceId, Acquisition, Recovery), ProvenanceId>,
}

impl Default for ProvenanceStoreInner {
    fn default() -> Self {
        Self::with_backend(Box::new(MemoryProvenanceBackend::new()))
    }
}

fn fingerprint(key: &SourceKey) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}

fn to_stored(record: &Provenance) -> StoredRecord {
    StoredRecord {
        source: record.source.raw(),
        acquisition: record.acquisition,
        recovery: record.recovery,
        derived_from: match &record.derived_from {
            DerivedFrom::None => StoredDerivation::None,
            DerivedFrom::Single(parent) => StoredDerivation::Single(parent.raw()),
            DerivedFrom::Merged(parents, reason) => {
                StoredDerivation::Merged(parents.iter().map(|p| p.raw()).collect(), *reason)
            }
        },
    }
}

fn from_stored(record: StoredRecord) -> Provenance {
    Provenance {
        source: SourceId::from_raw(record.source),
        acquisition: record.acquisition,
        recovery: record.recovery,
        derived_from: match record.derived_from {
            StoredDerivation::None => DerivedFrom::None,
            StoredDerivation::Single(parent) => DerivedFrom::Single(ProvenanceId::from_raw(parent)),
            StoredDerivation::Merged(parents, reason) => DerivedFrom::Merged(
                parents.into_iter().map(ProvenanceId::from_raw).collect(),
                reason,
            ),
        },
    }
}

impl ProvenanceStoreInner {
    /// A store over `backend`. A backend that already holds entries (reopened) gets its dedup
    /// lookups rebuilt, so interning continues where it left off.
    fn with_backend(backend: Box<dyn ProvenanceBackend>) -> Self {
        let mut inner = Self {
            backend,
            source_index: HashMap::new(),
            source_collisions: HashMap::new(),
            mint_index: HashMap::new(),
        };
        if inner.backend.source_count() > 0 || inner.backend.record_count() > 0 {
            inner.rebuild_indexes();
        }
        inner
    }

    pub(super) fn source(&self, id: SourceId) -> Option<SourceKey> {
        self.backend.source(id.raw())
    }

    pub(super) fn record(&self, id: ProvenanceId) -> Option<Provenance> {
        self.backend.record(id.raw()).map(from_stored)
    }

    pub(super) fn source_count(&self) -> u32 {
        self.backend.source_count()
    }

    pub(super) fn record_count(&self) -> u32 {
        self.backend.record_count()
    }

    pub(super) fn health(&self) -> crate::err::ForensicResult<()> {
        self.backend.health()
    }

    pub(super) fn push(&mut self, record: &Provenance) -> ProvenanceId {
        ProvenanceId::from_raw(self.backend.append_record(to_stored(record)))
    }

    fn find_source(&self, key: &SourceKey) -> Option<SourceId> {
        let id = *self.source_index.get(&fingerprint(key))?;
        if self.backend.source(id.raw()).as_ref() == Some(key) {
            return Some(id);
        }
        self.source_collisions.get(key).copied()
    }

    pub(super) fn intern_source(&mut self, key: SourceKey) -> SourceId {
        if let Some(id) = self.find_source(&key) {
            return id;
        }
        let fp = fingerprint(&key);
        let collision = self.source_index.contains_key(&fp);
        let id = SourceId::from_raw(self.backend.append_source(key.clone()));
        if collision {
            self.source_collisions.insert(key, id);
        } else {
            self.source_index.insert(fp, id);
        }
        id
    }

    /// Appends sources and records loaded wholesale (a deserialized side
    /// table), keeping their indices, then rebuilds the dedup lookups.
    #[cfg(feature = "serde")]
    pub(super) fn load(&mut self, sources: Vec<SourceKey>, records: Vec<Provenance>) {
        for key in sources {
            self.backend.append_source(key);
        }
        for record in &records {
            self.backend.append_record(to_stored(record));
        }
        self.rebuild_indexes();
    }

    /// Rebuilds the dedup lookups from the backend.
    fn rebuild_indexes(&mut self) {
        self.source_index.clear();
        self.source_collisions.clear();
        self.mint_index.clear();
        for raw in 0..self.backend.source_count() {
            let Some(key) = self.backend.source(raw) else {
                continue;
            };
            let id = SourceId::from_raw(raw);
            match self.source_index.entry(fingerprint(&key)) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(id);
                }
                std::collections::hash_map::Entry::Occupied(_) => {
                    self.source_collisions.entry(key).or_insert(id);
                }
            }
        }
        for raw in 0..self.backend.record_count() {
            if let Some(record) = self.backend.record(raw)
                && record.derived_from == StoredDerivation::None
            {
                self.mint_index
                    .entry((
                        SourceId::from_raw(record.source),
                        record.acquisition,
                        record.recovery,
                    ))
                    .or_insert(ProvenanceId::from_raw(raw));
            }
        }
    }
}

/// The shared, interned store of every [`Provenance`](super::Provenance)
/// record and [`SourceKey`] registered during a run.
///
/// Cheap to [`Clone`] (an `Arc` handle) and `Send + Sync`, so a
/// [`SourceHandle`] minted from it can be captured into a `Box<dyn
/// ArtifactParser + Send + 'static>` closure for the parallel pipeline
/// without any extra plumbing. Owned by [`crate::pipeline::context::TriageContext`]
/// — never a global.
#[derive(Debug, Clone)]
pub struct ProvenanceStore(Arc<Mutex<ProvenanceStoreInner>>);

impl Default for ProvenanceStore {
    fn default() -> Self {
        Self::new()
    }
}

impl ProvenanceStore {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(ProvenanceStoreInner::default())))
    }

    /// A store that keeps its sources and records in `backend` (e.g. a file-backed one, so a
    /// run's provenance does not stay resident; ADR-0008). A backend that already holds
    /// entries continues interning from them.
    pub fn with_backend(backend: Box<dyn ProvenanceBackend>) -> Self {
        Self(Arc::new(Mutex::new(ProvenanceStoreInner::with_backend(
            backend,
        ))))
    }

    /// The first storage error the backend hit, if any. Check it before trusting a finished
    /// run's provenance; an in-memory store never fails.
    pub fn health(&self) -> crate::err::ForensicResult<()> {
        self.lock().health()
    }

    /// Locks the inner arena. `pub(super)` (rather than private) so sibling
    /// modules under `crate::provenance` — namely `serde_support`, for
    /// exporting/importing the whole arena — can implement additional
    /// methods on `ProvenanceStore` without this module exposing anything
    /// outside `crate::provenance`.
    pub(super) fn lock(&self) -> MutexGuard<'_, ProvenanceStoreInner> {
        // Recover from poisoning rather than propagating a panic: a prior
        // panic elsewhere while holding the lock shouldn't take down every
        // subsequent provenance lookup with it.
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Interns `key`, returning a [`SourceHandle`] for it. Registering an
    /// equal `SourceKey` again returns a handle to the same [`SourceId`] —
    /// this is what makes a streaming parse of a single source mint any
    /// number of records against exactly one source entry (see the
    /// `interns_one_million_records_from_a_single_source` test below).
    pub fn register_source(&self, key: SourceKey) -> SourceHandle {
        let id = self.lock().intern_source(key);
        SourceHandle {
            id,
            store: self.clone(),
        }
    }

    /// Derives a new record from a single `parent`, inheriting its source and
    /// acquisition but recording a (possibly different) [`Recovery`].
    ///
    /// # Panics
    /// Panics if `parent` was not returned by this same store.
    pub fn derive(&self, parent: ProvenanceId, recovery: Recovery) -> ProvenanceId {
        let mut inner = self.lock();
        let parent_record = inner
            .record(parent)
            .expect("derive: parent was not returned by this store");
        inner.push(&Provenance {
            source: parent_record.source,
            acquisition: parent_record.acquisition,
            recovery,
            derived_from: DerivedFrom::Single(parent),
        })
    }

    /// Merges several parents into one record. All of `parents` are retained
    /// in the resulting record's [`DerivedFrom::Merged`] — a merge never
    /// silently keeps only one side.
    ///
    /// The merged record's own `(Acquisition, Recovery)` is fixed to the most
    /// trustworthy pair (`ImageRead`/`Allocated`) — the merge event itself
    /// never constrains confidence beyond what it actually knows; any real
    /// degradation comes from folding into the retained parents themselves,
    /// each independently.
    ///
    /// # Panics
    /// Panics if `parents` is empty, or if any id was not returned by this
    /// same store.
    pub fn merge(&self, parents: &[ProvenanceId], reason: MergeReason) -> ProvenanceId {
        assert!(!parents.is_empty(), "merge requires at least one parent");
        let mut inner = self.lock();
        // Check every parent up front so a bad id panics here, not
        // confusingly deep inside a later confidence fold.
        let mut source = None;
        for parent in parents {
            let record = inner
                .record(*parent)
                .expect("merge: parent was not returned by this store");
            source.get_or_insert(record.source);
        }
        let source = source.expect("merge requires at least one parent");
        inner.push(&Provenance {
            source,
            acquisition: Acquisition::ImageRead,
            recovery: Recovery::Allocated,
            derived_from: DerivedFrom::Merged(parents.to_vec().into_boxed_slice(), reason),
        })
    }

    /// Computes the [`Confidence`] of `id`, folding over its entire
    /// `derived_from` chain (weakest link wins) and then capping it by
    /// `anomalies`' own ceiling — anomalies can only lower confidence, never
    /// raise it. Cycle- and dangling-reference-safe: see
    /// `fold_chain_confidence`.
    pub fn confidence(&self, id: ProvenanceId, anomalies: &Anomalies) -> Confidence {
        let chain = fold_chain_confidence(id, |lookup_id| {
            let inner = self.lock();
            inner
                .record(lookup_id)
                .map(|record| (record.acquisition, record.recovery, record.derived_from))
        });
        chain.min(anomalies.confidence_ceiling())
    }

    /// A read-only, resolved snapshot of one record, for introspection and
    /// serialization. Returns `None` if `id` doesn't (or no longer) resolves
    /// — e.g. a dangling reference from a malformed deserialized store.
    pub fn get(&self, id: ProvenanceId) -> Option<ProvenanceSnapshot> {
        let inner = self.lock();
        let record = inner.record(id)?;
        let source = inner.source(record.source)?;
        Some(ProvenanceSnapshot {
            source,
            acquisition: record.acquisition,
            recovery: record.recovery,
            derived_from: record.derived_from.clone(),
        })
    }

    /// Number of distinct interned sources. Exposed for the interning
    /// guarantee's test (and general introspection) — not gated behind
    /// `serde`, unlike the side-table export.
    pub fn source_count(&self) -> usize {
        self.lock().source_count() as usize
    }

    /// Number of provenance records minted/derived/merged so far.
    pub fn record_count(&self) -> usize {
        self.lock().record_count() as usize
    }

    /// Every [`ProvenanceId`] currently resolvable in this store, in minting
    /// order. Used to walk an entire store after deserializing it (e.g. the
    /// `store_deserialize` fuzz target), not needed for normal pipeline use.
    pub fn provenance_ids(&self) -> Vec<ProvenanceId> {
        (0..self.record_count() as u32)
            .map(ProvenanceId::from_raw)
            .collect()
    }
}

/// A handle to one interned [`SourceId`], obtained via
/// [`ProvenanceStore::register_source`].
///
/// The only place in the entire crate (or any downstream crate) that can
/// produce a brand-new, non-derived [`ProvenanceId`] is [`SourceHandle::mint`].
#[derive(Clone)]
pub struct SourceHandle {
    id: SourceId,
    store: ProvenanceStore,
}

impl SourceHandle {
    /// The [`ProvenanceId`] for a record read from this handle's source with
    /// `acquisition` and `recovery`. Call once per record a parser produces.
    ///
    /// Interned: every record with the same source, acquisition and recovery
    /// shares one id, so the store grows per source, not per record
    /// (ADR-0008). A record's provenance says where it came from and how it
    /// was read, which those three fully determine; what tells two records
    /// apart is their fields (and, for a timeline, their `Locus`).
    pub fn mint(&self, acquisition: Acquisition, recovery: Recovery) -> ProvenanceId {
        let mut inner = self.store.lock();
        let key = (self.id, acquisition, recovery);
        if let Some(&id) = inner.mint_index.get(&key) {
            return id;
        }
        let id = inner.push(&Provenance {
            source: self.id,
            acquisition,
            recovery,
            derived_from: DerivedFrom::None,
        });
        inner.mint_index.insert(key, id);
        id
    }

    /// The store this handle mints against — clone it to keep deriving/
    /// merging after the handle itself goes out of scope.
    pub fn store(&self) -> &ProvenanceStore {
        &self.store
    }

    pub fn source_id(&self) -> SourceId {
        self.id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interns_one_million_records_from_a_single_source() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Path("C:\\$MFT".to_string()));
        for _ in 0..1_000_000 {
            let _ = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        }
        assert_eq!(store.source_count(), 1);
        // Same source, acquisition and recovery: one interned record, not a million.
        assert_eq!(store.record_count(), 1);
    }

    #[test]
    fn a_mint_with_other_recovery_or_acquisition_is_its_own_record() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Path(r"C:\$MFT".to_string()));
        let allocated = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let carved = source.mint(Acquisition::ImageRead, Recovery::Carved);
        let vss = source.mint(Acquisition::VssSnapshot { id: 1 }, Recovery::Allocated);
        assert_ne!(allocated, carved);
        assert_ne!(allocated, vss);
        assert_eq!(
            source.mint(Acquisition::ImageRead, Recovery::Carved),
            carved
        );
        // A derivation is never interned into a plain mint.
        let derived = store.derive(allocated, Recovery::Allocated);
        assert_ne!(derived, allocated);
        assert_eq!(store.record_count(), 4);
    }

    #[test]
    fn source_keys_are_interned_without_a_second_copy() {
        let store = ProvenanceStore::new();
        let a = store
            .register_source(SourceKey::Path("a".into()))
            .source_id();
        let b = store
            .register_source(SourceKey::Path("b".into()))
            .source_id();
        assert_ne!(a, b);
        assert_eq!(
            store
                .register_source(SourceKey::Path("a".into()))
                .source_id(),
            a
        );
        let inner = store.lock();
        assert_eq!(inner.source_count(), 2);
        assert!(inner.source_collisions.is_empty());
    }

    #[test]
    fn a_store_over_a_filled_backend_keeps_interning() {
        let mut backend = MemoryProvenanceBackend::new();
        let a = backend.append_source(SourceKey::Path("a".into()));
        backend.append_record(StoredRecord {
            source: a,
            acquisition: Acquisition::ImageRead,
            recovery: Recovery::Allocated,
            derived_from: StoredDerivation::None,
        });
        let store = ProvenanceStore::with_backend(Box::new(backend));
        let handle = store.register_source(SourceKey::Path("a".into()));
        assert_eq!(handle.source_id(), SourceId::from_raw(a));
        assert_eq!(
            handle.mint(Acquisition::ImageRead, Recovery::Allocated),
            ProvenanceId::from_raw(0)
        );
        assert_eq!((store.source_count(), store.record_count()), (1, 1));
        assert!(store.health().is_ok());
    }

    #[test]
    fn a_fingerprint_collision_still_interns_both_keys() {
        // Force a collision by planting the second key's fingerprint on the first id.
        let store = ProvenanceStore::new();
        let a = store
            .register_source(SourceKey::Path("a".into()))
            .source_id();
        {
            let mut inner = store.lock();
            let fp = fingerprint(&SourceKey::Path("b".into()));
            inner.source_index.insert(fp, a);
        }
        let b = store
            .register_source(SourceKey::Path("b".into()))
            .source_id();
        assert_ne!(a, b);
        assert_eq!(
            store
                .register_source(SourceKey::Path("b".into()))
                .source_id(),
            b
        );
        assert_eq!(
            store
                .register_source(SourceKey::Path("a".into()))
                .source_id(),
            a
        );
        assert_eq!(store.source_count(), 2);
    }

    #[test]
    fn registering_an_equal_key_twice_reuses_the_source_id() {
        let store = ProvenanceStore::new();
        let a = store.register_source(SourceKey::Path("C:\\$MFT".to_string()));
        let b = store.register_source(SourceKey::Path("C:\\$MFT".to_string()));
        assert_eq!(a.source_id(), b.source_id());
        assert_eq!(store.source_count(), 1);
    }

    #[test]
    fn distinct_keys_get_distinct_source_ids() {
        let store = ProvenanceStore::new();
        let a = store.register_source(SourceKey::Path("C:\\$MFT".to_string()));
        let b = store.register_source(SourceKey::Path("C:\\$LogFile".to_string()));
        assert_ne!(a.source_id(), b.source_id());
        assert_eq!(store.source_count(), 2);
    }

    #[test]
    fn derive_inherits_source_and_acquisition_from_parent() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Synthetic("test".to_string()));
        let parent = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let child = store.derive(parent, Recovery::Slack);

        let snapshot = store.get(child).unwrap();
        assert_eq!(snapshot.acquisition, Acquisition::ImageRead);
        assert_eq!(snapshot.recovery, Recovery::Slack);
        assert!(matches!(snapshot.derived_from, DerivedFrom::Single(p) if p == parent));
    }

    #[test]
    fn merge_retains_every_parent() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Synthetic("test".to_string()));
        let a = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let b = source.mint(Acquisition::LiveApi, Recovery::Carved);
        let merged = store.merge(&[a, b], MergeReason::Reconciliation);

        let snapshot = store.get(merged).unwrap();
        match snapshot.derived_from {
            DerivedFrom::Merged(parents, reason) => {
                assert_eq!(&*parents, &[a, b]);
                assert_eq!(reason, MergeReason::Reconciliation);
            }
            other => panic!("expected Merged, got {other:?}"),
        }
    }

    #[test]
    fn weakest_link_chain_confidence_is_medium() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Synthetic("test".to_string()));
        let allocated = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let weaker = store.derive(allocated, Recovery::Slack);
        let confidence = store.confidence(weaker, &Anomalies::default());
        assert_eq!(confidence, Confidence::Low);
    }

    #[test]
    fn confidence_of_hand_built_cycle_terminates_as_unknown() {
        // The public API can't create a cycle; hand-build one by pushing
        // directly into the inner arena via a store constructed just for
        // this test, exercising the same guard the deserialization path
        // needs against a malformed/adversarial store.
        let store = ProvenanceStore::new();
        {
            let mut inner = store.lock();
            let source_id = SourceId::from_raw(0);
            inner.intern_source(SourceKey::Synthetic("cycle".to_string()));
            inner.push(&Provenance {
                source: source_id,
                acquisition: Acquisition::ImageRead,
                recovery: Recovery::Allocated,
                derived_from: DerivedFrom::Single(ProvenanceId::from_raw(1)),
            });
            inner.push(&Provenance {
                source: source_id,
                acquisition: Acquisition::ImageRead,
                recovery: Recovery::Allocated,
                derived_from: DerivedFrom::Single(ProvenanceId::from_raw(0)),
            });
        }
        let confidence = store.confidence(ProvenanceId::from_raw(0), &Anomalies::default());
        assert_eq!(confidence, Confidence::Unknown);
    }

    #[test]
    fn confidence_of_dangling_id_is_unknown_not_a_panic() {
        let store = ProvenanceStore::new();
        let confidence = store.confidence(ProvenanceId::from_raw(0), &Anomalies::default());
        assert_eq!(confidence, Confidence::Unknown);
    }

    #[test]
    fn get_of_unknown_id_is_none() {
        let store = ProvenanceStore::new();
        assert!(store.get(ProvenanceId::from_raw(0)).is_none());
    }
}
