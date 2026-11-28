//! Provenance-aware serialization.
//!
//! Bare [`ProvenanceId`]s are meaningless without the store that resolves
//! them (see `ids.rs` — they deliberately have no `Serialize` impl at all).
//! Exactly two boundary modes exist instead, and both take the store as a
//! mandatory argument, so there is no accidental lossy path:
//!
//! - [`expand`] — inlines the full, human-readable provenance chain for one
//!   id, for reports.
//! - [`ProvenanceStore::to_side_table`]/[`ProvenanceStore::from_side_table`] —
//!   a normalized side table alongside the artifact table, for machine
//!   pipelines.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

#[cfg(test)]
use super::anomalies::Anomalies;
#[cfg(test)]
use super::confidence::Confidence;
use super::ids::ProvenanceId;
use super::model::{Acquisition, DerivedFrom, MergeReason, Recovery, SourceKey};
use super::store::ProvenanceStore;

#[derive(Debug, Clone, Serialize, Deserialize)]
enum DerivedFromDto {
    None,
    Single(u32),
    Merged(Vec<u32>, MergeReason),
}

impl DerivedFromDto {
    fn from_model(derived_from: &DerivedFrom) -> Self {
        match derived_from {
            DerivedFrom::None => DerivedFromDto::None,
            DerivedFrom::Single(id) => DerivedFromDto::Single(id.raw()),
            DerivedFrom::Merged(ids, reason) => {
                DerivedFromDto::Merged(ids.iter().map(|id| id.raw()).collect(), *reason)
            }
        }
    }

    fn into_model(self) -> DerivedFrom {
        match self {
            DerivedFromDto::None => DerivedFrom::None,
            DerivedFromDto::Single(raw) => DerivedFrom::Single(ProvenanceId::from_raw(raw)),
            DerivedFromDto::Merged(raws, reason) => DerivedFrom::Merged(
                raws.into_iter().map(ProvenanceId::from_raw).collect(),
                reason,
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProvenanceRecordDto {
    source: u32,
    acquisition: Acquisition,
    recovery: Recovery,
    derived_from: DerivedFromDto,
}

/// A normalized, deterministic side table for an entire [`ProvenanceStore`]:
/// every interned source and every record, in insertion order — never in
/// `HashMap` iteration order, which is what makes serializing the same store
/// twice produce byte-identical output.
///
/// `tool_version`/`model_version` travel with the table: diffing a re-run
/// months later is only meaningful if you know what changed about the tool
/// that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceSideTable {
    pub tool_version: String,
    pub model_version: u32,
    sources: Vec<SourceKey>,
    records: Vec<ProvenanceRecordDto>,
}

impl ProvenanceStore {
    /// Exports the entire store as a normalized side table.
    pub fn to_side_table(
        &self,
        tool_version: impl Into<String>,
        model_version: u32,
    ) -> ProvenanceSideTable {
        let inner = self.lock();
        ProvenanceSideTable {
            tool_version: tool_version.into(),
            model_version,
            sources: (0..inner.source_count())
                .filter_map(|raw| inner.source(super::ids::SourceId::from_raw(raw)))
                .collect(),
            records: (0..inner.record_count())
                .filter_map(|raw| inner.record(super::ids::ProvenanceId::from_raw(raw)))
                .map(|record| ProvenanceRecordDto {
                    source: record.source.raw(),
                    acquisition: record.acquisition,
                    recovery: record.recovery,
                    derived_from: DerivedFromDto::from_model(&record.derived_from),
                })
                .collect(),
        }
    }

    /// Writes the same JSON as `serde_json::to_writer(w, &self.to_side_table(..))`, element by
    /// element, without building the table in memory first (ADR-0008): a run's side table can
    /// hold millions of sources, and [`to_side_table`](Self::to_side_table) copies all of them.
    pub fn write_side_table<W: std::io::Write>(
        &self,
        mut w: W,
        tool_version: &str,
        model_version: u32,
    ) -> serde_json::Result<()> {
        use serde_json::Error;
        let inner = self.lock();
        let io = Error::io;
        w.write_all(b"{\"tool_version\":").map_err(io)?;
        serde_json::to_writer(&mut w, tool_version)?;
        w.write_all(b",\"model_version\":").map_err(io)?;
        serde_json::to_writer(&mut w, &model_version)?;
        w.write_all(b",\"sources\":[").map_err(io)?;
        for raw in 0..inner.source_count() {
            // A side table with a hole would shift every later index, so an entry the
            // backend cannot read back fails the write instead.
            let source = inner
                .source(super::ids::SourceId::from_raw(raw))
                .ok_or_else(|| unreadable("source", raw))?;
            if raw > 0 {
                w.write_all(b",").map_err(io)?;
            }
            serde_json::to_writer(&mut w, &source)?;
        }
        w.write_all(b"],\"records\":[").map_err(io)?;
        for raw in 0..inner.record_count() {
            let record = inner
                .record(super::ids::ProvenanceId::from_raw(raw))
                .ok_or_else(|| unreadable("record", raw))?;
            if raw > 0 {
                w.write_all(b",").map_err(io)?;
            }
            serde_json::to_writer(
                &mut w,
                &ProvenanceRecordDto {
                    source: record.source.raw(),
                    acquisition: record.acquisition,
                    recovery: record.recovery,
                    derived_from: DerivedFromDto::from_model(&record.derived_from),
                },
            )?;
        }
        w.write_all(b"]}").map_err(io)?;
        Ok(())
    }
}

fn unreadable(what: &str, raw: u32) -> serde_json::Error {
    serde_json::Error::io(std::io::Error::other(format!(
        "the provenance backend cannot read {what} {raw} back"
    )))
}

impl ProvenanceStore {
    /// Rebuilds a store from a previously exported side table.
    ///
    /// This does not validate that every `source`/`derived_from` reference in
    /// `table` is in bounds — a table from an untrusted or corrupted source
    /// can contain dangling or cyclic references. That is intentional:
    /// per "divergence is evidence, not error", a malformed table doesn't
    /// fail to load; [`ProvenanceStore::confidence`] and [`expand`] both
    /// degrade gracefully (to [`Confidence::Unknown`](super::Confidence::Unknown) / a truncated chain)
    /// the first time such a reference is actually resolved, rather than
    /// rejecting the whole store up front.
    pub fn from_side_table(table: ProvenanceSideTable) -> Self {
        use super::model::Provenance;

        let store = ProvenanceStore::new();
        let mut inner = store.lock();
        let records: Vec<Provenance> = table
            .records
            .into_iter()
            .map(|dto| Provenance {
                source: super::ids::SourceId::from_raw(dto.source),
                acquisition: dto.acquisition,
                recovery: dto.recovery,
                derived_from: dto.derived_from.into_model(),
            })
            .collect();
        inner.load(table.sources, records);
        drop(inner);
        store
    }
}

/// The fully resolved, human-readable expansion of one provenance chain.
#[derive(Debug, Clone, Serialize)]
pub struct ExpandedProvenance {
    pub source: SourceKey,
    pub acquisition: Acquisition,
    pub recovery: Recovery,
    pub derived_from: ExpandedDerivedFrom,
}

#[derive(Debug, Clone, Serialize)]
pub enum ExpandedDerivedFrom {
    None,
    Single(Box<ExpandedProvenance>),
    Merged(Vec<ExpandedProvenance>, MergeReason),
    /// The chain was cut short: a revisited id (a cycle) or a dangling
    /// reference was encountered while expanding a parent. The rest of the
    /// chain beyond this point could not be resolved.
    Truncated,
}

/// Recursively resolves `id` against `store` into a full, human-facing
/// report of its provenance chain. Returns `None` only if `id` itself doesn't
/// resolve; a broken *ancestor* instead surfaces as
/// [`ExpandedDerivedFrom::Truncated`] at that point in the chain, so a report
/// for a mostly-healthy store still renders.
///
/// Cycle-guarded: each id is expanded at most once across the whole call,
/// mirroring [`super::ProvenanceStore::confidence`]'s guard against a
/// malformed/deserialized store containing a `derived_from` cycle.
pub fn expand(store: &ProvenanceStore, id: ProvenanceId) -> Option<ExpandedProvenance> {
    let mut visited = HashSet::new();
    expand_inner(store, id, &mut visited)
}

fn expand_inner(
    store: &ProvenanceStore,
    id: ProvenanceId,
    visited: &mut HashSet<ProvenanceId>,
) -> Option<ExpandedProvenance> {
    if !visited.insert(id) {
        return None;
    }
    let snapshot = store.get(id)?;
    let derived_from = match snapshot.derived_from {
        DerivedFrom::None => ExpandedDerivedFrom::None,
        DerivedFrom::Single(parent) => match expand_inner(store, parent, visited) {
            Some(expanded) => ExpandedDerivedFrom::Single(Box::new(expanded)),
            None => ExpandedDerivedFrom::Truncated,
        },
        DerivedFrom::Merged(parents, reason) => {
            let expanded_parents: Vec<_> = parents
                .iter()
                .filter_map(|parent| expand_inner(store, *parent, visited))
                .collect();
            ExpandedDerivedFrom::Merged(expanded_parents, reason)
        }
    };
    Some(ExpandedProvenance {
        source: snapshot.source,
        acquisition: snapshot.acquisition,
        recovery: snapshot.recovery,
        derived_from,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streamed_side_table_matches_the_serialized_table_byte_for_byte() {
        use super::super::model::MergeReason;
        let store = ProvenanceStore::new();
        let empty = serde_json::to_vec(&store.to_side_table("t", 1)).unwrap();
        let mut streamed = Vec::new();
        store.write_side_table(&mut streamed, "t", 1).unwrap();
        assert_eq!(streamed, empty);

        let a = store.register_source(SourceKey::Path("a \"quoted\"".into()));
        let b = store.register_source(SourceKey::Chain(vec![
            SourceKey::Path("img".into()),
            SourceKey::Path("b".into()),
        ]));
        let pa = a.mint(Acquisition::ImageRead, Recovery::Allocated);
        let pb = b.mint(Acquisition::VssSnapshot { id: 2 }, Recovery::Carved);
        let derived = store.derive(pa, Recovery::LogReplayed);
        store.merge(&[derived, pb], MergeReason::CrossSourceCorroboration);
        let table = serde_json::to_vec(&store.to_side_table("tool 1.0", 3)).unwrap();
        let mut streamed = Vec::new();
        store
            .write_side_table(&mut streamed, "tool 1.0", 3)
            .unwrap();
        assert_eq!(
            String::from_utf8(streamed).unwrap(),
            String::from_utf8(table).unwrap()
        );
    }
    use crate::provenance::model::SourceKey;

    #[test]
    fn round_trip_through_side_table_is_deterministic() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Path("C:\\$MFT".to_string()));
        let a = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let _b = store.derive(a, Recovery::Slack);

        let table = store.to_side_table("forensic-rs-test", 1);
        let json_first = serde_json::to_string(&table).unwrap();

        let restored = ProvenanceStore::from_side_table(table);
        let table_again = restored.to_side_table("forensic-rs-test", 1);
        let json_second = serde_json::to_string(&table_again).unwrap();

        assert_eq!(json_first, json_second);
    }

    #[test]
    fn from_side_table_preserves_confidence() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Synthetic("test".to_string()));
        let a = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let b = store.derive(a, Recovery::Carved);

        let table = store.to_side_table("t", 1);
        let restored = ProvenanceStore::from_side_table(table);
        assert_eq!(
            restored.confidence(b, &Anomalies::default()),
            Confidence::Low
        );
    }

    #[test]
    fn expand_walks_the_full_chain() {
        let store = ProvenanceStore::new();
        let source = store.register_source(SourceKey::Path("C:\\$MFT".to_string()));
        let a = source.mint(Acquisition::ImageRead, Recovery::Allocated);
        let b = store.derive(a, Recovery::Slack);

        let expanded = expand(&store, b).unwrap();
        assert_eq!(expanded.recovery, Recovery::Slack);
        match expanded.derived_from {
            ExpandedDerivedFrom::Single(parent) => {
                assert_eq!(parent.recovery, Recovery::Allocated);
                assert!(matches!(parent.derived_from, ExpandedDerivedFrom::None));
            }
            other => panic!("expected Single, got {other:?}"),
        }
    }

    #[test]
    fn expand_of_a_hand_built_cycle_truncates_instead_of_hanging() {
        let store = ProvenanceStore::new();
        {
            use crate::provenance::ids::SourceId;
            use crate::provenance::model::Provenance;
            let mut inner = store.lock();
            inner.intern_source(SourceKey::Synthetic("cycle".to_string()));
            inner.push(&Provenance {
                source: SourceId::from_raw(0),
                acquisition: Acquisition::ImageRead,
                recovery: Recovery::Allocated,
                derived_from: DerivedFrom::Single(ProvenanceId::from_raw(1)),
            });
            inner.push(&Provenance {
                source: SourceId::from_raw(0),
                acquisition: Acquisition::ImageRead,
                recovery: Recovery::Allocated,
                derived_from: DerivedFrom::Single(ProvenanceId::from_raw(0)),
            });
        }
        let expanded = expand(&store, ProvenanceId::from_raw(0)).unwrap();
        assert!(matches!(
            expanded.derived_from,
            ExpandedDerivedFrom::Single(_)
        ));
        if let ExpandedDerivedFrom::Single(parent) = expanded.derived_from {
            assert!(matches!(
                parent.derived_from,
                ExpandedDerivedFrom::Truncated
            ));
        }
    }
}
