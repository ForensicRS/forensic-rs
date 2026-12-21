//! A run over an [`EvidenceSet`]: one pass per [`EvidenceItem`], all writing to
//! the same [`ProvenanceStore`], [`FactStore`] and [`TimelineStore`].
//!
//! Registries and file systems are never merged: each item keeps its own
//! [`TriageSources`], acquisition and scoped [`SourceKey`]s ([`SourceKey::Item`]),
//! and what the items say about the same entity meets in the fact store, where
//! agreement across items corroborates and disagreement is kept
//! ([`FactStore::observe_from`]).
//!
//! The driver owns no parsers: the caller builds whatever pipeline suits an
//! item inside the closure it passes to [`EvidenceRun::run`], from the
//! [`ItemRun`] it receives (sources, a context sharing the run's provenance
//! store, the shared stores).

use std::sync::Arc;

use crate::entity::EntityId;
use crate::err::ForensicResult;
use crate::evidence::{EvidenceItem, EvidenceItemId, EvidenceSet};
use crate::fact_store::{FactStore, InMemoryFactStore, ObservationOutcome, Origin};
use crate::field::{Field, Text};
use crate::pipeline::context::TriageContext;
use crate::pipeline::sources::TriageSources;
use crate::pipeline::timeline::{InMemoryTimelineStore, TimelineStore};
use crate::provenance::{ProvenanceId, ProvenanceStore, SourceKey};
use crate::utils::time::ForensicTimestamp;

/// The stores one investigation's items share.
pub struct EvidenceRun {
    provenance: ProvenanceStore,
    facts: Arc<dyn FactStore>,
    timeline: Arc<dyn TimelineStore>,
}

impl Default for EvidenceRun {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceRun {
    /// In-memory stores.
    pub fn new() -> Self {
        Self {
            provenance: ProvenanceStore::new(),
            facts: Arc::new(InMemoryFactStore::new()),
            timeline: Arc::new(InMemoryTimelineStore::new()),
        }
    }

    #[must_use]
    pub fn with_provenance_store(mut self, store: ProvenanceStore) -> Self {
        self.provenance = store;
        self
    }

    #[must_use]
    pub fn with_fact_store(mut self, facts: Arc<dyn FactStore>) -> Self {
        self.facts = facts;
        self
    }

    #[must_use]
    pub fn with_timeline_store(mut self, timeline: Arc<dyn TimelineStore>) -> Self {
        self.timeline = timeline;
        self
    }

    pub fn provenance_store(&self) -> &ProvenanceStore {
        &self.provenance
    }

    pub fn facts(&self) -> &Arc<dyn FactStore> {
        &self.facts
    }

    pub fn timeline(&self) -> &Arc<dyn TimelineStore> {
        &self.timeline
    }

    /// Calls `pass` once per item of `set`, in order. An item whose sources cannot
    /// be resolved is reported as that error and the others still run; so is an
    /// item whose `pass` fails. The items are not run in parallel here: a pass is
    /// free to run a parallel pipeline of its own.
    pub fn run<R>(
        &self,
        set: &EvidenceSet,
        mut pass: impl FnMut(ItemRun<'_>) -> ForensicResult<R>,
    ) -> Vec<(EvidenceItemId, ForensicResult<R>)> {
        set.items()
            .iter()
            .map(|item| {
                let result = item.sources().and_then(|sources| {
                    let sources = match item.acquisition() {
                        Some(a) => sources.with_acquisition(a),
                        None => sources,
                    };
                    let tenant = set.investigation().tenant().as_str();
                    let host = item.host_hint().unwrap_or(item.id().as_str());
                    let context = TriageContext::new(host, tenant)
                        .with_provenance_store(self.provenance.clone())
                        .with_sources(&sources);
                    pass(ItemRun {
                        item,
                        sources,
                        context,
                        run: self,
                    })
                });
                (item.id().clone(), result)
            })
            .collect()
    }
}

/// What a pass over one item gets.
pub struct ItemRun<'a> {
    pub item: &'a EvidenceItem,
    /// The item's own sources, with the item's acquisition when it names one.
    pub sources: TriageSources,
    /// A context on the run's shared provenance store, with `sources` attached.
    pub context: TriageContext,
    run: &'a EvidenceRun,
}

impl ItemRun<'_> {
    /// `key` scoped to this item, for `register_source`.
    pub fn scope(&self, key: SourceKey) -> SourceKey {
        self.item.scope(key)
    }

    pub fn facts(&self) -> &Arc<dyn FactStore> {
        &self.run.facts
    }

    pub fn timeline(&self) -> &Arc<dyn TimelineStore> {
        &self.run.timeline
    }

    pub fn provenance_store(&self) -> &ProvenanceStore {
        &self.run.provenance
    }

    /// Records that this item observed `value` for `fact` about `entity`
    /// (`observed_at`: when the item saw it, if known).
    pub fn observe(
        &self,
        entity: EntityId,
        fact: impl Into<Text>,
        value: Field,
        provenance: ProvenanceId,
        observed_at: Option<ForensicTimestamp>,
    ) -> ObservationOutcome {
        let mut origin = Origin::new(self.item.id().clone());
        origin.observed_at = observed_at;
        self.run.facts.observe_from(
            entity,
            fact.into(),
            value,
            provenance,
            &self.run.provenance,
            origin,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::investigation::Investigation;
    use crate::provenance::{Acquisition, Recovery};
    use crate::traits::format::MountKind;
    use crate::traits::vfs::FileSystem;
    use crate::utils::testing::InMemoryVirtualFileSystem;

    fn item(id: &'static str, acquisition: Option<Acquisition>) -> EvidenceItem {
        let item = EvidenceItem::new(
            id,
            MountKind::FileSystem,
            SourceKey::Synthetic(id.into()),
            || {
                let fs: Arc<dyn FileSystem> = Arc::new(InMemoryVirtualFileSystem::new());
                Ok(TriageSources::builder().vfs(fs).build())
            },
        );
        match acquisition {
            Some(a) => item.with_acquisition(a),
            None => item,
        }
    }

    #[test]
    fn items_share_stores_keep_their_own_acquisition_and_corroborate_across() {
        let set = EvidenceSet::new(Investigation::new("case", "tenant"))
            .with_item(item("disk", Some(Acquisition::ImageRead)))
            .with_item(item("triage", None))
            .with_item(EvidenceItem::new(
                "broken",
                MountKind::File,
                SourceKey::Synthetic("b".into()),
                || {
                    Err(crate::err::ForensicError::other(
                        "test",
                        "unavailable".to_string(),
                    ))
                },
            ));
        let run = EvidenceRun::new();
        let entity = EntityId::host("H");
        let mut seen = Vec::new();
        let results = run.run(&set, |pass| {
            seen.push((
                pass.item.id().to_string(),
                pass.sources.acquisition(),
                pass.context.sources().acquisition(),
            ));
            let prov = pass
                .context
                .provenance_store()
                .register_source(pass.scope(SourceKey::Path("SYSTEM".into())))
                .mint(Acquisition::ImageRead, Recovery::Allocated);
            // Twice from one item, once from the other.
            let a = pass.observe(entity, "k", Field::U64(1), prov, None);
            let b = pass.observe(entity, "k", Field::U64(1), prov, None);
            Ok((a, b))
        });
        assert_eq!(results.len(), 3);
        assert!(results[2].1.is_err());
        let (a, b) = results[0].1.as_ref().unwrap();
        assert!(matches!(a, ObservationOutcome::First { .. }));
        assert!(matches!(b, ObservationOutcome::Repeated { .. }));
        let (a, _) = results[1].1.as_ref().unwrap();
        assert!(matches!(
            a,
            ObservationOutcome::Corroborated {
                agreeing_count: 2,
                ..
            }
        ));
        // The item's own acquisition wins; the other is derived from its file system.
        assert_eq!(seen[0].1, Some(Acquisition::ImageRead));
        assert_eq!(seen[0].2, Acquisition::ImageRead);
        assert_ne!(seen[1].1, Some(Acquisition::ImageRead));
        assert_eq!(run.facts().entity_count(), 1);
        // The same key in two items is two sources in the one store.
        assert_eq!(run.provenance_store().source_count(), 2);
    }
}
