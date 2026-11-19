//! Protocol-neutral forensic resource contracts.

use std::collections::BTreeMap;

use crate::{core::cancel::CancellationToken, field::Text};

use super::{tools::CapabilityResult, value::CapabilityValue};

/// Stable identity for a resource within a registered provider.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResourceId {
    pub provider: String,
    pub path: String,
}

impl ResourceId {
    pub fn new(provider: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            path: path.into(),
        }
    }
}

/// Public metadata describing a resource provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceProviderDescriptor {
    /// Stable ID used by registry lookup and external adapters.
    pub id: String,
    /// Human-readable title for an authorized client.
    pub title: String,
    /// Human-readable provider description.
    pub description: String,
}

/// Resource shape exposed by a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKind {
    Container,
    Leaf,
    Virtual,
}

/// A discoverable resource node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEntry {
    pub id: ResourceId,
    pub name: String,
    pub kind: ResourceKind,
    pub description: Option<String>,
}

/// Optional resource attributes supplied by a provider.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ResourceMetadata {
    pub media_type: Option<String>,
    pub size: Option<u64>,
    pub values: BTreeMap<Text, CapabilityValue>,
}

/// Resource payload returned by a provider.
#[derive(Debug, Clone, PartialEq)]
pub enum ResourceContent {
    Text {
        text: String,
        media_type: Option<String>,
    },
    Bytes {
        data: Vec<u8>,
        media_type: Option<String>,
    },
    Structured {
        value: CapabilityValue,
        media_type: Option<String>,
    },
}

/// A page request expressed as core offsets instead of external cursors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    pub offset: u64,
    pub limit: u64,
}

impl PageRequest {
    pub fn new(offset: u64, limit: u64) -> Self {
        Self { offset, limit }
    }
}

/// A filtered page returned by a scoped registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page<T> {
    pub entries: Vec<T>,
    pub total: u64,
    pub offset: u64,
    pub next_offset: Option<u64>,
}

impl<T> Page<T> {
    /// Slice one page out of a complete, already-ordered listing.
    ///
    /// `total` is the full listing's length and `next_offset` is `Some` only
    /// while entries remain past this page.
    pub fn from_vec(all: Vec<T>, page: PageRequest) -> Self {
        let total = all.len() as u64;
        let entries: Vec<T> = all
            .into_iter()
            .skip(usize::try_from(page.offset).unwrap_or(usize::MAX))
            .take(usize::try_from(page.limit).unwrap_or(usize::MAX))
            .collect();
        Self::with_total(entries, total, page.offset)
    }

    /// Build a page from entries a provider already sliced itself, computing
    /// `next_offset` from `offset`, the page length and `total`.
    pub fn with_total(entries: Vec<T>, total: u64, offset: u64) -> Self {
        let next_offset = offset
            .checked_add(entries.len() as u64)
            .filter(|next| *next < total);
        Self {
            entries,
            total,
            offset,
            next_offset,
        }
    }
}

/// A hierarchical, read-only forensic resource provider.
///
/// This is the only provider contract in forensic-rs: the MCP-facing
/// [`super::ScopedCapabilityRegistry`] and the threaded
/// [`crate::bridge::server::ForensicBridge`] both serve it, and
/// [`super::hooks::HookedProvider`] adds [`super::hooks::ProviderHook`]s on top
/// of any implementation.
///
/// Children must come back in a deterministic order: the scoped registry keeps
/// the provider's order (it filters, it does not re-sort), so the same listing
/// is returned whether the registry or the provider does the paging. Provider
/// implementations must check the supplied cancellation token while traversing
/// expensive source data.
pub trait ResourceProvider: Send + Sync {
    fn descriptor(&self) -> &ResourceProviderDescriptor;

    /// Every child of `path`, in the provider's deterministic order.
    fn children(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<ResourceEntry>>;

    /// One page of [`Self::children`].
    ///
    /// The scoped registry calls this only when its policy grants every child
    /// of `path` (see [`super::AccessPolicy::allows_all_children`]); otherwise it
    /// must see the whole listing to filter it before paging, so hidden entries
    /// never influence public totals. Override it when a listing is too large
    /// to materialize; an override must return exactly the entries, order and
    /// `total` the default (a slice of `children()`) would.
    fn children_page(
        &self,
        path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<ResourceEntry>> {
        Ok(Page::from_vec(self.children(path, cancellation)?, page))
    }

    fn read(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent>;

    fn metadata(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata>;

    /// List command/tool IDs applicable to this node. Default: none.
    ///
    /// This is a *discovery* link to already-registered [`super::ForensicTool`]
    /// IDs, surfaced to callers via `ScopedCapabilityRegistry::list_node_actions`
    /// — it does not invoke anything itself.
    #[allow(unused_variables)]
    fn actions(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<String>> {
        Ok(Vec::new())
    }

    /// The value a [`super::hooks::ProviderHook`] inspects for `path`
    /// (`matches_value`, `action_ids`, and the `parent_value` of its virtual
    /// listings).
    ///
    /// Default: [`Self::read`], converted with
    /// `CapabilityValue::from(ResourceContent)`. Override it when a full read
    /// is too expensive to run just to recognize a format: `VfsProvider`
    /// returns only the first [`HOOK_PROBE_LEN`] bytes of a file.
    fn probe_value(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<CapabilityValue> {
        self.read(path, cancellation).map(CapabilityValue::from)
    }
}

/// How many leading bytes of a file [`ResourceProvider::probe_value`] hands a
/// hook on the filesystem provider: enough for any magic number, never the
/// whole file.
pub const HOOK_PROBE_LEN: usize = 64;

/// Path of the child `child` of `parent`, joined with `parent`'s own separator
/// (`\` when it has one, `/` otherwise). A `child` that is already a full path
/// below `parent` is returned unchanged.
pub(crate) fn child_path(parent: &str, child: &str) -> String {
    if parent.is_empty()
        || child == parent
        || child.starts_with(&format!("{parent}/"))
        || child.starts_with(&format!("{parent}\\"))
    {
        return child.to_string();
    }
    let separator = if parent.contains('\\') { "\\" } else { "/" };
    format!("{parent}{separator}{child}")
}

macro_rules! forward_resource_provider {
    ($ty:ty) => {
        impl<T: ResourceProvider + ?Sized> ResourceProvider for $ty {
            fn descriptor(&self) -> &ResourceProviderDescriptor {
                (**self).descriptor()
            }

            fn children(
                &self,
                path: &str,
                cancellation: &CancellationToken,
            ) -> CapabilityResult<Vec<ResourceEntry>> {
                (**self).children(path, cancellation)
            }

            fn children_page(
                &self,
                path: &str,
                page: PageRequest,
                cancellation: &CancellationToken,
            ) -> CapabilityResult<Page<ResourceEntry>> {
                (**self).children_page(path, page, cancellation)
            }

            fn read(
                &self,
                path: &str,
                cancellation: &CancellationToken,
            ) -> CapabilityResult<ResourceContent> {
                (**self).read(path, cancellation)
            }

            fn metadata(
                &self,
                path: &str,
                cancellation: &CancellationToken,
            ) -> CapabilityResult<ResourceMetadata> {
                (**self).metadata(path, cancellation)
            }

            fn actions(
                &self,
                path: &str,
                cancellation: &CancellationToken,
            ) -> CapabilityResult<Vec<String>> {
                (**self).actions(path, cancellation)
            }

            fn probe_value(
                &self,
                path: &str,
                cancellation: &CancellationToken,
            ) -> CapabilityResult<CapabilityValue> {
                (**self).probe_value(path, cancellation)
            }
        }
    };
}

forward_resource_provider!(Box<T>);
forward_resource_provider!(std::sync::Arc<T>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_from_vec_keeps_total_and_next_offset() {
        let all: Vec<u32> = (0..5).collect();
        let first = Page::from_vec(all.clone(), PageRequest::new(0, 2));
        assert_eq!(first.entries, vec![0, 1]);
        assert_eq!(first.total, 5);
        assert_eq!(first.next_offset, Some(2));

        let last = Page::from_vec(all.clone(), PageRequest::new(4, 2));
        assert_eq!(last.entries, vec![4]);
        assert_eq!(last.next_offset, None);

        let past_end = Page::from_vec(all.clone(), PageRequest::new(9, 2));
        assert!(past_end.entries.is_empty());
        assert_eq!(past_end.total, 5);
        assert_eq!(past_end.next_offset, None);

        let unbounded = Page::from_vec(all, PageRequest::new(1, u64::MAX));
        assert_eq!(unbounded.entries.len(), 4);
        assert_eq!(unbounded.next_offset, None);
    }
}
