//! Provider hooks: domain-specific virtual children on top of any
//! [`ResourceProvider`].
//!
//! A [`ProviderHook`] recognizes a node (by path, then by its value) and serves
//! a parsed, virtual tree below it. [`HookedProvider`] attaches hooks to any
//! provider and is itself a [`ResourceProvider`], so hooked nodes look the
//! same through the scoped capability registry, the MCP adapter and the
//! threaded [`crate::bridge`].

use crate::core::cancel::CancellationToken;

use super::{
    resources::{
        Page, PageRequest, ResourceContent, ResourceEntry, ResourceId, ResourceKind,
        ResourceMetadata, ResourceProvider, ResourceProviderDescriptor,
    },
    tools::{CapabilityError, CapabilityErrorKind, CapabilityResult},
    value::CapabilityValue,
};

// ============================================================================
// VirtualEntry
// ============================================================================

/// A child a hook serves inside its own virtual namespace.
///
/// Hooks only name their children; [`HookedProvider`] turns each one into a
/// [`ResourceEntry`] whose `id` is the full virtual path below the provider,
/// so a hook can never forge an entry of another provider or another path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualEntry {
    pub name: String,
    pub kind: ResourceKind,
    pub description: Option<String>,
}

impl VirtualEntry {
    pub fn new(name: impl Into<String>, kind: ResourceKind) -> Self {
        Self {
            name: name.into(),
            kind,
            description: None,
        }
    }

    /// A virtual node that has children of its own.
    pub fn container(name: impl Into<String>) -> Self {
        Self::new(name, ResourceKind::Container)
    }

    /// A virtual node that is read, not listed.
    pub fn leaf(name: impl Into<String>) -> Self {
        Self::new(name, ResourceKind::Leaf)
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }
}

// ============================================================================
// ProviderHook trait
// ============================================================================

/// Postprocessing hook for provider data.
///
/// Hooks expose domain-specific parsing of raw artifact data as virtual
/// children (e.g. parsed shellbags inside a registry binary value, or the
/// records of an `Amcache.hve` found in a filesystem). Attach them to any
/// provider with [`HookedProvider`].
///
/// # Matching
///
/// The match process is two-stage:
/// 1. **Path filter**: `matches_path(path)` — fast check, avoids reading data
///    for paths the hook doesn't care about.
/// 2. **Content inspection**: `matches_value(path, value)` — inspect the
///    node's value (e.g. check binary magic bytes). Only called if
///    `matches_path` is true. The value is the provider's
///    [`ResourceProvider::probe_value`]: the read value for most providers, a
///    bounded leading-bytes peek ([`super::resources::HOOK_PROBE_LEN`]) for a
///    filesystem file.
///
/// # Virtual path convention
///
/// A matched node gets one extra child per matching hook, named with the
/// bracketed hook name, so virtual children never collide with real ones:
/// - Real value: `HKCU\Software\Microsoft\Windows\Shell\BagMRU\0` (Binary)
/// - Hook root: `HKCU\Software\Microsoft\Windows\Shell\BagMRU\0\[shellbag]`
/// - Virtual child: `HKCU\Software\Microsoft\Windows\Shell\BagMRU\0\[shellbag]\Desktop`
///
/// This holds for every provider, the filesystem included
/// (`Windows/AppCompat/Programs/Amcache.hve/[amcache]/Applications`). Any
/// request on a path containing a registered `[hookname]` segment is served by
/// that hook, after the node before the segment is re-checked with
/// `matches_path`/`matches_value` (a non-matching node has no virtual
/// namespace: `NotFound`).
///
/// # Multi-level nesting
///
/// `virtual_path` carries the *entire* remaining path below the `[hookname]`
/// segment, and the hook self-routes arbitrary depth from that string: listing
/// `[shellbag]` itself uses `virtual_path == ""` (the hook's own root), listing
/// `[shellbag]\Desktop` uses `"Desktop"`, and a third level
/// (`[shellbag]\Desktop\SubFolder`) is `"Desktop\SubFolder"`. The separator is
/// the provider's own (`\` for registry paths, `/` for filesystem paths).
///
/// # Object safety
///
/// The trait is object-safe — all methods take `&self` with concrete argument
/// types — and hooks are stored as `Box<dyn ProviderHook>`.
pub trait ProviderHook: Send + Sync {
    /// Stable identifier for this hook. Used as the virtual path namespace
    /// segment, so it must be unique among the hooks on one provider and must
    /// not contain `/`, `\`, `[` or `]`.
    ///
    /// Example: `"shellbag"` → virtual paths like `path\[shellbag]\Desktop`
    fn name(&self) -> &str;

    /// Fast path-based pre-filter. Return `false` to skip value inspection.
    fn matches_path(&self, path: &str) -> bool;

    /// Content-based filter. Called only when `matches_path` returns `true`.
    /// Return `false` if the data format is not recognized.
    fn matches_value(&self, path: &str, value: &CapabilityValue) -> bool;

    /// One page of the virtual children at `virtual_path` below a matched
    /// node.
    ///
    /// `parent_path` is the matched real node, `parent_value` its probed
    /// value, `virtual_path` the sub-path inside this hook's namespace (`""`
    /// for its root). Return entries in a deterministic order and keep
    /// `total`/`next_offset` right ([`Page::from_vec`] / [`Page::with_total`]).
    fn virtual_children(
        &self,
        parent_path: &str,
        parent_value: &CapabilityValue,
        virtual_path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<VirtualEntry>>;

    /// Read the virtual node at `virtual_path` below `parent_path`.
    fn read_virtual(
        &self,
        parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent>;

    /// Metadata for the virtual node at `virtual_path`. Default: none.
    #[allow(unused_variables)]
    fn metadata_virtual(
        &self,
        parent_path: &str,
        virtual_path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        Ok(ResourceMetadata::default())
    }

    /// Command/tool IDs this hook makes available for a matched *real* node.
    ///
    /// Gated the same way virtual children are — only called when
    /// `matches_path`/`matches_value` both hold for `path`/`value`. Default:
    /// no actions.
    #[allow(unused_variables)]
    fn action_ids(&self, path: &str, value: &CapabilityValue) -> Vec<String> {
        Vec::new()
    }

    /// Command/tool IDs available for a node *within* this hook's own virtual
    /// namespace. `parent_path`/`virtual_path` have the same meaning as in
    /// [`ProviderHook::virtual_children`]. Default: no actions.
    #[allow(unused_variables)]
    fn virtual_action_ids(&self, parent_path: &str, virtual_path: &str) -> Vec<String> {
        Vec::new()
    }
}

// ============================================================================
// Path helpers
// ============================================================================

/// Build the virtual namespace segment for a hook.
///
/// Example: `virtual_segment("shellbag")` → `"[shellbag]"`
pub fn virtual_segment(hook_name: &str) -> String {
    format!("[{}]", hook_name)
}

/// Detect if a path component is a virtual hook segment.
///
/// Example: `is_virtual_segment("[shellbag]")` → `Some("shellbag")`
pub fn is_virtual_segment(component: &str) -> Option<&str> {
    component
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .filter(|name| !name.is_empty())
}

/// Split a path at its first virtual segment into
/// `(real_parent, hook_name, virtual_tail)`. Returns `None` if the path has no
/// virtual segment. Both `/` and `\` separate components.
///
/// Example:
/// ```text
/// split_virtual_path("HKCU\\BagMRU\\0\\[shellbag]\\Desktop")
///   → Some(("HKCU\\BagMRU\\0", "shellbag", "Desktop"))
/// ```
pub fn split_virtual_path(path: &str) -> Option<(&str, &str, &str)> {
    split_virtual_path_where(path, |_| true)
}

/// [`split_virtual_path`], but only at a segment whose hook name `accept`s.
fn split_virtual_path_where(
    path: &str,
    accept: impl Fn(&str) -> bool,
) -> Option<(&str, &str, &str)> {
    let mut start = 0;
    loop {
        let end = path[start..]
            .find(['/', '\\'])
            .map_or(path.len(), |offset| start + offset);
        if let Some(name) = is_virtual_segment(&path[start..end]) {
            if accept(name) {
                // Separators are ASCII, so `start - 1` and `end + 1` are char
                // boundaries whenever they are in range.
                let parent = if start == 0 { "" } else { &path[..start - 1] };
                let tail = if end < path.len() {
                    &path[end + 1..]
                } else {
                    ""
                };
                return Some((parent, name, tail));
            }
        }
        if end >= path.len() {
            return None;
        }
        start = end + 1;
    }
}

/// Append, for each hook matching `path` + `value`, the `[hookname]` entry
/// (kind [`ResourceKind::Virtual`]) that roots its namespace below `path`.
pub fn inject_hook_children(
    entries: &mut Vec<ResourceEntry>,
    hooks: &[Box<dyn ProviderHook>],
    provider_id: &str,
    path: &str,
    value: &CapabilityValue,
) {
    for hook in hooks {
        if hook.matches_path(path) && hook.matches_value(path, value) {
            entries.push(hook_root_entry(provider_id, path, hook.as_ref()));
        }
    }
}

/// Collect command/tool IDs from all hooks matching a *real* node's
/// `path`/`value`.
///
/// Mirrors [`inject_hook_children`]'s two-stage gate but collects
/// [`ProviderHook::action_ids`] instead of injecting virtual children.
pub fn collect_hook_actions(
    hooks: &[Box<dyn ProviderHook>],
    path: &str,
    value: &CapabilityValue,
) -> Vec<String> {
    let mut ids = Vec::new();
    for hook in hooks {
        if hook.matches_path(path) && hook.matches_value(path, value) {
            ids.extend(hook.action_ids(path, value));
        }
    }
    ids
}

fn hook_root_entry(provider_id: &str, path: &str, hook: &dyn ProviderHook) -> ResourceEntry {
    let segment = virtual_segment(hook.name());
    ResourceEntry {
        id: ResourceId::new(provider_id, join_virtual(path, &segment)),
        name: segment,
        kind: ResourceKind::Virtual,
        description: None,
    }
}

/// Join a child name onto a node path with that path's own separator (`\` for
/// registry-style paths, `/` otherwise).
fn join_virtual(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        return child.to_string();
    }
    let separator = if parent.contains('\\') { '\\' } else { '/' };
    format!("{parent}{separator}{child}")
}

fn virtual_not_found() -> CapabilityError {
    CapabilityError::new(CapabilityErrorKind::NotFound, "virtual resource not found")
}

fn invalid_hook_name() -> CapabilityError {
    CapabilityError::new(
        CapabilityErrorKind::InvalidInput,
        "hook name must be non-empty and contain no '/', '\\\\', '[' or ']'",
    )
}

// ============================================================================
// HookedProvider
// ============================================================================

/// A [`ResourceProvider`] with [`ProviderHook`]s attached.
///
/// Wraps any provider (`HookedProvider<RegistryProvider>`,
/// `HookedProvider<Box<dyn ResourceProvider>>`, ...) and:
/// - lists, after a matched node's real children, one `[hookname]` entry per
///   matching hook (a node with no real children — a file, a registry value —
///   lists only those);
/// - serves every path inside a `[hookname]` namespace from that hook
///   (`children`, `children_page`, `read`, `metadata`, `actions`);
/// - adds the matching hooks' [`ProviderHook::action_ids`] to a real node's
///   actions;
/// - forwards everything else to the inner provider unchanged, including its
///   descriptor and, for a node no hook matches, its own paging.
///
/// A path segment that looks like `[name]` but names no registered hook is a
/// real path and goes to the inner provider. A segment naming a registered
/// hook always belongs to that hook, so a real child literally named
/// `[hookname]` is shadowed: pick distinctive hook names.
pub struct HookedProvider<P> {
    inner: P,
    hooks: Vec<Box<dyn ProviderHook>>,
}

impl<P: ResourceProvider> HookedProvider<P> {
    pub fn new(inner: P) -> Self {
        Self {
            inner,
            hooks: Vec::new(),
        }
    }

    /// Attach a hook. Fails with `InvalidInput` for a name that cannot be a
    /// path segment and with `Conflict` for a name already attached.
    pub fn with_hook(mut self, hook: impl ProviderHook + 'static) -> CapabilityResult<Self> {
        self.add_hook(Box::new(hook))?;
        Ok(self)
    }

    /// Attach a boxed hook; see [`Self::with_hook`].
    pub fn add_hook(&mut self, hook: Box<dyn ProviderHook>) -> CapabilityResult<()> {
        let name = hook.name();
        if name.is_empty() || name.contains(['/', '\\', '[', ']']) {
            return Err(invalid_hook_name());
        }
        if self.hook(name).is_some() {
            return Err(CapabilityError::new(
                CapabilityErrorKind::Conflict,
                format!("hook '{name}' is already attached"),
            ));
        }
        self.hooks.push(hook);
        Ok(())
    }

    /// The wrapped provider.
    pub fn inner(&self) -> &P {
        &self.inner
    }

    /// The attached hooks, in attachment order.
    pub fn hooks(&self) -> &[Box<dyn ProviderHook>] {
        &self.hooks
    }

    fn hook(&self, name: &str) -> Option<&dyn ProviderHook> {
        self.hooks
            .iter()
            .find(|hook| hook.name() == name)
            .map(|hook| hook.as_ref())
    }

    /// The hook owning `path`, with the real node before its segment and the
    /// remaining virtual path.
    fn locate<'p>(&self, path: &'p str) -> Option<(&dyn ProviderHook, &'p str, &'p str)> {
        let (parent, name, tail) =
            split_virtual_path_where(path, |name| self.hook(name).is_some())?;
        Some((self.hook(name)?, parent, tail))
    }

    /// Re-check that `hook` really applies to `parent` and return the value
    /// it inspected.
    fn gate(
        &self,
        hook: &dyn ProviderHook,
        parent: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<CapabilityValue> {
        if !hook.matches_path(parent) {
            return Err(virtual_not_found());
        }
        let value = self.inner.probe_value(parent, cancellation)?;
        if !hook.matches_value(parent, &value) {
            return Err(virtual_not_found());
        }
        Ok(value)
    }

    /// The probed value of a real node and the hooks matching it. A node
    /// that cannot be probed (a directory, a registry key) matches no hook;
    /// only cancellation is reported.
    fn matching(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Option<(CapabilityValue, Vec<&dyn ProviderHook>)>> {
        if !self.hooks.iter().any(|hook| hook.matches_path(path)) {
            return Ok(None);
        }
        let value = match self.inner.probe_value(path, cancellation) {
            Ok(value) => value,
            Err(error) if error.kind == CapabilityErrorKind::Cancelled => return Err(error),
            Err(error) => {
                crate::trace!(
                    "[HookedProvider] node has no value for hooks to inspect: {}",
                    error
                );
                return Ok(None);
            }
        };
        let hooks: Vec<&dyn ProviderHook> = self
            .hooks
            .iter()
            .map(|hook| hook.as_ref())
            .filter(|hook| hook.matches_path(path) && hook.matches_value(path, &value))
            .collect();
        Ok((!hooks.is_empty()).then_some((value, hooks)))
    }

    fn root_entries(&self, path: &str, hooks: &[&dyn ProviderHook]) -> Vec<ResourceEntry> {
        let provider_id = &self.inner.descriptor().id;
        hooks
            .iter()
            .map(|hook| hook_root_entry(provider_id, path, *hook))
            .collect()
    }

    fn virtual_page(
        &self,
        hook: &dyn ProviderHook,
        parent: &str,
        tail: &str,
        path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<ResourceEntry>> {
        let value = self.gate(hook, parent, cancellation)?;
        let virtual_page = hook.virtual_children(parent, &value, tail, page, cancellation)?;
        let provider_id = &self.inner.descriptor().id;
        let entries = virtual_page
            .entries
            .into_iter()
            .map(|entry| ResourceEntry {
                id: ResourceId::new(provider_id.clone(), join_virtual(path, &entry.name)),
                name: entry.name,
                kind: entry.kind,
                description: entry.description,
            })
            .collect();
        Ok(Page {
            entries,
            total: virtual_page.total,
            offset: virtual_page.offset,
            next_offset: virtual_page.next_offset,
        })
    }
}

impl<P: ResourceProvider> ResourceProvider for HookedProvider<P> {
    fn descriptor(&self) -> &ResourceProviderDescriptor {
        self.inner.descriptor()
    }

    fn children(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<ResourceEntry>> {
        if let Some((hook, parent, tail)) = self.locate(path) {
            return self
                .virtual_page(
                    hook,
                    parent,
                    tail,
                    path,
                    PageRequest::new(0, u64::MAX),
                    cancellation,
                )
                .map(|page| page.entries);
        }
        let matched = self.matching(path, cancellation)?;
        let real = self.inner.children(path, cancellation);
        let Some((_, hooks)) = matched else {
            return real;
        };
        let roots = self.root_entries(path, &hooks);
        match real {
            Ok(mut entries) => {
                entries.extend(roots);
                Ok(entries)
            }
            Err(error) if error.kind == CapabilityErrorKind::Cancelled => Err(error),
            // A matched leaf (a file, a registry value) has no real children:
            // its hook roots are all of them.
            Err(_) => Ok(roots),
        }
    }

    fn children_page(
        &self,
        path: &str,
        page: PageRequest,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<ResourceEntry>> {
        if let Some((hook, parent, tail)) = self.locate(path) {
            return self.virtual_page(hook, parent, tail, path, page, cancellation);
        }
        let Some((_, hooks)) = self.matching(path, cancellation)? else {
            return self.inner.children_page(path, page, cancellation);
        };
        let roots = self.root_entries(path, &hooks);
        match self.inner.children_page(path, page, cancellation) {
            Ok(real) => {
                // Same sequence as `children()`: real children, then roots.
                let roots_total = roots.len() as u64;
                let limit = usize::try_from(page.limit).unwrap_or(usize::MAX);
                let mut entries = real.entries;
                if entries.len() < limit {
                    let skip = usize::try_from(page.offset.saturating_sub(real.total))
                        .unwrap_or(usize::MAX);
                    let take = limit - entries.len();
                    entries.extend(roots.into_iter().skip(skip).take(take));
                }
                Ok(Page::with_total(
                    entries,
                    real.total.saturating_add(roots_total),
                    page.offset,
                ))
            }
            Err(error) if error.kind == CapabilityErrorKind::Cancelled => Err(error),
            Err(_) => Ok(Page::from_vec(roots, page)),
        }
    }

    fn read(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        match self.locate(path) {
            Some((hook, parent, tail)) => {
                self.gate(hook, parent, cancellation)?;
                hook.read_virtual(parent, tail, cancellation)
            }
            None => self.inner.read(path, cancellation),
        }
    }

    fn metadata(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceMetadata> {
        match self.locate(path) {
            Some((hook, parent, tail)) => {
                self.gate(hook, parent, cancellation)?;
                hook.metadata_virtual(parent, tail, cancellation)
            }
            None => self.inner.metadata(path, cancellation),
        }
    }

    fn actions(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<Vec<String>> {
        if let Some((hook, parent, tail)) = self.locate(path) {
            self.gate(hook, parent, cancellation)?;
            return Ok(hook.virtual_action_ids(parent, tail));
        }
        let mut ids = self.inner.actions(path, cancellation)?;
        if let Some((value, hooks)) = self.matching(path, cancellation)? {
            for hook in hooks {
                ids.extend(hook.action_ids(path, &value));
            }
        }
        Ok(ids)
    }

    fn probe_value(
        &self,
        path: &str,
        cancellation: &CancellationToken,
    ) -> CapabilityResult<CapabilityValue> {
        match self.locate(path) {
            Some(_) => self.read(path, cancellation).map(CapabilityValue::from),
            None => self.inner.probe_value(path, cancellation),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::capabilities::providers::VfsProvider;
    use crate::utils::testing::{InMemoryVirtualFileSystem, TestingProviderHook};

    #[test]
    fn virtual_segment_format() {
        assert_eq!(virtual_segment("shellbag"), "[shellbag]");
        assert_eq!(is_virtual_segment("[shellbag]"), Some("shellbag"));
        assert_eq!(is_virtual_segment("regular"), None);
        assert_eq!(is_virtual_segment("[]"), None);
    }

    #[test]
    fn split_virtual_path_works() {
        let path = r"HKCU\Shell\BagMRU\0\[shellbag]\Desktop";
        assert_eq!(
            split_virtual_path(path),
            Some((r"HKCU\Shell\BagMRU\0", "shellbag", "Desktop"))
        );
        assert_eq!(
            split_virtual_path("a/b.hve/[amcache]/Applications/0"),
            Some(("a/b.hve", "amcache", "Applications/0"))
        );
        assert_eq!(
            split_virtual_path("a/[amcache]"),
            Some(("a", "amcache", ""))
        );
        assert_eq!(
            split_virtual_path("[amcache]/x"),
            Some(("", "amcache", "x"))
        );
        assert_eq!(split_virtual_path("a/b[x]/c"), None);
        assert_eq!(split_virtual_path("a/b"), None);
    }

    /// Mock hook that matches any path containing "BagMRU".
    struct MockShellbagHook;

    impl ProviderHook for MockShellbagHook {
        fn name(&self) -> &str {
            "shellbag"
        }

        fn matches_path(&self, path: &str) -> bool {
            path.contains("BagMRU")
        }

        fn matches_value(&self, _path: &str, value: &CapabilityValue) -> bool {
            matches!(value, CapabilityValue::Bytes(_))
        }

        fn virtual_children(
            &self,
            _parent_path: &str,
            _parent_value: &CapabilityValue,
            _virtual_path: &str,
            page: PageRequest,
            _cancellation: &CancellationToken,
        ) -> CapabilityResult<Page<VirtualEntry>> {
            Ok(Page::from_vec(
                vec![
                    VirtualEntry::leaf("Desktop"),
                    VirtualEntry::leaf("Downloads"),
                ],
                page,
            ))
        }

        fn read_virtual(
            &self,
            _parent_path: &str,
            virtual_path: &str,
            _cancellation: &CancellationToken,
        ) -> CapabilityResult<ResourceContent> {
            Ok(ResourceContent::Text {
                text: virtual_path.to_string(),
                media_type: None,
            })
        }

        fn action_ids(&self, _path: &str, _value: &CapabilityValue) -> Vec<String> {
            vec!["shellbag.explain".to_string()]
        }

        fn virtual_action_ids(&self, _parent_path: &str, virtual_path: &str) -> Vec<String> {
            if virtual_path == "Desktop" {
                vec!["shellbag.explain_child".to_string()]
            } else {
                Vec::new()
            }
        }
    }

    #[test]
    fn inject_hook_children_appends_virtual_entries() {
        let hooks: Vec<Box<dyn ProviderHook>> = vec![Box::new(MockShellbagHook)];
        let mut children = vec![ResourceEntry {
            id: ResourceId::new("registry", r"HKCU\Shell\BagMRU\0\Sub"),
            name: "Sub".to_string(),
            kind: ResourceKind::Container,
            description: None,
        }];
        let path = r"HKCU\Shell\BagMRU\0";
        let value = CapabilityValue::Bytes(vec![0xDE, 0xAD]);
        inject_hook_children(&mut children, &hooks, "registry", path, &value);
        assert_eq!(children.len(), 2);
        assert_eq!(children[1].name, "[shellbag]");
        assert_eq!(children[1].id.path, r"HKCU\Shell\BagMRU\0\[shellbag]");
        assert_eq!(children[1].kind, ResourceKind::Virtual);

        // Value inspection gates injection.
        let mut none = Vec::new();
        inject_hook_children(&mut none, &hooks, "registry", path, &CapabilityValue::Null);
        assert!(none.is_empty());
    }

    #[test]
    fn collect_hook_actions_gates_on_matches_path_and_value() {
        let hooks: Vec<Box<dyn ProviderHook>> = vec![Box::new(MockShellbagHook)];
        let matching_path = r"HKCU\Shell\BagMRU\0";
        let matching_value = CapabilityValue::Bytes(vec![0xDE, 0xAD]);
        assert_eq!(
            collect_hook_actions(&hooks, matching_path, &matching_value),
            vec!["shellbag.explain".to_string()]
        );

        // matches_path fails
        assert!(collect_hook_actions(&hooks, "HKCU\\Other", &matching_value).is_empty());
        // matches_value fails (not Bytes)
        assert!(collect_hook_actions(&hooks, matching_path, &CapabilityValue::Null).is_empty());
    }

    fn hooked_fs() -> HookedProvider<VfsProvider> {
        let fs = InMemoryVirtualFileSystem::new()
            .with_file("Shell/BagMRU/0", vec![0xFFu8, 0x00, 0x01])
            .with_file("Shell/BagMRU/1", b"text value".to_vec())
            .with_file("Shell/[shellbag]/real.txt", b"a real file".to_vec());
        HookedProvider::new(VfsProvider::new(Arc::new(fs)).with_resource_id("fs"))
            .with_hook(MockShellbagHook)
            .unwrap()
    }

    #[test]
    fn hooked_provider_serves_a_multi_level_virtual_namespace() {
        let provider = hooked_fs();
        let cancel = CancellationToken::new();

        // The binary file matches (value inspection) and lists its hook root.
        let children = provider.children("Shell/BagMRU/0", &cancel).unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(
            children[0].id,
            ResourceId::new("fs", "Shell/BagMRU/0/[shellbag]")
        );

        let root = provider
            .children("Shell/BagMRU/0/[shellbag]", &cancel)
            .unwrap();
        let names: Vec<&str> = root.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Desktop", "Downloads"]);
        assert_eq!(root[0].id.path, "Shell/BagMRU/0/[shellbag]/Desktop");

        assert_eq!(
            provider
                .read("Shell/BagMRU/0/[shellbag]/Desktop/Deeper", &cancel)
                .unwrap(),
            ResourceContent::Text {
                text: "Desktop/Deeper".to_string(),
                media_type: None,
            }
        );
        assert_eq!(
            provider
                .actions("Shell/BagMRU/0/[shellbag]/Desktop", &cancel)
                .unwrap(),
            vec!["shellbag.explain_child".to_string()]
        );
        assert_eq!(
            provider.actions("Shell/BagMRU/0", &cancel).unwrap(),
            vec!["shellbag.explain".to_string()]
        );
    }

    #[test]
    fn hooked_provider_pages_real_children_then_hook_roots() {
        let provider = hooked_fs();
        let cancel = CancellationToken::new();
        let all = provider.children("Shell/BagMRU/0", &cancel).unwrap();
        let page = provider
            .children_page("Shell/BagMRU/0", PageRequest::new(0, 1), &cancel)
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.entries, all);
        assert_eq!(page.next_offset, None);

        let virtual_page = provider
            .children_page("Shell/BagMRU/0/[shellbag]", PageRequest::new(1, 5), &cancel)
            .unwrap();
        assert_eq!(virtual_page.total, 2);
        assert_eq!(virtual_page.entries.len(), 1);
        assert_eq!(virtual_page.entries[0].name, "Downloads");

        // A node no hook matches keeps the inner provider's listing and paging.
        let directory = provider
            .children_page("Shell", PageRequest::new(0, 10), &cancel)
            .unwrap();
        let names: Vec<&str> = directory.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["BagMRU", "[shellbag]"]);
    }

    #[test]
    fn bracketed_segment_of_a_non_matching_node_is_not_found() {
        let provider = hooked_fs();
        let cancel = CancellationToken::new();
        // "Shell/BagMRU" passes `matches_path` but is a directory, so it has
        // no value to match: its hook namespace does not exist.
        let err = provider
            .children("Shell/BagMRU/[shellbag]", &cancel)
            .expect_err("hook namespace must be gated by matches_value");
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);
        // "Shell" fails `matches_path`. A registered hook's segment always
        // means that hook, so the real directory "Shell/[shellbag]" is
        // shadowed: hook names must be distinctive.
        let err = provider.children("Shell/[shellbag]", &cancel).unwrap_err();
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);
        let err = provider
            .read("Shell/Other/[shellbag]/Desktop", &cancel)
            .unwrap_err();
        assert_eq!(err.kind, CapabilityErrorKind::NotFound);
    }

    #[test]
    fn unregistered_bracketed_segment_is_a_real_path() {
        let fs = InMemoryVirtualFileSystem::new().with_file("dir/[other]/file.txt", b"x".to_vec());
        let provider = HookedProvider::new(VfsProvider::new(Arc::new(fs)))
            .with_hook(MockShellbagHook)
            .unwrap();
        let cancel = CancellationToken::new();
        let entries = provider.children("dir/[other]", &cancel).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "file.txt");
    }

    #[test]
    fn hook_names_must_be_unique_and_path_safe() {
        let provider =
            HookedProvider::new(VfsProvider::new(Arc::new(InMemoryVirtualFileSystem::new())))
                .with_hook(MockShellbagHook)
                .unwrap();
        let err = provider.with_hook(MockShellbagHook).err().unwrap();
        assert_eq!(err.kind, CapabilityErrorKind::Conflict);

        for name in ["", "a/b", "a\\b", "[x]"] {
            let err =
                HookedProvider::new(VfsProvider::new(Arc::new(InMemoryVirtualFileSystem::new())))
                    .with_hook(TestingProviderHook::new(name))
                    .err()
                    .unwrap();
            assert_eq!(err.kind, CapabilityErrorKind::InvalidInput, "{name:?}");
        }
    }
}
