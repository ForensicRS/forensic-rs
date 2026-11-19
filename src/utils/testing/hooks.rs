use std::collections::BTreeMap;

use crate::capabilities::hooks::{ProviderHook, VirtualEntry};
use crate::capabilities::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, CapabilityValue, Page, PageRequest,
    ResourceContent,
};
use crate::core::cancel::CancellationToken;

type PathPredicate = Box<dyn Fn(&str) -> bool + Send + Sync>;
type ValuePredicate = Box<dyn Fn(&str, &CapabilityValue) -> bool + Send + Sync>;

/// Parameterized, public mock of [`ProviderHook`] for hook/provider testing.
///
/// By default matches every path and value, has no children, and no reads —
/// configure it with the builder methods for the specific matching/content
/// behavior a test needs, then attach it with
/// [`crate::capabilities::hooks::HookedProvider`].
pub struct TestingProviderHook {
    name: String,
    path_predicate: PathPredicate,
    value_predicate: ValuePredicate,
    children: BTreeMap<String, Vec<VirtualEntry>>,
    reads: BTreeMap<String, ResourceContent>,
    actions: Vec<String>,
    virtual_actions: BTreeMap<String, Vec<String>>,
}

impl TestingProviderHook {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            path_predicate: Box::new(|_| true),
            value_predicate: Box::new(|_, _| true),
            children: BTreeMap::new(),
            reads: BTreeMap::new(),
            actions: Vec::new(),
            virtual_actions: BTreeMap::new(),
        }
    }

    pub fn matching_path(
        mut self,
        predicate: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.path_predicate = Box::new(predicate);
        self
    }

    pub fn matching_value(
        mut self,
        predicate: impl Fn(&str, &CapabilityValue) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.value_predicate = Box::new(predicate);
        self
    }

    /// Register a virtual child at `at` (the hook's own virtual-path namespace,
    /// `""` for the hook's root).
    pub fn with_child(mut self, at: &str, entry: VirtualEntry) -> Self {
        self.children.entry(at.to_string()).or_default().push(entry);
        self
    }

    /// Content returned by `read_virtual` at a given virtual path.
    pub fn with_read(mut self, virtual_path: impl Into<String>, content: ResourceContent) -> Self {
        self.reads.insert(virtual_path.into(), content);
        self
    }

    /// Action IDs returned by `action_ids` for a matched real node.
    pub fn with_action(mut self, id: impl Into<String>) -> Self {
        self.actions.push(id.into());
        self
    }

    /// Action IDs returned by `virtual_action_ids` at a given virtual path.
    pub fn with_virtual_action(mut self, at: &str, id: impl Into<String>) -> Self {
        self.virtual_actions
            .entry(at.to_string())
            .or_default()
            .push(id.into());
        self
    }
}

impl ProviderHook for TestingProviderHook {
    fn name(&self) -> &str {
        &self.name
    }

    fn matches_path(&self, path: &str) -> bool {
        (self.path_predicate)(path)
    }

    fn matches_value(&self, path: &str, value: &CapabilityValue) -> bool {
        (self.value_predicate)(path, value)
    }

    fn virtual_children(
        &self,
        _parent_path: &str,
        _parent_value: &CapabilityValue,
        virtual_path: &str,
        page: PageRequest,
        _cancellation: &CancellationToken,
    ) -> CapabilityResult<Page<VirtualEntry>> {
        let all = self.children.get(virtual_path).cloned().unwrap_or_default();
        Ok(Page::from_vec(all, page))
    }

    fn read_virtual(
        &self,
        _parent_path: &str,
        virtual_path: &str,
        _cancellation: &CancellationToken,
    ) -> CapabilityResult<ResourceContent> {
        self.reads.get(virtual_path).cloned().ok_or_else(|| {
            CapabilityError::new(
                CapabilityErrorKind::NotFound,
                format!("no read configured for '{virtual_path}'"),
            )
        })
    }

    fn action_ids(&self, _path: &str, _value: &CapabilityValue) -> Vec<String> {
        self.actions.clone()
    }

    fn virtual_action_ids(&self, _parent_path: &str, virtual_path: &str) -> Vec<String> {
        self.virtual_actions
            .get(virtual_path)
            .cloned()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::Text;

    fn all() -> PageRequest {
        PageRequest::new(0, 10)
    }

    #[test]
    fn default_matches_everything() {
        let hook = TestingProviderHook::new("test");
        assert!(hook.matches_path("anything"));
        assert!(hook.matches_value("anything", &CapabilityValue::Null));
    }

    #[test]
    fn matching_path_and_value_can_be_narrowed() {
        let hook = TestingProviderHook::new("shellbag")
            .matching_path(|p| p.contains("BagMRU"))
            .matching_value(|_, v| matches!(v, CapabilityValue::Bytes(_)));
        assert!(hook.matches_path("HKCU\\BagMRU\\0"));
        assert!(!hook.matches_path("HKCU\\Other"));
        assert!(hook.matches_value("x", &CapabilityValue::Bytes(vec![1])));
        assert!(!hook.matches_value("x", &CapabilityValue::Null));
    }

    #[test]
    fn configured_children_and_reads_are_served() {
        let cancel = CancellationToken::new();
        let hook = TestingProviderHook::new("shellbag")
            .with_child("", VirtualEntry::leaf("Desktop"))
            .with_read(
                "Desktop",
                ResourceContent::Structured {
                    value: CapabilityValue::Text(Text::Borrowed("C:\\Desktop")),
                    media_type: None,
                },
            );

        let page = hook
            .virtual_children("parent", &CapabilityValue::Null, "", all(), &cancel)
            .unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.entries.len(), 1);

        let content = hook.read_virtual("parent", "Desktop", &cancel).unwrap();
        assert!(matches!(
            content,
            ResourceContent::Structured {
                value: CapabilityValue::Text(_),
                ..
            }
        ));
        assert!(hook.read_virtual("parent", "missing", &cancel).is_err());
    }

    #[test]
    fn nested_children_are_keyed_by_virtual_path() {
        let cancel = CancellationToken::new();
        let hook = TestingProviderHook::new("shellbag")
            .with_child("", VirtualEntry::leaf("Desktop"))
            .with_child("Desktop", VirtualEntry::leaf("SubFolder"));

        let root = hook
            .virtual_children("parent", &CapabilityValue::Null, "", all(), &cancel)
            .unwrap();
        assert_eq!(root.total, 1);
        assert_eq!(root.entries[0].name, "Desktop");

        let nested = hook
            .virtual_children("parent", &CapabilityValue::Null, "Desktop", all(), &cancel)
            .unwrap();
        assert_eq!(nested.total, 1);
        assert_eq!(nested.entries[0].name, "SubFolder");

        let empty = hook
            .virtual_children(
                "parent",
                &CapabilityValue::Null,
                "NoSuchPath",
                all(),
                &cancel,
            )
            .unwrap();
        assert_eq!(empty.total, 0);
        assert!(empty.entries.is_empty());
    }

    #[test]
    fn configured_actions_are_served() {
        let hook = TestingProviderHook::new("shellbag")
            .with_action("shellbag.explain")
            .with_virtual_action("Desktop", "shellbag.explain_child");

        assert_eq!(
            hook.action_ids("parent", &CapabilityValue::Null),
            vec!["shellbag.explain".to_string()]
        );
        assert_eq!(
            hook.virtual_action_ids("parent", "Desktop"),
            vec!["shellbag.explain_child".to_string()]
        );
        assert!(hook.virtual_action_ids("parent", "Downloads").is_empty());
    }
}
