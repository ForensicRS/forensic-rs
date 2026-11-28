use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender};
use std::thread;

use crate::capabilities::{
    AccessContext, AccessPolicy, AllowAllPolicy, CapabilityError, CapabilityErrorKind,
    CapabilityRegistry, CapabilityResult, ForensicTool, ResourceId, ResourceProvider,
    ScopedCapabilityRegistry,
};

use super::BridgeResponse;
use super::client::BridgeClient;
use super::protocol::BridgeRequest;

// ============================================================================
// ForensicBridge
// ============================================================================

pub(crate) type RequestChannel = (BridgeRequest, SyncSender<BridgeResponse>);

/// A multi-provider forensic data bridge.
///
/// Runs a dedicated worker thread that owns a [`CapabilityRegistry`] and
/// answers every request through the registry scoped to the bridge's
/// [`AccessContext`]. Callers interact through a [`BridgeClient`] handle which
/// can be cloned freely across threads.
///
/// # Example
///
/// ```rust
/// use std::sync::Arc;
/// use forensic_rs::bridge::server::ForensicBridgeBuilder;
/// use forensic_rs::capabilities::RegistryProvider;
/// use forensic_rs::utils::testing::TestingRegistry;
///
/// let client = ForensicBridgeBuilder::new()
///     .add_provider(RegistryProvider::new(Arc::new(TestingRegistry::new())))
///     .spawn()
///     .unwrap();
///
/// let providers = client.list_providers().unwrap();
/// assert_eq!(providers[0].id, "registry");
/// let hives = client.children("registry", "").unwrap();
/// assert_eq!(hives.entries[0].name, "HKEY_LOCAL_MACHINE");
/// client.shutdown().unwrap();
/// ```
pub struct ForensicBridge {
    registry: CapabilityRegistry,
    context: AccessContext,
    rx: Receiver<RequestChannel>,
}

impl ForensicBridge {
    fn run(self) {
        let scoped = self.registry.scope(self.context.clone());
        // Ends when every client handle is dropped, or on `Shutdown`.
        while let Ok((request, response_tx)) = self.rx.recv() {
            let stop = matches!(request, BridgeRequest::Shutdown);
            let response = answer(&scoped, request);
            if response_tx.send(response).is_err() {
                crate::trace!("[ForensicBridge] client stopped waiting for a response");
            }
            if stop {
                break;
            }
        }
    }
}

fn answer(scoped: &ScopedCapabilityRegistry<'_>, request: BridgeRequest) -> BridgeResponse {
    let result = match request {
        BridgeRequest::Shutdown => Ok(BridgeResponse::Stopped),
        BridgeRequest::ListProviders => {
            Ok(BridgeResponse::Providers(scoped.list_resource_providers()))
        }
        BridgeRequest::Children {
            provider,
            path,
            page,
            cancel,
        } => scoped
            .list_resources(&provider, &path, page, &cancel)
            .map(|page| BridgeResponse::Children {
                origin: ResourceId::new(provider, path),
                page,
            }),
        BridgeRequest::Read {
            provider,
            path,
            cancel,
        } => {
            let origin = ResourceId::new(provider, path);
            scoped
                .read_resource(&origin, &cancel)
                .map(|content| BridgeResponse::Content { origin, content })
        }
        BridgeRequest::Metadata {
            provider,
            path,
            cancel,
        } => {
            let origin = ResourceId::new(provider, path);
            scoped
                .resource_metadata(&origin, &cancel)
                .map(|metadata| BridgeResponse::Metadata { origin, metadata })
        }
        BridgeRequest::Actions {
            provider,
            path,
            cancel,
        } => scoped
            .list_node_actions(&provider, &path, &cancel)
            .map(|tools| BridgeResponse::Actions {
                origin: ResourceId::new(provider, path),
                actions: tools.into_iter().map(|tool| tool.id).collect(),
            }),
    };
    result.unwrap_or_else(BridgeResponse::Error)
}

// ============================================================================
// ForensicBridgeBuilder
// ============================================================================

/// Builder for `ForensicBridge`.
///
/// Add providers (and the tools their node actions refer to), optionally set
/// the policy and access context, then call `spawn()` to start the worker and
/// get a `BridgeClient`.
///
/// Defaults: [`AllowAllPolicy`] (a trusted, local UI) and the access context
/// `AccessContext::new("forensic-bridge", "local")`. A bridge serving anything
/// less trusted must set a real policy and the caller's own context.
pub struct ForensicBridgeBuilder {
    policy: Arc<dyn AccessPolicy>,
    context: AccessContext,
    providers: Vec<Arc<dyn ResourceProvider>>,
    tools: Vec<Arc<dyn ForensicTool>>,
    channel_capacity: usize,
}

impl Default for ForensicBridgeBuilder {
    fn default() -> Self {
        Self {
            policy: Arc::new(AllowAllPolicy),
            context: AccessContext::new("forensic-bridge", "local"),
            providers: Vec::new(),
            tools: Vec::new(),
            channel_capacity: 64,
        }
    }
}

impl ForensicBridgeBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a provider. Its descriptor ID is the name clients address it by.
    pub fn add_provider(self, provider: impl ResourceProvider + 'static) -> Self {
        self.add_shared_provider(Arc::new(provider))
    }

    /// Register a provider that is shared with something else (an MCP
    /// server's registry, another bridge).
    pub fn add_shared_provider(mut self, provider: Arc<dyn ResourceProvider>) -> Self {
        self.providers.push(provider);
        self
    }

    /// Register a tool, so node actions naming it are reported.
    pub fn add_tool(mut self, tool: Arc<dyn ForensicTool>) -> Self {
        self.tools.push(tool);
        self
    }

    /// Set the access policy every request is checked against.
    pub fn with_policy(mut self, policy: Arc<dyn AccessPolicy>) -> Self {
        self.policy = policy;
        self
    }

    /// Set the trusted access context the bridge acts as.
    pub fn with_access_context(mut self, context: AccessContext) -> Self {
        self.context = context;
        self
    }

    /// Set how many requests may queue before a client blocks (default: 64).
    pub fn channel_capacity(mut self, cap: usize) -> Self {
        self.channel_capacity = cap;
        self
    }

    /// Spawn the bridge worker thread and return a `BridgeClient`.
    ///
    /// Fails with `Conflict` when two providers or two tools share an ID, and
    /// with `Unavailable` when the worker thread cannot be started.
    pub fn spawn(self) -> CapabilityResult<BridgeClient> {
        let mut registry = CapabilityRegistry::new(self.policy);
        for provider in self.providers {
            registry.register_resource_provider(provider)?;
        }
        for tool in self.tools {
            registry.register_tool(tool)?;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<RequestChannel>(self.channel_capacity);
        let bridge = ForensicBridge {
            registry,
            context: self.context,
            rx,
        };
        thread::Builder::new()
            .name("forensic-bridge".to_string())
            .spawn(move || bridge.run())
            .map_err(|error| {
                CapabilityError::new(
                    CapabilityErrorKind::Unavailable,
                    format!("failed to spawn the forensic bridge worker: {error}"),
                )
            })?;
        Ok(BridgeClient::new(tx))
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use super::*;
    use crate::capabilities::{
        AccessDecision, AccessRequest, CapabilityValue, DenyAllPolicy, InvocationContext, Page,
        PageRequest, ResourceContent, ResourceEntry, ResourceKind, ResourceMetadata,
        ResourceProviderDescriptor, ToolDescriptor, ToolHints, ToolResult, ValueSchema,
    };
    use crate::core::cancel::CancellationToken;

    // Minimal in-memory provider for testing
    struct StaticProvider {
        descriptor: ResourceProviderDescriptor,
        children_map: BTreeMap<String, Vec<(String, ResourceKind)>>,
        values: BTreeMap<String, CapabilityValue>,
        actions: Vec<String>,
    }

    impl StaticProvider {
        fn new(id: &str) -> Self {
            Self {
                descriptor: ResourceProviderDescriptor {
                    id: id.to_string(),
                    title: id.to_string(),
                    description: "static test provider".to_string(),
                },
                children_map: BTreeMap::new(),
                values: BTreeMap::new(),
                actions: Vec::new(),
            }
        }

        fn with_children(mut self, path: &str, entries: Vec<(&str, ResourceKind)>) -> Self {
            self.children_map.insert(
                path.to_string(),
                entries
                    .into_iter()
                    .map(|(n, t)| (n.to_string(), t))
                    .collect(),
            );
            self
        }

        fn with_value(mut self, path: &str, value: CapabilityValue) -> Self {
            self.values.insert(path.to_string(), value);
            self
        }

        fn with_action(mut self, id: &str) -> Self {
            self.actions.push(id.to_string());
            self
        }
    }

    impl ResourceProvider for StaticProvider {
        fn descriptor(&self) -> &ResourceProviderDescriptor {
            &self.descriptor
        }

        fn children(
            &self,
            path: &str,
            _cancel: &CancellationToken,
        ) -> CapabilityResult<Vec<ResourceEntry>> {
            Ok(self
                .children_map
                .get(path)
                .map(Vec::as_slice)
                .unwrap_or(&[])
                .iter()
                .map(|(name, kind)| ResourceEntry {
                    id: ResourceId::new(self.descriptor.id.clone(), name.clone()),
                    name: name.clone(),
                    kind: *kind,
                    description: None,
                })
                .collect())
        }

        fn read(
            &self,
            path: &str,
            _cancel: &CancellationToken,
        ) -> CapabilityResult<ResourceContent> {
            self.values
                .get(path)
                .cloned()
                .map(|value| ResourceContent::Structured {
                    value,
                    media_type: None,
                })
                .ok_or_else(CapabilityError::not_found)
        }

        fn metadata(
            &self,
            _path: &str,
            _cancel: &CancellationToken,
        ) -> CapabilityResult<ResourceMetadata> {
            Ok(ResourceMetadata {
                size: Some(7),
                ..ResourceMetadata::default()
            })
        }

        fn actions(
            &self,
            _path: &str,
            _cancel: &CancellationToken,
        ) -> CapabilityResult<Vec<String>> {
            Ok(self.actions.clone())
        }
    }

    struct NoopTool(ToolDescriptor);

    impl ForensicTool for NoopTool {
        fn descriptor(&self) -> &ToolDescriptor {
            &self.0
        }

        fn invoke(
            &self,
            _input: CapabilityValue,
            _context: &InvocationContext,
        ) -> CapabilityResult<ToolResult> {
            Ok(ToolResult::structured(CapabilityValue::Null))
        }
    }

    fn tool(id: &str) -> Arc<dyn ForensicTool> {
        Arc::new(NoopTool(ToolDescriptor {
            id: id.to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            title: id.to_string(),
            description: "noop".to_string(),
            input_schema: ValueSchema::Any,
            output_schema: None,
            hints: ToolHints::default(),
        }))
    }

    #[test]
    fn bridge_list_providers() {
        let client = ForensicBridgeBuilder::new()
            .add_provider(StaticProvider::new("alpha"))
            .add_provider(StaticProvider::new("beta"))
            .spawn()
            .unwrap();

        let providers = client.list_providers().unwrap();
        let ids: Vec<&str> = providers.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["alpha", "beta"]);
        client.shutdown().unwrap();
    }

    #[test]
    fn bridge_children_and_read() {
        let provider = StaticProvider::new("test")
            .with_children(
                "",
                vec![
                    ("root_key", ResourceKind::Container),
                    ("root_value", ResourceKind::Leaf),
                ],
            )
            .with_value("root_key/value", CapabilityValue::U64(99));

        let client = ForensicBridgeBuilder::new()
            .add_provider(provider)
            .spawn()
            .unwrap();

        let page = client.children("test", "").unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.entries[0].name, "root_key");

        let second = client.children_page("test", "", 1, 1).unwrap();
        assert_eq!(second.total, 2);
        assert_eq!(second.entries[0].name, "root_value");
        assert_eq!(second.next_offset, None);

        let content = client.read("test", "root_key/value").unwrap();
        assert_eq!(
            content,
            ResourceContent::Structured {
                value: CapabilityValue::U64(99),
                media_type: None,
            }
        );
        assert_eq!(client.metadata("test", "root_key").unwrap().size, Some(7));

        match client
            .request(BridgeRequest::Read {
                provider: "test".to_string(),
                path: "root_key/value".to_string(),
                cancel: CancellationToken::new(),
            })
            .unwrap()
        {
            BridgeResponse::Content { origin, .. } => {
                assert_eq!(origin, ResourceId::new("test", "root_key/value"))
            }
            other => panic!("unexpected response: {other:?}"),
        }

        client.shutdown().unwrap();
    }

    #[test]
    fn bridge_unknown_provider_returns_not_found() {
        let client = ForensicBridgeBuilder::new()
            .add_provider(StaticProvider::new("registry"))
            .spawn()
            .unwrap();

        let error = client.children("no-such-provider", "").unwrap_err();
        assert_eq!(error, CapabilityError::not_found());
        client.shutdown().unwrap();
    }

    #[test]
    fn bridge_answers_through_the_access_policy() {
        struct HidePrivate;
        impl AccessPolicy for HidePrivate {
            fn evaluate(
                &self,
                _context: &AccessContext,
                request: &AccessRequest<'_>,
            ) -> AccessDecision {
                match (request.kind, request.target) {
                    (_, Some(target)) if target.starts_with("private") => AccessDecision::Deny,
                    _ => AccessDecision::Allow,
                }
            }
        }
        let provider = StaticProvider::new("test")
            .with_children(
                "",
                vec![
                    ("private", ResourceKind::Leaf),
                    ("public", ResourceKind::Leaf),
                ],
            )
            .with_value("private", CapabilityValue::U64(1));
        let client = ForensicBridgeBuilder::new()
            .with_policy(Arc::new(HidePrivate))
            .add_provider(provider)
            .spawn()
            .unwrap();

        let page = client.children("test", "").unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.entries[0].name, "public");
        assert_eq!(
            client.read("test", "private").unwrap_err(),
            CapabilityError::not_found()
        );
        client.shutdown().unwrap();

        let denied = ForensicBridgeBuilder::new()
            .with_policy(Arc::new(DenyAllPolicy))
            .add_provider(StaticProvider::new("test"))
            .spawn()
            .unwrap();
        assert!(denied.list_providers().unwrap().is_empty());
        denied.shutdown().unwrap();
    }

    #[test]
    fn bridge_actions_report_only_registered_tools() {
        let provider = StaticProvider::new("test")
            .with_action("known.tool")
            .with_action("unregistered.tool");
        let client = ForensicBridgeBuilder::new()
            .add_provider(provider)
            .add_tool(tool("known.tool"))
            .spawn()
            .unwrap();
        assert_eq!(
            client.actions("test", "node").unwrap(),
            vec!["known.tool".to_string()]
        );
        client.shutdown().unwrap();
    }

    #[test]
    fn bridge_rejects_duplicate_provider_ids() {
        let error = ForensicBridgeBuilder::new()
            .add_provider(StaticProvider::new("same"))
            .add_provider(StaticProvider::new("same"))
            .spawn()
            .err()
            .unwrap();
        assert_eq!(error.kind, CapabilityErrorKind::Conflict);
    }

    #[test]
    fn cancelled_children_request_reports_cancelled() {
        let client = ForensicBridgeBuilder::new()
            .add_provider(StaticProvider::new("test"))
            .spawn()
            .unwrap();
        let (cancel, receiver) = client.children_cancellable("test", "", 0, 10).unwrap();
        cancel.cancel();
        // The worker may already have answered before the cancel landed.
        match receiver.recv_timeout(Duration::from_secs(5)).unwrap() {
            BridgeResponse::Error(error) => assert_eq!(error.kind, CapabilityErrorKind::Cancelled),
            BridgeResponse::Children { page, .. } => {
                assert_eq!(page, Page::from_vec(Vec::new(), PageRequest::new(0, 10)))
            }
            other => panic!("unexpected response: {other:?}"),
        }
        client.shutdown().unwrap();
        // A stopped worker refuses further requests.
        let start = std::time::Instant::now();
        loop {
            match client.list_providers() {
                Err(error) => {
                    assert_eq!(error.kind, CapabilityErrorKind::Unavailable);
                    break;
                }
                Ok(_) if start.elapsed() < Duration::from_secs(5) => std::thread::yield_now(),
                Ok(_) => panic!("bridge still answering after shutdown"),
            }
        }
    }

    #[test]
    fn client_timeout_applies_to_convenience_calls() {
        let client = ForensicBridgeBuilder::new()
            .add_provider(StaticProvider::new("test"))
            .spawn()
            .unwrap()
            .with_timeout(Duration::from_secs(5));
        assert_eq!(client.list_providers().unwrap().len(), 1);
        client.shutdown().unwrap();
    }
}
