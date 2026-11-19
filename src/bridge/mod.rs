//! Threaded channel transport over capability resources, for UI clients.
//!
//! [`server::ForensicBridgeBuilder`] takes [`ResourceProvider`]s (optionally
//! wrapped in a [`crate::capabilities::hooks::HookedProvider`]), tools, an
//! [`crate::capabilities::AccessPolicy`] and the trusted
//! [`crate::capabilities::AccessContext`] the bridge acts as, and spawns a
//! worker thread that owns the resulting
//! [`crate::capabilities::CapabilityRegistry`]. Every request is answered
//! through the policy-checked [`crate::capabilities::ScopedCapabilityRegistry`],
//! so a UI sees exactly what an MCP-style server scoped to the same context
//! would. [`client::BridgeClient`] is the cloneable, blocking handle to it.
//!
//! There is no bridge-specific provider or value type: the bridge speaks
//! [`ResourceEntry`], [`ResourceContent`], [`ResourceMetadata`] and
//! [`CapabilityError`]. Responses name what they answer with a [`ResourceId`]
//! (provider ID + path).
//!
//! [`ResourceProvider`]: crate::capabilities::ResourceProvider

pub mod client;
pub mod protocol;
pub mod server;

use crate::capabilities::{
    CapabilityError, Page, ResourceContent, ResourceEntry, ResourceId, ResourceMetadata,
    ResourceProviderDescriptor,
};

// ============================================================================
// BridgeResponse
// ============================================================================

/// Response from the bridge worker to a [`client::BridgeClient`].
///
/// `origin` is the provider ID and path the request named. Errors are the
/// scoped registry's: a provider or path the policy hides is `NotFound`, the
/// same as a missing one.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum BridgeResponse {
    /// The providers the bridge's access context may discover.
    Providers(Vec<ResourceProviderDescriptor>),
    /// One page of a node's authorized children.
    Children {
        origin: ResourceId,
        page: Page<ResourceEntry>,
    },
    /// A node's content.
    Content {
        origin: ResourceId,
        content: ResourceContent,
    },
    /// A node's metadata.
    Metadata {
        origin: ResourceId,
        metadata: ResourceMetadata,
    },
    /// IDs of the registered, discoverable tools that apply to a node.
    Actions {
        origin: ResourceId,
        actions: Vec<String>,
    },
    /// The worker acknowledged a shutdown request and stopped.
    Stopped,
    /// The request failed.
    Error(CapabilityError),
}
