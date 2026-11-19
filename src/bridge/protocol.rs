use crate::capabilities::PageRequest;
use crate::core::cancel::CancellationToken;

// ============================================================================
// BridgeRequest
// ============================================================================

/// Requests sent from `BridgeClient` to the `ForensicBridge` worker thread.
///
/// `provider` is a provider's stable ID (its
/// [`crate::capabilities::ResourceProviderDescriptor::id`], e.g. `"registry"`
/// or `"filesystem"`), not its title. All requests except `ListProviders` and
/// `Shutdown` carry a `CancellationToken` so callers can abort long-running
/// operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum BridgeRequest {
    /// List the providers the bridge's access context may discover.
    ListProviders,

    /// List one page of the children of a node.
    ///
    /// A `limit` of `u64::MAX` returns all children from `offset` onwards
    /// (use with caution on large trees).
    Children {
        provider: String,
        path: String,
        page: PageRequest,
        cancel: CancellationToken,
    },

    /// Read a node's content.
    Read {
        provider: String,
        path: String,
        cancel: CancellationToken,
    },

    /// Get metadata about a node.
    Metadata {
        provider: String,
        path: String,
        cancel: CancellationToken,
    },

    /// List the registered tool IDs applicable to a node.
    Actions {
        provider: String,
        path: String,
        cancel: CancellationToken,
    },

    /// Shut down the bridge worker thread.
    Shutdown,
}
