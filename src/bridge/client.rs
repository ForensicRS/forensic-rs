use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::Duration;

use crate::capabilities::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, Page, PageRequest, ResourceContent,
    ResourceEntry, ResourceMetadata, ResourceProviderDescriptor,
};
use crate::core::cancel::CancellationToken;

use super::BridgeResponse;
use super::protocol::BridgeRequest;
use super::server::RequestChannel;

/// Page size of [`BridgeClient::children`].
pub const DEFAULT_PAGE_SIZE: u64 = 100;

// ============================================================================
// BridgeClient
// ============================================================================

/// Thread-safe handle to the `ForensicBridge` worker.
///
/// Each clone owns an independent sender, so multiple UI threads can issue
/// concurrent requests without coordination. Convenience calls block until the
/// worker answers, or until the timeout set with [`Self::with_timeout`]; they
/// return the scoped registry's own [`CapabilityError`] on failure, and
/// `Unavailable` when the worker is gone or does not answer in time.
///
/// # Non-blocking variant
///
/// [`Self::children_cancellable`] returns `(CancellationToken, Receiver<...>)`
/// immediately. The caller can cancel the operation before the response
/// arrives.
#[derive(Clone)]
pub struct BridgeClient {
    tx: SyncSender<RequestChannel>,
    timeout: Option<Duration>,
}

impl BridgeClient {
    pub(crate) fn new(tx: SyncSender<RequestChannel>) -> Self {
        Self { tx, timeout: None }
    }

    /// A handle whose convenience calls give up after `timeout`.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    // ------------------------------------------------------------------ raw

    /// Send a request and block until a response arrives (or the handle's
    /// timeout elapses, when one is set).
    pub fn request(&self, req: BridgeRequest) -> CapabilityResult<BridgeResponse> {
        match self.timeout {
            Some(timeout) => self.request_timeout(req, timeout),
            None => self.send(req)?.recv().map_err(|_| worker_dropped()),
        }
    }

    /// Send a request and block up to `timeout` for a response.
    pub fn request_timeout(
        &self,
        req: BridgeRequest,
        timeout: Duration,
    ) -> CapabilityResult<BridgeResponse> {
        self.send(req)?.recv_timeout(timeout).map_err(|error| {
            CapabilityError::new(
                CapabilityErrorKind::Unavailable,
                format!("bridge response not received: {error}"),
            )
        })
    }

    fn send(&self, req: BridgeRequest) -> CapabilityResult<Receiver<BridgeResponse>> {
        let (resp_tx, resp_rx) = sync_channel(1);
        self.tx.send((req, resp_tx)).map_err(|_| worker_stopped())?;
        Ok(resp_rx)
    }

    // ------------------------------------------------------------------ convenience: providers

    /// The providers this bridge's access context may discover.
    pub fn list_providers(&self) -> CapabilityResult<Vec<ResourceProviderDescriptor>> {
        match self.request(BridgeRequest::ListProviders)? {
            BridgeResponse::Providers(providers) => Ok(providers),
            other => Err(unexpected(other)),
        }
    }

    // ------------------------------------------------------------------ convenience: children

    /// First page ([`DEFAULT_PAGE_SIZE`] entries) of a node's children.
    pub fn children(&self, provider: &str, path: &str) -> CapabilityResult<Page<ResourceEntry>> {
        self.children_page(provider, path, 0, DEFAULT_PAGE_SIZE)
    }

    /// One page of a node's children.
    pub fn children_page(
        &self,
        provider: &str,
        path: &str,
        offset: u64,
        limit: u64,
    ) -> CapabilityResult<Page<ResourceEntry>> {
        match self.request(children_request(
            provider,
            path,
            offset,
            limit,
            CancellationToken::new(),
        ))? {
            BridgeResponse::Children { page, .. } => Ok(page),
            other => Err(unexpected(other)),
        }
    }

    /// Non-blocking children request.
    ///
    /// Returns `(token, receiver)` immediately. Call `token.cancel()` to abort;
    /// the response is then `BridgeResponse::Error` with kind `Cancelled`
    /// unless the worker already answered.
    pub fn children_cancellable(
        &self,
        provider: &str,
        path: &str,
        offset: u64,
        limit: u64,
    ) -> CapabilityResult<(CancellationToken, Receiver<BridgeResponse>)> {
        let cancel = CancellationToken::new();
        let receiver = self.send(children_request(
            provider,
            path,
            offset,
            limit,
            cancel.clone(),
        ))?;
        Ok((cancel, receiver))
    }

    // ------------------------------------------------------------------ convenience: read / metadata

    /// Read a node's content.
    pub fn read(&self, provider: &str, path: &str) -> CapabilityResult<ResourceContent> {
        match self.request(BridgeRequest::Read {
            provider: provider.to_string(),
            path: path.to_string(),
            cancel: CancellationToken::new(),
        })? {
            BridgeResponse::Content { content, .. } => Ok(content),
            other => Err(unexpected(other)),
        }
    }

    /// Get metadata about a node.
    pub fn metadata(&self, provider: &str, path: &str) -> CapabilityResult<ResourceMetadata> {
        match self.request(BridgeRequest::Metadata {
            provider: provider.to_string(),
            path: path.to_string(),
            cancel: CancellationToken::new(),
        })? {
            BridgeResponse::Metadata { metadata, .. } => Ok(metadata),
            other => Err(unexpected(other)),
        }
    }

    /// IDs of the registered, discoverable tools applicable to a node.
    pub fn actions(&self, provider: &str, path: &str) -> CapabilityResult<Vec<String>> {
        match self.request(BridgeRequest::Actions {
            provider: provider.to_string(),
            path: path.to_string(),
            cancel: CancellationToken::new(),
        })? {
            BridgeResponse::Actions { actions, .. } => Ok(actions),
            other => Err(unexpected(other)),
        }
    }

    // ------------------------------------------------------------------ shutdown

    /// Ask the bridge worker to shut down after the requests queued before
    /// this one. Subsequent requests fail with `Unavailable`.
    pub fn shutdown(&self) -> CapabilityResult<()> {
        // The acknowledgement is not awaited: shutting down must not block on
        // a long request still running.
        self.send(BridgeRequest::Shutdown).map(drop)
    }
}

fn children_request(
    provider: &str,
    path: &str,
    offset: u64,
    limit: u64,
    cancel: CancellationToken,
) -> BridgeRequest {
    BridgeRequest::Children {
        provider: provider.to_string(),
        path: path.to_string(),
        page: PageRequest::new(offset, limit),
        cancel,
    }
}

fn worker_stopped() -> CapabilityError {
    CapabilityError::new(
        CapabilityErrorKind::Unavailable,
        "bridge worker is no longer running",
    )
}

fn worker_dropped() -> CapabilityError {
    CapabilityError::new(
        CapabilityErrorKind::Unavailable,
        "bridge worker dropped the response channel",
    )
}

/// A remote error is returned as is; any other mismatched variant is a
/// protocol bug.
fn unexpected(response: BridgeResponse) -> CapabilityError {
    match response {
        BridgeResponse::Error(error) => error,
        _ => CapabilityError::new(
            CapabilityErrorKind::Internal,
            "unexpected bridge response type",
        ),
    }
}
