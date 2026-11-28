//! Protocol-neutral contracts for exposing forensic-rs capabilities.
//!
//! This module deliberately does not depend on an MCP SDK, JSON-RPC transport,
//! or asynchronous runtime. External servers authenticate callers, construct an
//! [`access::AccessContext`], and use it to obtain a scoped capability view.
//!
//! [`ResourceProvider`] is the single provider contract for exposing evidence
//! as a navigable tree. The built-in providers live in [`providers`], hooks
//! that add parsed virtual children in [`hooks`], and both the scoped registry
//! (MCP-style servers) and the threaded [`crate::bridge`] (UI clients) serve
//! the same providers through the same access policy checks.

pub mod access;
pub mod hooks;
pub mod pipeline;
pub mod providers;
pub mod registry;
pub mod resources;
pub mod schema;
pub mod source_guards;
pub mod tools;
pub mod value;

pub use access::{
    AccessAuditEvent, AccessAuditSink, AccessContext, AccessDecision, AccessKind, AccessPolicy,
    AccessRequest, AllowAllPolicy, AuditedAccessPolicy, DenyAllPolicy,
};
pub use hooks::{HookedProvider, ProviderHook, VirtualEntry};
pub use pipeline::{
    AccessRequirements, AuthorizedPipelineContext, AuthorizedSourceFactory, PipelineSourceKind,
    PipelineTaskFactory, PipelineTaskTool,
};
pub use providers::{DatabaseProvider, EventLogProvider, RegistryProvider, VfsProvider};
pub use registry::{CapabilityRegistry, ScopedCapabilityRegistry};
pub use resources::{
    HOOK_PROBE_LEN, Page, PageRequest, ResourceContent, ResourceEntry, ResourceId, ResourceKind,
    ResourceMetadata, ResourceProvider, ResourceProviderDescriptor,
};
#[cfg(feature = "serde")]
pub use schema::BytesEncoding;
pub use schema::{Constrained, ObjectSchema, ValueSchema, ValueType};
pub use source_guards::{
    AuthorizedEventLogReader, AuthorizedForensicDb, AuthorizedRegistryReader,
    AuthorizedVirtualFileSystem,
};
pub use tools::{
    CapabilityError, CapabilityErrorKind, CapabilityResult, ForensicTool, InvocationContext,
    NoopProgressReporter, ProgressReporter, ProgressUpdate, ToolContent, ToolDescriptor, ToolHints,
    ToolResult,
};
pub use value::CapabilityValue;
