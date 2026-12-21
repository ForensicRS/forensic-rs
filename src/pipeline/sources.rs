use crate::catalog::ArtifactCatalog;
use crate::core::resolver::MountResolver;
use crate::inventory::Inventory;
use crate::memory::MemoryImage;
use crate::provenance::Acquisition;
use crate::secrets::SecretProvider;
use crate::traits::{registry::Registry, vfs::FileSystem};
use std::sync::Arc;

/// Holds the data sources available to parsers during pipeline execution.
///
/// Provides access to the evidence containers that parsers inspect. Database,
/// event-log, and registry-hive files discovered inside a VFS are opened with
/// reader factories rather than stored here as already-open readers.
///
/// Sources are optional. `registry` is retained for live-system and legacy
/// callers that already own a reader. Registry hives discovered in a VFS
/// should be opened through `RegistryReaderFactory`, like other derived files.
///
/// `Arc`, not `Box`: both `FileSystem` and `Registry` are `Send + Sync` with
/// `&self`-based reads, so the same already-open source can be shared
/// (cloned cheaply) across parallel pipeline workers instead of being
/// re-opened per task (RFC 0001 §1, P5).
///
/// `Clone` is cheap — every field is an `Option<Arc<..>>` or `Copy` value —
/// which is what lets [`crate::evidence::EvidenceItem`] cache one resolved
/// `TriageSources` and hand back a fresh, independently-owned wrapper
/// around the same underlying sources on every access.
#[derive(Clone)]
pub struct TriageSources {
    vfs: Option<Arc<dyn FileSystem>>,
    registry: Option<Arc<dyn Registry>>,
    acquisition: Option<Acquisition>,
    mount_resolver: Option<Arc<MountResolver>>,
    secrets: Option<Arc<dyn SecretProvider>>,
    catalog: Option<Arc<dyn ArtifactCatalog>>,
    memory: Option<Arc<dyn MemoryImage>>,
    inventory: Option<Arc<dyn Inventory>>,
}

impl TriageSources {
    /// Create sources with both VFS and registry.
    pub fn new(vfs: Arc<dyn FileSystem>, registry: Arc<dyn Registry>) -> Self {
        Self {
            vfs: Some(vfs),
            registry: Some(registry),
            acquisition: None,
            mount_resolver: None,
            secrets: None,
            catalog: None,
            memory: None,
            inventory: None,
        }
    }

    /// Start building sources with a fluent API.
    pub fn builder() -> TriageSourcesBuilder {
        TriageSourcesBuilder::default()
    }

    /// Access the filesystem, if available.
    pub fn vfs(&self) -> Option<&Arc<dyn FileSystem>> {
        self.vfs.as_ref()
    }

    /// Access a pre-opened live or compatibility registry reader, if available.
    pub fn registry(&self) -> Option<&Arc<dyn Registry>> {
        self.registry.as_ref()
    }

    /// Whether a VFS source has been configured.
    pub fn has_vfs(&self) -> bool {
        self.vfs.is_some()
    }

    /// Whether a pre-opened registry source has been configured.
    pub fn has_registry(&self) -> bool {
        self.registry.is_some()
    }

    /// The memory image of this run, if one was attached.
    pub fn memory(&self) -> Option<&Arc<dyn MemoryImage>> {
        self.memory.as_ref()
    }

    /// The explicit [`Acquisition`] override for this run, if the caller who
    /// mounted the evidence set one via
    /// [`TriageSourcesBuilder::acquisition`]. `None` means "derive it from
    /// the VFS's `SourceKind`" — see [`crate::pipeline::context::ParseContext::acquisition`].
    pub fn acquisition(&self) -> Option<Acquisition> {
        self.acquisition
    }

    /// The mount resolver for this run, if configured — used by
    /// [`crate::pipeline::context::ParseContext::resolve`] to satisfy
    /// [`crate::traits::forensic::Requirement::File`],
    /// `Database`/`Registry`/`EventLog` requirements against nested
    /// containers.
    pub fn mount_resolver(&self) -> Option<&Arc<MountResolver>> {
        self.mount_resolver.as_ref()
    }

    /// The secret provider for this run, if configured — used to satisfy
    /// [`crate::traits::forensic::Requirement::Secret`].
    pub fn secrets(&self) -> Option<&Arc<dyn SecretProvider>> {
        self.secrets.as_ref()
    }

    /// The artifact catalog for this run, if configured — used by
    /// [`crate::pipeline::context::ParseContext::resolve_artifact`] to satisfy
    /// [`crate::traits::forensic::Requirement::Artifact`].
    pub fn catalog(&self) -> Option<&Arc<dyn ArtifactCatalog>> {
        self.catalog.as_ref()
    }

    /// These sources with the [`Acquisition`] their records carry set. Each evidence
    /// item of a run keeps its own: a memory image next to a disk collection are two
    /// `TriageSources`, each graded for how it was acquired.
    #[must_use]
    pub fn with_acquisition(mut self, acquisition: Acquisition) -> Self {
        self.acquisition = Some(acquisition);
        self
    }

    /// The inventory of [`vfs`](Self::vfs), if one was built: parsers then locate their
    /// artifacts in one pass over it instead of walking the filesystem (ADR-0008).
    pub fn inventory(&self) -> Option<&Arc<dyn Inventory>> {
        self.inventory.as_ref()
    }

    /// These sources with `inventory` attached: build the inventory from [`vfs`](Self::vfs),
    /// then hand the parsers both.
    #[must_use]
    pub fn with_inventory(mut self, inventory: Arc<dyn Inventory>) -> Self {
        self.inventory = Some(inventory);
        self
    }
}

/// Builder for constructing `TriageSources` with the available evidence.
#[derive(Default)]
pub struct TriageSourcesBuilder {
    vfs: Option<Arc<dyn FileSystem>>,
    registry: Option<Arc<dyn Registry>>,
    acquisition: Option<Acquisition>,
    mount_resolver: Option<Arc<MountResolver>>,
    secrets: Option<Arc<dyn SecretProvider>>,
    catalog: Option<Arc<dyn ArtifactCatalog>>,
    memory: Option<Arc<dyn MemoryImage>>,
    inventory: Option<Arc<dyn Inventory>>,
}

impl TriageSourcesBuilder {
    pub fn vfs(mut self, vfs: Arc<dyn FileSystem>) -> Self {
        self.vfs = Some(vfs);
        self
    }

    pub fn registry(mut self, registry: Arc<dyn Registry>) -> Self {
        self.registry = Some(registry);
        self
    }

    /// Override the [`Acquisition`] every parser's [`crate::pipeline::context::ParseContext`]
    /// will report for this run — e.g. `Acquisition::ImageRead` for a
    /// full-disk image, or `Acquisition::VssSnapshot { .. }` for a mounted
    /// shadow copy. Without this, acquisition is derived from the VFS's
    /// `SourceKind`, which cannot distinguish these cases.
    pub fn acquisition(mut self, acquisition: Acquisition) -> Self {
        self.acquisition = Some(acquisition);
        self
    }

    /// Attach a [`MountResolver`] so parsers can resolve
    /// [`crate::traits::forensic::Requirement`]s that need nested
    /// containers (a companion database, a hive discovered inside a VFS).
    pub fn mount_resolver(mut self, resolver: Arc<MountResolver>) -> Self {
        self.mount_resolver = Some(resolver);
        self
    }

    /// Attach a [`SecretProvider`] so parsers can resolve
    /// [`crate::traits::forensic::Requirement::Secret`]. Never set this to
    /// anything that caches or logs what it returns.
    pub fn secrets(mut self, secrets: Arc<dyn SecretProvider>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Attach an [`ArtifactCatalog`] so parsers can resolve
    /// [`crate::traits::forensic::Requirement::Artifact`] by definition name.
    pub fn catalog(mut self, catalog: Arc<dyn ArtifactCatalog>) -> Self {
        self.catalog = Some(catalog);
        self
    }

    /// Attach a memory image so parsers can resolve
    /// [`crate::traits::forensic::Requirement::Memory`]. Without a VFS or an
    /// acquisition override, the run's acquisition is then
    /// `Acquisition::Memory` (or `LiveApi` for a live source).
    pub fn memory(mut self, image: Arc<dyn MemoryImage>) -> Self {
        self.memory = Some(image);
        self
    }

    /// Attach the [`Inventory`] of the VFS, so artifacts are located against it.
    pub fn inventory(mut self, inventory: Arc<dyn Inventory>) -> Self {
        self.inventory = Some(inventory);
        self
    }

    pub fn build(self) -> TriageSources {
        TriageSources {
            vfs: self.vfs,
            registry: self.registry,
            acquisition: self.acquisition,
            mount_resolver: self.mount_resolver,
            secrets: self.secrets,
            catalog: self.catalog,
            memory: self.memory,
            inventory: self.inventory,
        }
    }
}
