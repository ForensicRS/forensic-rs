//! [`ContainerFs`]: makes container files transparently walkable. A container file (a `.doc`, a
//! `.zip`, anything a registered [`FormatFactory`](crate::traits::format::FormatFactory) can mount as a
//! [`MountKind::FileSystem`](crate::traits::format::MountKind::FileSystem))
//! doubles as a directory -- `C:\docs\report.doc\Macros\VBA\Module1` is an ordinary path, with
//! no `[mount]` marker segment. The file itself keeps `file_type: VFileType::File` (so
//! `read_all`/hashing still sees the original bytes) and gains
//! [`FileAttributes::CONTAINER`]; `read_dir` on it succeeds, gated at the [`Walk`](crate::core::fs::walk::Walk) level by
//! [`WalkOptions::descend_into_containers`](crate::core::fs::walk::WalkOptions::descend_into_containers).
//!
//! Path splitting (finding where a container boundary is crossed) costs **zero byte reads** on
//! the common case: an ordinary path resolves with exactly one `metadata()` call, identical to
//! today, because the fast path checks the base filesystem first and only walks the boundary
//! search when that misses. See `ContainerFs::resolve_chain`.

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::core::locator::{EvidenceLocator, LocatorSegment};
use crate::core::path::{Component, FPath, FPathBuf};
use crate::core::resolver::MountResolver;
use crate::err::{ForensicError, ForensicResult};
use crate::field::{Field, Text};
use crate::recovery::{Recovered, RecoveryReport};
use crate::traits::vfs::{
    AlternateStreams, CaseSensitivity, DeletedEntry, DeletedFiles, DirEntry, FileAttributes,
    FileSystem, MediaMap, MediaOffset, PathAttributes, SourceKind, StreamInfo, VFileType,
    VMetadata, VirtualFile,
};
use std::collections::BTreeMap;

/// Controls which files [`ContainerFs`] is willing to even attempt mounting as containers.
/// **`Default` descends into nothing** -- the only safe default for a type whose failure mode,
/// misconfigured, is "quietly expand an unbounded amount of an evidence image".
#[derive(Debug, Clone)]
pub struct DescentPolicy {
    /// Lowercase extensions (no dot) eligible for an attempted mount. `None` means "every file
    /// in the size band" -- right for a small, already-curated directory of known evidence,
    /// ruinous for a whole disk image. `Some(empty set)` (the `Default`) means "nothing".
    pub extensions: Option<BTreeSet<String>>,
    /// Below this size, a file is not worth attempting (a real container has real structure).
    pub min_size: u64,
    /// Above this size, a file is not attempted -- guards the *mount* cost, not just the probe.
    pub max_size: u64,
    /// Lowercase extensions (no dot) exempt from `max_size`, because the factory that claims
    /// them mounts a [`HopCost::View`](crate::traits::format::HopCost::View) -- an image or a
    /// volume system addresses its bytes in place, so its mount cost does not grow with its
    /// size, and a disk image is by nature far larger than any in-memory limit. Still subject
    /// to `extensions` and `min_size`. Empty by default.
    pub view_extensions: BTreeSet<String>,
    /// Attempt every file flagged [`FileAttributes::VOLUME`] -- an image's media stream, a
    /// partition -- whatever its name or size, since neither has an extension to match and both
    /// are as large as the disk. `false` by default; [`DescentPolicy::from_resolver`] turns it on
    /// when any registered factory mounts a [`HopCost::View`](crate::traits::format::HopCost::View),
    /// i.e. when the caller has opted into storage media at all.
    pub descend_into_volumes: bool,
    /// Container boundaries this `ContainerFs` will cross in one path resolution. Independent
    /// of `WalkOptions::max_depth` (directory levels) and of
    /// `Limits::max_nesting_depth` (the resolver's own, looser budget) -- a transparent walk
    /// crosses boundaries *without the caller asking*, so it stops well short of what a caller
    /// driving `MountResolver::resolve` by hand would be trusted with.
    pub max_container_depth: u32,
}

impl Default for DescentPolicy {
    fn default() -> Self {
        Self {
            extensions: Some(BTreeSet::new()),
            min_size: 8,
            max_size: crate::core::limits::Limits::default().materialize_in_memory_limit as u64,
            view_extensions: BTreeSet::new(),
            descend_into_volumes: false,
            max_container_depth: 4,
        }
    }
}

impl DescentPolicy {
    /// Derives a policy from a resolver's own registered factories: the extension allow-list is
    /// the union of every factory's
    /// [`FormatFactory::extensions`](crate::traits::format::FormatFactory::extensions), and `max_size` matches the
    /// resolver's own `Limits::materialize_in_memory_limit` (the real wall -- core's only
    /// shipped `SpillStore` already refuses above it, so a larger file would fail to mount
    /// anyway; deriving the policy from it means refusing cheaply, before any open, instead of
    /// expensively, after one). Adding a factory to the resolver automatically extends what this
    /// policy is willing to attempt; core never has to name a format itself. A factory whose
    /// [`FormatFactory::hop_cost`](crate::traits::format::FormatFactory::hop_cost) is `View` also lands its extensions in `view_extensions`,
    /// since it never materializes what it mounts.
    pub fn from_resolver(resolver: &MountResolver) -> Self {
        let mut extensions = BTreeSet::new();
        let mut view_extensions = BTreeSet::new();
        let mut descend_into_volumes = false;
        for factory in resolver.factories() {
            let is_view = factory.hop_cost() == crate::traits::format::HopCost::View;
            descend_into_volumes |= is_view;
            for ext in factory.extensions() {
                extensions.insert(ext.to_ascii_lowercase());
                if is_view {
                    view_extensions.insert(ext.to_ascii_lowercase());
                }
            }
        }
        Self {
            extensions: Some(extensions),
            max_size: resolver.limits().materialize_in_memory_limit as u64,
            view_extensions,
            descend_into_volumes,
            ..Self::default()
        }
    }

    /// Pure, byte-free gate: a volume flag, or an extension allow-list plus size band. Reads
    /// only data the caller already has (a `DirEntry`'s name, `VMetadata::size` and
    /// attributes) -- never opens the file.
    fn should_probe(&self, path: &FPath, size: u64, attributes: FileAttributes) -> bool {
        if self.descend_into_volumes && attributes.contains(FileAttributes::VOLUME) {
            return size >= self.min_size;
        }
        let ext = path
            .as_str()
            .rsplit_once('.')
            .map(|(_, ext)| ext.to_ascii_lowercase());
        let is_view = ext
            .as_ref()
            .is_some_and(|e| self.view_extensions.contains(e));
        if size < self.min_size || (size > self.max_size && !is_view) {
            return false;
        }
        match &self.extensions {
            None => true,
            Some(allow) => ext.is_some_and(|e| allow.contains(&e)),
        }
    }
}

/// See the module doc.
pub struct ContainerFs {
    base: Arc<dyn FileSystem>,
    resolver: Arc<MountResolver>,
    policy: DescentPolicy,
    cancellation: crate::core::cancel::CancellationToken,
}

impl ContainerFs {
    /// **One `MountResolver` per evidence root.** `MountResolver` caches by `EvidenceLocator`
    /// and does not key on which `FileSystem` a locator was resolved through, so two
    /// `ContainerFs` instances over two different evidence roots sharing one resolver would
    /// collide on an identical-looking locator (e.g. `[Path("C:/x.zip")]` present in both). This
    /// is a pre-existing property of `MountResolver`, not something `ContainerFs` introduces,
    /// but `ContainerFs` is the first thing that makes it easy to reach by accident.
    pub fn new(base: Arc<dyn FileSystem>, resolver: Arc<MountResolver>) -> Self {
        let policy = DescentPolicy::from_resolver(&resolver);
        Self {
            base,
            resolver,
            policy,
            cancellation: crate::core::cancel::CancellationToken::default(),
        }
    }

    #[must_use]
    pub fn with_policy(mut self, policy: DescentPolicy) -> Self {
        self.policy = policy;
        self
    }

    #[must_use]
    pub fn with_cancellation(mut self, token: crate::core::cancel::CancellationToken) -> Self {
        self.cancellation = token;
        self
    }

    /// Longest ancestor of `path` (inclusive) that `fs` reports as a file, plus the sanitized
    /// remainder below it. Reads no bytes -- only `metadata()` calls, and exactly one on the
    /// (overwhelmingly common) case where `path` itself already exists in `fs`.
    fn split_at_boundary(fs: &dyn FileSystem, path: &FPath) -> Option<(FPathBuf, FPathBuf)> {
        let mut candidate = FPath::new(path.as_str());
        loop {
            match fs.metadata(candidate) {
                Ok(meta) if meta.is_file() => {
                    let head = candidate.as_str().to_string();
                    let tail_str = path.as_str()[head.len()..].trim_start_matches(['/', '\\']);
                    let tail = sanitize_relative(tail_str);
                    return Some((FPathBuf::from(head), tail));
                }
                Ok(_) => return None, // a real directory -- no boundary to find here
                Err(_) => {}
            }
            candidate = candidate.parent()?;
        }
    }

    /// Resolves `path` down to `(owning filesystem, path within it, locator of the hops
    /// crossed)`. A loop, not recursion: `tail` strictly shortens each iteration and
    /// `hops`/`locator.depth()` strictly increase under two independent ceilings, so this always
    /// terminates.
    ///
    /// `inclusive`: when `true` and `path` itself is a container file, returns
    /// `(mounted_fs, "" , locator)` for it (used by `read_dir`, which needs to list a
    /// container's own root); when `false`, a bare container path with no tail is instead an
    /// ordinary open of a `File` (used by `open`/`metadata`, which must return the container's
    /// own bytes/metadata unless a caller is asking to look *inside* it).
    fn resolve_chain(
        &self,
        path: &FPath,
        inclusive: bool,
    ) -> ForensicResult<(Arc<dyn FileSystem>, FPathBuf, EvidenceLocator)> {
        let mut fs: Arc<dyn FileSystem> = Arc::clone(&self.base);
        let mut rest = FPathBuf::from(path.as_str());
        let mut locator = EvidenceLocator::root();
        let mut hops = 0u32;

        loop {
            // Ordinary resolution short-circuits: a real directory, an entry nested inside an
            // already-mounted fs, or -- for open()/metadata() (`inclusive: false`) only -- the
            // container file's own bytes/metadata. The one case this must NOT short-circuit on
            // is `inclusive: true` (read_dir/attributes) landing on a file the descent policy
            // considers a container, at any hop: that call means "look inside it" --
            // `disk.001/media` is a container inside a container -- so it falls through to the
            // mount-and-descend logic below. Any other file resolves to itself, so `attributes`
            // answers for it and `read_dir` fails in its owning filesystem, as it must on a file.
            let meta = fs.metadata(rest.as_path());
            // A refusal is an answer, not a sign the path runs through a container: a confined
            // folder refuses a symlink that leaves it, and that reason must reach the caller.
            if let Err(
                e @ ForensicError::Io {
                    kind: std::io::ErrorKind::PermissionDenied,
                    ..
                },
            ) = meta
            {
                return Err(e);
            }
            if let Ok(meta) = meta {
                let look_inside = inclusive
                    && meta.is_file()
                    && self
                        .policy
                        .should_probe(rest.as_path(), meta.size, meta.attributes);
                if !look_inside {
                    return Ok((fs, rest, locator));
                }
            }

            let Some((head, tail)) = Self::split_at_boundary(fs.as_ref(), rest.as_path()) else {
                return Err(ForensicError::path_not_found(path.to_string()));
            };

            if hops >= self.policy.max_container_depth {
                return Err(ForensicError::other(
                    "ContainerFs",
                    format!(
                        "container depth exceeds the {}-hop descent policy limit at {path}",
                        self.policy.max_container_depth
                    ),
                ));
            }
            // Cheap path-level self-containment check (e.g. a.zip nested inside a.zip): a real
            // content cycle is still caught by the resolver's own digest-based interning, when
            // one is configured; this catches the identical-path case even without one.
            if locator
                .segments()
                .iter()
                .any(|s| matches!(s, LocatorSegment::Path(p) if *p == head))
            {
                return Err(ForensicError::other(
                    "ContainerFs",
                    format!("cyclic container path at {head}"),
                ));
            }

            let meta = fs.metadata(head.as_path())?;
            if !self
                .policy
                .should_probe(head.as_path(), meta.size, meta.attributes)
            {
                return Err(ForensicError::path_not_found(path.to_string()));
            }

            let file = fs.open(head.as_path())?;
            locator = locator.push(LocatorSegment::Path(head.clone()));
            let mounted = self.resolver.resolve(
                &fs,
                &locator,
                file,
                Some(crate::traits::format::MountKind::FileSystem),
                &self.cancellation,
            )?;
            let Some(next_fs) = mounted.as_file_system() else {
                return Err(ForensicError::other(
                    "ContainerFs",
                    format!("'{head}' did not mount as a FileSystem"),
                ));
            };
            fs = Arc::clone(next_fs);
            rest = tail;
            hops += 1;
        }
    }

    /// Whether `path` (as seen from the base filesystem, i.e. NOT already resolved through a
    /// mount) is itself a plausible container per the descent policy -- the check `metadata`
    /// uses to decide whether to set [`FileAttributes::CONTAINER`].
    fn looks_like_a_container(&self, path: &FPath, size: u64, attributes: FileAttributes) -> bool {
        self.policy.should_probe(path, size, attributes)
            && self
                .resolver
                .supports(crate::traits::format::MountKind::FileSystem)
    }

    /// Whether to claim a path-dependent capability: the base filesystem has it, or a mounted
    /// container might. Which filesystem answers is only known per path, so a path whose owning
    /// filesystem lacks the capability gets an explicit error from the forwarding method.
    fn may_forward(&self, base_has_it: bool) -> bool {
        base_has_it
            || self
                .resolver
                .supports(crate::traits::format::MountKind::FileSystem)
    }
}

fn unsupported(capability: &str, path: &FPath) -> ForensicError {
    ForensicError::unsupported(
        format!("{capability} support"),
        format!("the filesystem that holds '{path}'"),
    )
}

/// The outer path at which the filesystem that resolved `outer` to `inner` is mounted: `outer`
/// without the trailing components that `inner` accounts for.
fn mount_point(outer: &FPath, inner: &FPath) -> FPathBuf {
    let outer: Vec<&str> = outer
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    let inner_len = inner
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();
    let keep = outer.len().saturating_sub(inner_len);
    FPathBuf::from(outer[..keep].join("/"))
}

/// `inner_path`, which is relative to a filesystem mounted at `mount`, in the outer namespace.
fn to_outer(mount: &FPath, inner_path: &FPath) -> FPathBuf {
    let rel = inner_path.as_str().trim_start_matches(['/', '\\']);
    if mount.as_str().is_empty() {
        FPathBuf::from(rel)
    } else {
        FPathBuf::from(format!("{mount}/{rel}"))
    }
}

/// Keeps only `Component::Normal` segments, dropping `RootDir`, `Drive`, `CurDir` and
/// `ParentDir` -- the same rule `ChRootFileSystem::resolve` applies, and for the identical
/// reason: a `..` in a tail must never climb back out of a mounted container into whatever is
/// above it.
fn sanitize_relative(s: &str) -> FPathBuf {
    let mut out = FPathBuf::new();
    for comp in FPath::new(s).components() {
        if let Component::Normal(seg) = comp {
            out.push(seg);
        }
    }
    out
}

impl FileSystem for ContainerFs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        if let Ok(f) = self.base.open(path) {
            return Ok(f);
        }
        let (fs, inner, _locator) = self.resolve_chain(path, false)?;
        fs.open(inner.as_path())
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        if let Ok(mut m) = self.base.metadata(path) {
            if m.file_type == VFileType::File
                && self.looks_like_a_container(path, m.size, m.attributes)
            {
                m.attributes |= FileAttributes::CONTAINER;
            }
            return Ok(m);
        }
        let (fs, inner, _locator) = self.resolve_chain(path, false)?;
        fs.metadata(inner.as_path())
    }

    fn read_link(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        match self.base.read_link(path) {
            Ok(target) => Ok(target),
            // The path is on the base, and not a link there: that answer stands.
            Err(e) if self.base.metadata(path).is_ok() => Err(e),
            Err(e) => match self.resolve_chain(path, false) {
                Ok((fs, inner, _locator)) => fs.read_link(inner.as_path()),
                Err(_) => Err(e),
            },
        }
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        if let Ok(iter) = self.base.read_dir(path) {
            // Annotate every entry the base fs already populated `metadata` for; an entry with
            // no opportunistic metadata falls back to `Walk::is_container`'s own `metadata()`
            // call, which reaches this type's `metadata()` impl and gets the same annotation.
            let policy = &self.policy;
            let supports_fs = self
                .resolver
                .supports(crate::traits::format::MountKind::FileSystem);
            return Ok(Box::new(iter.map(move |entry| {
                let mut entry = entry?;
                if supports_fs
                    && entry.file_type == VFileType::File
                    && let Some(m) = entry.metadata.as_mut()
                    && policy.should_probe(entry.path.as_path(), m.size, m.attributes)
                {
                    m.attributes |= FileAttributes::CONTAINER;
                }
                Ok(entry)
            })));
        }

        // Either `path` is itself a container file, or a path inside one. `inclusive: true`
        // makes a bare container path resolve to (its mounted fs, "", locator) so both cases
        // share one code path.
        let (fs, inner, _locator) = self.resolve_chain(path, true)?;
        let dir_path = if inner.as_str().is_empty() {
            FPathBuf::from("")
        } else {
            inner
        };
        let max_entries = self.resolver.limits().max_entries_per_container;
        let outer_prefix = path.as_str().to_string();

        let mut out: Vec<ForensicResult<DirEntry>> = Vec::new();
        let inner_iter = fs.read_dir(dir_path.as_path())?;
        for (n, item) in inner_iter.enumerate() {
            if n as u64 >= max_entries {
                out.push(Err(ForensicError::other(
                    "ContainerFs",
                    format!(
                        "container entry count exceeds the {max_entries}-entry limit at {path}"
                    ),
                )));
                break;
            }
            match item {
                Ok(mut child) => {
                    // Rewrite the mounted fs's own-relative path to the outer transparent path.
                    let leaf = child
                        .path
                        .as_str()
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or(child.path.as_str());
                    let rewritten = if outer_prefix.is_empty() {
                        leaf.to_string()
                    } else {
                        format!("{outer_prefix}/{leaf}")
                    };
                    child.path = FPathBuf::from(rewritten);
                    out.push(Ok(child));
                }
                Err(e) => out.push(Err(e)),
            }
        }
        Ok(Box::new(out.into_iter()))
    }

    fn source(&self) -> SourceKind {
        self.base.source()
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        self.base.case_sensitivity()
    }

    fn as_attributes(&self) -> Option<&dyn PathAttributes> {
        Some(self)
    }

    fn as_streams(&self) -> Option<&dyn AlternateStreams> {
        self.may_forward(self.base.as_streams().is_some())
            .then_some(self as &dyn AlternateStreams)
    }

    fn as_media_map(&self) -> Option<&dyn MediaMap> {
        self.may_forward(self.base.as_media_map().is_some())
            .then_some(self as &dyn MediaMap)
    }

    fn as_deleted(&self) -> Option<&dyn DeletedFiles> {
        self.may_forward(self.base.as_deleted().is_some())
            .then_some(self as &dyn DeletedFiles)
    }

    // `as_unallocated` is deliberately not forwarded: `Unallocated` takes no path, so there is
    // no way to say which of the (possibly many) mounted filesystems a call means. Mount the
    // volume directly to reach its free space.
}

/// Streams of the file at `path`, answered by whichever filesystem holds it. A container file's
/// own streams come from the filesystem it sits in, not from its contents.
impl AlternateStreams for ContainerFs {
    fn streams(&self, path: &FPath) -> ForensicResult<Vec<StreamInfo>> {
        let (fs, inner, _locator) = self.resolve_chain(path, false)?;
        fs.as_streams()
            .ok_or_else(|| unsupported("alternate stream", path))?
            .streams(inner.as_path())
    }

    fn open_stream(&self, path: &FPath, stream: &str) -> ForensicResult<Box<dyn VirtualFile>> {
        let (fs, inner, _locator) = self.resolve_chain(path, false)?;
        fs.as_streams()
            .ok_or_else(|| unsupported("alternate stream", path))?
            .open_stream(inner.as_path(), stream)
    }
}

/// Forwards to the filesystem that holds `path`. Its answer is already rooted at this
/// filesystem's evidence: a mounted filesystem builds its locators from the chain locator this
/// type handed the resolver. A holder with no media map answers `Ok(None)`, the trait's "no
/// single parent location".
impl MediaMap for ContainerFs {
    fn to_parent(&self, path: &FPath, offset: u64) -> ForensicResult<Option<MediaOffset>> {
        let (fs, inner, _locator) = self.resolve_chain(path, false)?;
        match fs.as_media_map() {
            Some(map) => map.to_parent(inner.as_path(), offset),
            None => Ok(None),
        }
    }
}

/// `scope` names the volume: `""` for the base filesystem, `disk.raw/p1` for a partition inside
/// an image. Returned paths are rewritten into this filesystem's namespace.
impl DeletedFiles for ContainerFs {
    fn deleted_entries(
        &self,
        scope: &FPath,
    ) -> ForensicResult<(Vec<Recovered<DeletedEntry>>, RecoveryReport)> {
        let (fs, inner, _locator) = self.resolve_chain(scope, true)?;
        let deleted = fs
            .as_deleted()
            .ok_or_else(|| unsupported("deleted-file", scope))?;
        let (entries, report) = deleted.deleted_entries(inner.as_path())?;
        let mount = mount_point(scope, inner.as_path());
        let entries = entries
            .into_iter()
            .map(|r| {
                r.map(|mut e| {
                    e.path = e.path.map(|p| to_outer(mount.as_path(), p.as_path()));
                    e
                })
            })
            .collect();
        Ok((entries, report))
    }

    fn open_deleted(
        &self,
        scope: &FPath,
        id: u64,
    ) -> ForensicResult<Recovered<Box<dyn VirtualFile>>> {
        let (fs, inner, _locator) = self.resolve_chain(scope, true)?;
        fs.as_deleted()
            .ok_or_else(|| unsupported("deleted-file", scope))?
            .open_deleted(inner.as_path(), id)
    }
}

impl PathAttributes for ContainerFs {
    /// Forwards the owning filesystem's own `PathAttributes` answer (an OLE document's
    /// `ole.author`, say), plus `container.depth`/`container.locator` when `path` was reached by
    /// crossing at least one boundary. A path that is itself a container additionally gets the
    /// mounted filesystem's *root* attributes folded in, so `ole.*` facts are visible at the
    /// container's own path without a caller needing to know it's a container at all.
    fn attributes(&self, path: &FPath) -> ForensicResult<BTreeMap<Text, Field>> {
        let mut out = BTreeMap::new();
        let (fs, inner, locator) = self.resolve_chain(path, true)?;
        if locator.depth() > 0 {
            out.insert(
                Text::Borrowed("container.depth"),
                Field::U64(locator.depth() as u64),
            );
            out.insert(
                Text::Borrowed("container.locator"),
                Field::Text(Text::Owned(locator.to_string())),
            );
        }
        if let Some(attrs) = fs.as_attributes() {
            out.extend(attrs.attributes(inner.as_path())?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::cancel::CancellationToken;
    use crate::core::limits::Limits;
    use crate::traits::format::{FormatFactory, MountContext, MountKind, Mounted, ProbeScore};
    use crate::traits::vfs::FileSystemExt;
    use crate::utils::testing::InMemoryVirtualFileSystem;
    use std::io::{Read, SeekFrom};
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MAGIC: &[u8] = b"TOYFS1\0";

    fn build_toy_container(entries: &[(&str, &str)]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        for (name, content) in entries {
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
            out.extend_from_slice(content.as_bytes());
            out.push(b'|');
        }
        out
    }

    fn parse_toy_container(bytes: &[u8]) -> Option<InMemoryVirtualFileSystem> {
        let rest = bytes.strip_prefix(MAGIC)?;
        let mut fs = InMemoryVirtualFileSystem::new();
        for entry in std::str::from_utf8(rest)
            .ok()?
            .split('|')
            .filter(|s| !s.is_empty())
        {
            let (name, content) = entry.split_once('=')?;
            fs.add_file(name, content.as_bytes().to_vec());
        }
        Some(fs)
    }

    struct ToyContainerFactory;
    impl FormatFactory for ToyContainerFactory {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &'static str {
            "toy-container"
        }
        fn yields(&self) -> MountKind {
            MountKind::FileSystem
        }
        fn extensions(&self) -> &[&'static str] {
            &["tc"]
        }
        fn probe(
            &self,
            file: &mut dyn VirtualFile,
            _ctx: &MountContext<'_>,
        ) -> ForensicResult<ProbeScore> {
            let start = file.stream_position().unwrap_or(0);
            let mut magic = vec![0u8; MAGIC.len()];
            let matched = file.read_exact(&mut magic).is_ok() && magic == MAGIC;
            let _ = file.seek(SeekFrom::Start(start));
            Ok(if matched {
                ProbeScore::Strong
            } else {
                ProbeScore::No
            })
        }
        fn mount(
            &self,
            mut file: Box<dyn VirtualFile>,
            _ctx: &MountContext<'_>,
        ) -> ForensicResult<Mounted> {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|e| ForensicError::other("toy", e.to_string()))?;
            let fs = parse_toy_container(&bytes).ok_or_else(|| {
                ForensicError::other("toy-container", "malformed toy container".to_string())
            })?;
            Ok(Mounted::FileSystem(Arc::new(fs)))
        }
    }

    fn resolver() -> Arc<MountResolver> {
        Arc::new(
            MountResolver::builder()
                .factory(Arc::new(ToyContainerFactory))
                .build(),
        )
    }

    /// Mounts the same toy containers as [`ToyContainerFactory`], but as a filesystem that
    /// answers every capability, so forwarding through `ContainerFs` can be checked.
    struct CapableToyFactory;
    impl FormatFactory for CapableToyFactory {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &'static str {
            "capable-toy-container"
        }
        fn yields(&self) -> MountKind {
            MountKind::FileSystem
        }
        fn extensions(&self) -> &[&'static str] {
            &["tc"]
        }
        fn probe(
            &self,
            file: &mut dyn VirtualFile,
            ctx: &MountContext<'_>,
        ) -> ForensicResult<ProbeScore> {
            ToyContainerFactory.probe(file, ctx)
        }
        fn mount(
            &self,
            mut file: Box<dyn VirtualFile>,
            _ctx: &MountContext<'_>,
        ) -> ForensicResult<Mounted> {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|e| ForensicError::other("toy", e.to_string()))?;
            let fs = parse_toy_container(&bytes).ok_or_else(|| {
                ForensicError::other("toy-container", "malformed toy container".to_string())
            })?;
            Ok(Mounted::FileSystem(Arc::new(
                crate::core::fs::capable_test_fs::CapableFs::new(fs),
            )))
        }
    }

    fn capable_fs() -> ContainerFs {
        let base = InMemoryVirtualFileSystem::new()
            .with_text_file("plain.txt", "plain")
            .with_file(
                "report.tc",
                build_toy_container(&[("a.txt", "hello"), ("a.txt:ads", "xyz")]),
            );
        let resolver = MountResolver::builder()
            .factory(Arc::new(CapableToyFactory))
            .build();
        ContainerFs::new(Arc::new(base), Arc::new(resolver))
    }

    fn read_string(mut file: Box<dyn VirtualFile>) -> String {
        let mut out = String::new();
        file.read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn capabilities_are_not_claimed_when_nothing_could_answer() {
        let base = InMemoryVirtualFileSystem::new();
        let fs = ContainerFs::new(Arc::new(base), Arc::new(MountResolver::builder().build()));
        assert!(fs.as_streams().is_none());
        assert!(fs.as_media_map().is_none());
        assert!(fs.as_deleted().is_none());
        assert!(fs.as_unallocated().is_none());
    }

    #[test]
    fn streams_are_forwarded_to_the_filesystem_inside_a_container() {
        let fs = capable_fs();
        let streams = fs
            .as_streams()
            .expect("a mounted container may have streams");
        let listed = streams.streams(FPath::new("report.tc/a.txt")).unwrap();
        assert_eq!((listed[0].name.as_str(), listed[0].size), ("ads", 3));
        assert_eq!(
            read_string(
                streams
                    .open_stream(FPath::new("report.tc/a.txt"), "ads")
                    .unwrap()
            ),
            "xyz"
        );
        // The base filesystem has no streams: an explicit error, not an empty list.
        assert!(streams.streams(FPath::new("plain.txt")).is_err());
    }

    #[test]
    fn media_map_is_forwarded_and_a_holder_without_one_answers_none() {
        let fs = capable_fs();
        let map = fs.as_media_map().unwrap();
        let parent = map
            .to_parent(FPath::new("report.tc/a.txt"), 5)
            .unwrap()
            .unwrap();
        assert_eq!(parent.offset, 1005);
        assert_eq!(map.to_parent(FPath::new("plain.txt"), 0).unwrap(), None);
        assert!(map.to_parent(FPath::new("missing.txt"), 0).is_err());
    }

    #[test]
    fn deleted_entries_are_scoped_to_a_container_and_named_in_the_outer_namespace() {
        let fs = capable_fs();
        let deleted = fs.as_deleted().unwrap();
        let (entries, _report) = deleted.deleted_entries(FPath::new("report.tc")).unwrap();
        let paths: Vec<_> = entries
            .iter()
            .map(|r| r.value().path.as_ref().map(|p| p.to_string()))
            .collect();
        assert_eq!(
            paths,
            vec![Some("report.tc/deleted/gone.txt".to_string()), None]
        );
        let file = deleted
            .open_deleted(FPath::new("report.tc"), 7)
            .unwrap()
            .into_value();
        assert_eq!(read_string(file), "gone");
        // The base filesystem keeps no deleted entries.
        assert!(deleted.deleted_entries(FPath::new("")).is_err());
    }

    #[test]
    fn a_split_image_s_media_map_is_reachable_through_container_paths() {
        use crate::core::fs::{MEDIA_FILE, SplitRawFactory};
        let base = InMemoryVirtualFileSystem::new()
            .with_file("case/disk.001", vec![b'A'; 16])
            .with_file("case/disk.002", vec![b'B'; 16]);
        let resolver = MountResolver::builder()
            .factory(Arc::new(SplitRawFactory::new()))
            .build();
        let fs = ContainerFs::new(Arc::new(base), Arc::new(resolver));
        let at = fs
            .as_media_map()
            .unwrap()
            .to_parent(&FPathBuf::from(format!("case/disk.001/{MEDIA_FILE}")), 17)
            .unwrap()
            .unwrap();
        // Already rooted at the ContainerFs's own evidence: usable against `fs` as is.
        assert_eq!(at.offset, 1);
        assert_eq!(
            at.locator,
            EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from("case/disk.002")))
        );
    }

    #[test]
    fn mount_point_strips_the_part_the_inner_path_accounts_for() {
        assert_eq!(
            mount_point(FPath::new("disk.raw/p1/Users"), FPath::new("Users")),
            FPathBuf::from("disk.raw/p1")
        );
        assert_eq!(
            mount_point(FPath::new("docs"), FPath::new("docs")),
            FPathBuf::from("")
        );
        assert_eq!(
            to_outer(FPath::new("disk.raw/p1"), FPath::new("/x/y")),
            FPathBuf::from("disk.raw/p1/x/y")
        );
    }

    /// Counts `metadata()` calls, so the "an ordinary path costs exactly one `metadata()` call"
    /// claim in the module doc is an assertion, not just a comment.
    struct CountingFs {
        inner: InMemoryVirtualFileSystem,
        metadata_calls: AtomicUsize,
    }
    impl FileSystem for CountingFs {
        fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
            self.inner.open(path)
        }
        fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
            self.metadata_calls.fetch_add(1, Ordering::Relaxed);
            self.inner.metadata(path)
        }
        fn read_dir(
            &self,
            path: &FPath,
        ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
            self.inner.read_dir(path)
        }
        fn source(&self) -> SourceKind {
            self.inner.source()
        }
    }

    #[test]
    fn an_ordinary_path_costs_exactly_one_metadata_call() {
        let base = Arc::new(CountingFs {
            inner: InMemoryVirtualFileSystem::new().with_file("plain.txt", b"hello".to_vec()),
            metadata_calls: AtomicUsize::new(0),
        });
        let counter = Arc::clone(&base);
        let fs = ContainerFs::new(base, resolver());
        fs.metadata(FPath::new("plain.txt")).unwrap();
        assert_eq!(counter.metadata_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn transparent_path_reaches_a_file_inside_a_mounted_container() {
        let base = InMemoryVirtualFileSystem::new()
            .with_file("report.tc", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        assert_eq!(
            fs.read_all(FPath::new("report.tc/inner.txt")).unwrap(),
            b"hello"
        );
    }

    #[test]
    fn the_container_file_itself_keeps_file_type_file_and_gains_the_container_bit() {
        let base = InMemoryVirtualFileSystem::new()
            .with_file("report.tc", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        let meta = fs.metadata(FPath::new("report.tc")).unwrap();
        assert_eq!(meta.file_type, VFileType::File);
        assert!(meta.attributes.contains(FileAttributes::CONTAINER));
        // read_all on the container path itself must still return its ORIGINAL bytes, not its
        // contents-as-a-directory -- this is the whole point of the transparent scheme.
        assert_eq!(
            fs.read_all(FPath::new("report.tc")).unwrap(),
            build_toy_container(&[("inner.txt", "hello")])
        );
    }

    #[test]
    fn read_dir_on_the_container_lists_its_contents_at_the_outer_path() {
        let base = InMemoryVirtualFileSystem::new().with_file(
            "report.tc",
            build_toy_container(&[("inner.txt", "hello"), ("other.txt", "world")]),
        );
        let fs = ContainerFs::new(Arc::new(base), resolver());
        let mut names: Vec<String> = fs
            .read_dir(FPath::new("report.tc"))
            .unwrap()
            .map(|e| e.unwrap().path.to_string())
            .collect();
        names.sort();
        assert_eq!(names, vec!["report.tc/inner.txt", "report.tc/other.txt"]);
    }

    #[test]
    fn read_dir_lists_a_container_nested_inside_a_mounted_one() {
        // A toy container stored as a split raw image: disk.001 + disk.002 -> `media`, whose
        // bytes are themselves a container. `media` has no extension; it is reached through
        // FileAttributes::VOLUME.
        let inner = build_toy_container(&[("inner.txt", "hello"), ("other.txt", "world")]);
        let (a, b) = inner.split_at(10);
        let base = InMemoryVirtualFileSystem::new()
            .with_file("disk.001", a.to_vec())
            .with_file("disk.002", b.to_vec());
        let resolver = Arc::new(
            MountResolver::builder()
                .factory(Arc::new(ToyContainerFactory))
                .factory(Arc::new(crate::core::fs::SplitRawFactory::new()))
                .build(),
        );
        let fs = ContainerFs::new(Arc::new(base), resolver);
        let mut names: Vec<String> = fs
            .read_dir(FPath::new("disk.001/media"))
            .unwrap()
            .map(|e| e.unwrap().path.to_string())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec!["disk.001/media/inner.txt", "disk.001/media/other.txt"]
        );
        assert_eq!(
            fs.read_all(FPath::new("disk.001/media/other.txt")).unwrap(),
            b"world"
        );
        // read_dir on a nested file that is no container still fails.
        assert!(fs.read_dir(FPath::new("disk.001/media/other.txt")).is_err());
    }

    #[test]
    fn walk_with_descend_into_containers_reaches_nested_content() {
        let base = InMemoryVirtualFileSystem::new()
            .with_file("report.tc", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        let opts = crate::core::fs::walk::WalkOptions::default().with_descend_into_containers(true);
        let mut names: Vec<String> = fs
            .walk(FPath::new(""), &opts)
            .map(|e| e.unwrap().path.to_string())
            .collect();
        names.sort();
        assert_eq!(names, vec!["report.tc", "report.tc/inner.txt"]);
    }

    #[test]
    fn walk_without_the_option_does_not_descend() {
        let base = InMemoryVirtualFileSystem::new()
            .with_file("report.tc", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        let names: Vec<String> = fs
            .walk(FPath::new(""), &Default::default())
            .map(|e| e.unwrap().path.to_string())
            .collect();
        assert_eq!(names, vec!["report.tc"]);
    }

    #[test]
    fn a_dotdot_in_the_tail_cannot_escape_the_container() {
        let base = InMemoryVirtualFileSystem::new()
            .with_file("secret.txt", b"outer secret".to_vec())
            .with_file("report.tc", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        // `..` is dropped, not applied -- this can never reach the outer "secret.txt".
        assert!(fs.open(FPath::new("report.tc/../secret.txt")).is_err());
    }

    #[test]
    fn max_container_depth_is_enforced() {
        let inner_bytes = build_toy_container(&[("c.txt", "leaf")]);
        let mut inner_container = MAGIC.to_vec();
        inner_container.extend_from_slice(b"b.tc=");
        // A toy container's own value can itself be a nested toy container's raw bytes, verbatim
        // (the format has no length prefix, so this only works because `b.tc` is the last/only
        // entry -- fine for this test).
        inner_container.extend_from_slice(&inner_bytes);
        inner_container.push(b'|');

        let base = InMemoryVirtualFileSystem::new().with_file("a.tc", inner_container);
        let policy = DescentPolicy {
            max_container_depth: 1,
            ..DescentPolicy::from_resolver(&resolver())
        };
        let fs = ContainerFs::new(Arc::new(base), resolver()).with_policy(policy);

        // One hop (into a.tc) succeeds; a second hop (into b.tc) exceeds the depth-1 policy.
        assert!(fs.metadata(FPath::new("a.tc")).is_ok());
        assert!(fs.open(FPath::new("a.tc/b.tc/c.txt")).is_err());
    }

    #[test]
    fn entry_limit_is_enforced_in_read_dir() {
        let entries: Vec<(&str, &str)> = vec![("a", "1"), ("b", "2"), ("c", "3")];
        let base =
            InMemoryVirtualFileSystem::new().with_file("report.tc", build_toy_container(&entries));
        let resolver = Arc::new(
            MountResolver::builder()
                .factory(Arc::new(ToyContainerFactory))
                .limits(Limits {
                    max_entries_per_container: 2,
                    ..Limits::default()
                })
                .build(),
        );
        let fs = ContainerFs::new(Arc::new(base), resolver);
        let results: Vec<_> = fs.read_dir(FPath::new("report.tc")).unwrap().collect();
        assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 2);
        assert_eq!(results.iter().filter(|r| r.is_err()).count(), 1);
    }

    #[test]
    fn descent_policy_default_descends_into_nothing() {
        let policy = DescentPolicy::default();
        assert_eq!(policy.extensions, Some(BTreeSet::new()));
    }

    #[test]
    fn descent_policy_from_resolver_derives_extensions_from_registered_factories() {
        let policy = DescentPolicy::from_resolver(&resolver());
        assert!(policy.extensions.unwrap().contains("tc"));
    }

    #[test]
    fn a_file_with_an_unlisted_extension_is_never_attempted_as_a_container() {
        // Same magic bytes, but a ".txt" extension the default policy doesn't allow -- proves
        // the extension gate, not just the magic probe, controls descent.
        let base = InMemoryVirtualFileSystem::new()
            .with_file("report.txt", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        let meta = fs.metadata(FPath::new("report.txt")).unwrap();
        assert!(!meta.attributes.contains(FileAttributes::CONTAINER));
        assert!(fs.open(FPath::new("report.txt/inner.txt")).is_err());
    }

    #[test]
    fn path_attributes_forward_container_depth_for_a_nested_path() {
        let base = InMemoryVirtualFileSystem::new()
            .with_file("report.tc", build_toy_container(&[("inner.txt", "hello")]));
        let fs = ContainerFs::new(Arc::new(base), resolver());
        let attrs = fs
            .as_attributes()
            .unwrap()
            .attributes(FPath::new("report.tc/inner.txt"))
            .unwrap();
        assert_eq!(
            attrs.get(&Text::Borrowed("container.depth")),
            Some(&Field::U64(1))
        );
    }

    #[test]
    fn send_sync_holds() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<ContainerFs>();
        assert_send_sync::<Arc<dyn FileSystem>>();
    }

    #[test]
    fn one_resolver_per_root_is_documented_not_silently_broken() {
        // Two ContainerFs over two DIFFERENT evidence roots sharing one resolver: this is the
        // documented hazard (identical-looking locators collide), not something this test
        // asserts is fixed -- it just pins that a shared resolver doesn't panic and that each
        // fs's own base bytes are what get mounted (the raw resolver cache correctness itself is
        // covered by core/resolver.rs's own tests).
        let shared = resolver();
        let base_a = Arc::new(
            InMemoryVirtualFileSystem::new()
                .with_file("x.tc", build_toy_container(&[("a.txt", "A")])),
        );
        let base_b = Arc::new(
            InMemoryVirtualFileSystem::new()
                .with_file("x.tc", build_toy_container(&[("a.txt", "A")])),
        );
        let fs_a = ContainerFs::new(base_a, Arc::clone(&shared));
        let fs_b = ContainerFs::new(base_b, shared);
        assert_eq!(fs_a.read_all(FPath::new("x.tc/a.txt")).unwrap(), b"A");
        assert_eq!(fs_b.read_all(FPath::new("x.tc/a.txt")).unwrap(), b"A");
    }

    #[allow(unused)]
    fn cancellation_token_is_pluggable() {
        let fs = ContainerFs::new(Arc::new(InMemoryVirtualFileSystem::new()), resolver());
        let _ = fs.with_cancellation(CancellationToken::new());
    }
}
