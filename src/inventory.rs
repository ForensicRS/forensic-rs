//! The inventory: every entry of a source's filesystem, listed once, as a stream.
//!
//! Without it, every parser walks the whole filesystem to find its files and keeps its own
//! list: N walks of a disk image and N lists in memory. The inventory is written once per
//! source by [`InventoryBuilder`], entry by entry, into an [`InventoryWriter`]; parsers then
//! locate their artifacts with one pass over it (`ParseContext::locate_artifact_files` uses it
//! when [`TriageSources`](crate::pipeline::sources::TriageSources) carries one). See ADR-0008.
//!
//! - **Order:** walk order over sorted directory listings, so the same evidence gives the
//!   same inventory, entry for entry.
//! - **Format:** each file's winning format factory and score, from a header probe
//!   ([`MountResolver::probe`]), never a mount.
//! - **No content hashes.** Hashing every byte of a disk image just to list it is the wrong
//!   default: [`hash_entry`] hashes one entry when it becomes a task input.
//! - **Storage** is the caller's: [`MemoryInventory`] for tests and small sources; a
//!   file-backed [`Inventory`] (downstream) keeps a large one off the heap.

use std::sync::Arc;

use crate::core::cancel::CancellationToken;
use crate::core::fs::walk::WalkOptions;
use crate::core::locator::{EvidenceLocator, LocatorSegment};
use crate::core::path::{FPath, FPathBuf};
use crate::core::resolver::MountResolver;
use crate::err::ForensicResult;
use crate::traits::digest::{ContentAddress, Digest};
use crate::traits::vfs::{FileSystem, FileSystemExt, VFileType};

/// What kind of entry an [`InventoryEntry`] is.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
    Symlink,
}

impl From<VFileType> for EntryKind {
    fn from(file_type: VFileType) -> Self {
        match file_type {
            VFileType::Directory => EntryKind::Directory,
            VFileType::Symlink => EntryKind::Symlink,
            _ => EntryKind::File,
        }
    }
}

/// One entry of a source's filesystem.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq)]
pub struct InventoryEntry {
    /// The path inside the source's filesystem, as its walk reports it.
    pub path: String,
    pub kind: EntryKind,
    /// Size in bytes of a file, when the backend reports it. Always `None` for a directory:
    /// a directory's size is a property of the filesystem holding it (ext4 reports 4096, XFS
    /// varies with its entries), not of the evidence, so the same evidence copied between hosts
    /// would give different inventories (ADR-0005).
    pub size: Option<u64>,
    /// `FileAttributes` bits (`CONTAINER`, `VOLUME`, ...).
    pub attributes: u32,
    /// The format factory that claims the file (by name), when it was probed and one does.
    pub format: Option<String>,
    /// How strongly: `Weak`, `Strong` or `Exact`.
    pub format_score: Option<String>,
    /// A symlink's target as the evidence stores it ([`FileSystem::read_link`]), so the
    /// inventory's digest covers what each link points at; left out of the serialized entry
    /// otherwise, which keeps the inventory of a source without links unchanged.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub link_target: Option<String>,
}

impl InventoryEntry {
    pub fn path(&self) -> &FPath {
        FPath::new(&self.path)
    }

    /// The entry's locator inside its source.
    pub fn locator(&self) -> EvidenceLocator {
        EvidenceLocator::root().push(LocatorSegment::Path(FPathBuf::from(self.path.clone())))
    }
}

/// A source's inventory, read back entry by entry in the order it was written.
pub trait Inventory: Send + Sync {
    fn entries(&self) -> Box<dyn Iterator<Item = ForensicResult<InventoryEntry>> + '_>;
    /// Number of entries.
    fn len(&self) -> u64;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where an [`InventoryBuilder`] writes entries, one at a time.
pub trait InventoryWriter {
    fn write(&mut self, entry: &InventoryEntry) -> ForensicResult<()>;
    /// Called once after the last entry.
    fn finish(&mut self) -> ForensicResult<()> {
        Ok(())
    }
}

/// An inventory in a `Vec`: for tests and small sources. A large source belongs in a
/// file-backed [`Inventory`] (ADR-0008).
#[derive(Debug, Default, Clone)]
pub struct MemoryInventory {
    entries: Vec<InventoryEntry>,
}

impl MemoryInventory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Inventory for MemoryInventory {
    fn entries(&self) -> Box<dyn Iterator<Item = ForensicResult<InventoryEntry>> + '_> {
        Box::new(self.entries.iter().cloned().map(Ok))
    }

    fn len(&self) -> u64 {
        self.entries.len() as u64
    }
}

impl InventoryWriter for MemoryInventory {
    fn write(&mut self, entry: &InventoryEntry) -> ForensicResult<()> {
        self.entries.push(entry.clone());
        Ok(())
    }
}

/// What a build saw.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct InventoryStats {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    /// Files a format factory claimed.
    pub probed: u64,
    /// Entries or subtrees that could not be read; the walk went on past them.
    pub errors: u64,
}

/// Walks a source's filesystem once and writes its inventory as it goes: memory stays
/// constant whatever the number of entries.
pub struct InventoryBuilder<'a> {
    resolver: Option<&'a MountResolver>,
    cancellation: CancellationToken,
    descend_into_containers: bool,
}

impl<'a> InventoryBuilder<'a> {
    pub fn new() -> Self {
        Self {
            resolver: None,
            cancellation: CancellationToken::new(),
            descend_into_containers: false,
        }
    }

    /// Records each file's format, probed with `resolver`'s factories.
    #[must_use]
    pub fn probe_with(mut self, resolver: &'a MountResolver) -> Self {
        self.resolver = Some(resolver);
        self
    }

    #[must_use]
    pub fn cancellation(mut self, cancellation: CancellationToken) -> Self {
        self.cancellation = cancellation;
        self
    }

    /// Lists the members of containers (files a `ContainerFs` flags) too.
    #[must_use]
    pub fn descend_into_containers(mut self, descend: bool) -> Self {
        self.descend_into_containers = descend;
        self
    }

    /// Writes every entry of `vfs` into `writer`, in walk order, then calls `finish`.
    pub fn build(
        &self,
        vfs: &Arc<dyn FileSystem>,
        writer: &mut dyn InventoryWriter,
    ) -> ForensicResult<InventoryStats> {
        let mut stats = InventoryStats::default();
        let opts =
            WalkOptions::default().with_descend_into_containers(self.descend_into_containers);
        for item in vfs.walk(FPath::new(""), &opts) {
            if self.cancellation.is_cancelled() {
                return Err(crate::err::ForensicError::cancelled("InventoryBuilder"));
            }
            let entry = match item {
                Ok(entry) => entry,
                Err(_) => {
                    stats.errors += 1;
                    continue;
                }
            };
            let metadata = match entry.metadata.clone() {
                Some(metadata) => Some(metadata),
                None => vfs.metadata(&entry.path).ok(),
            };
            let kind = EntryKind::from(entry.file_type);
            match kind {
                EntryKind::File => stats.files += 1,
                EntryKind::Directory => stats.directories += 1,
                EntryKind::Symlink => stats.symlinks += 1,
            }
            let mut record = InventoryEntry {
                path: entry.path.as_str().to_string(),
                kind,
                size: match kind {
                    EntryKind::Directory => None,
                    _ => metadata.as_ref().map(|m| m.size),
                },
                attributes: metadata.as_ref().map_or(0, |m| m.attributes.bits()),
                format: None,
                format_score: None,
                link_target: None,
            };
            if kind == EntryKind::Symlink {
                match vfs.read_link(&entry.path) {
                    Ok(target) => record.link_target = Some(target.as_str().to_string()),
                    // A backend that lists links but cannot read them: nothing to record.
                    Err(e) if e.is_unsupported() => {}
                    Err(_) => stats.errors += 1,
                }
            }
            if kind == EntryKind::File
                && let Some(resolver) = self.resolver
            {
                match self.probe(resolver, vfs, &record) {
                    Ok(Some((name, score))) => {
                        stats.probed += 1;
                        record.format = Some(name.to_string());
                        record.format_score = Some(format!("{score:?}"));
                    }
                    Ok(None) => {}
                    Err(_) => stats.errors += 1,
                }
            }
            writer.write(&record)?;
        }
        writer.finish()?;
        Ok(stats)
    }

    fn probe(
        &self,
        resolver: &MountResolver,
        vfs: &Arc<dyn FileSystem>,
        entry: &InventoryEntry,
    ) -> ForensicResult<Option<(&'static str, crate::traits::format::ProbeScore)>> {
        let mut file = vfs.open(entry.path())?;
        resolver.probe(vfs, &entry.locator(), file.as_mut(), &self.cancellation)
    }
}

impl Default for InventoryBuilder<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// The content address of one inventory entry, streamed through `digest` in 64 KiB reads.
/// Called when a file becomes a task input, not for every entry (ADR-0008).
pub fn hash_entry(
    vfs: &dyn FileSystem,
    entry: &InventoryEntry,
    mut digest: Box<dyn Digest>,
) -> ForensicResult<ContentAddress> {
    use std::io::Read;
    let mut file = vfs.open(entry.path())?;
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        digest.update(&buf[..n]);
    }
    Ok(digest.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::testing::InMemoryVirtualFileSystem;

    fn fs() -> Arc<dyn FileSystem> {
        Arc::new(
            InMemoryVirtualFileSystem::new()
                .with_file(
                    "Windows/System32/winevt/Logs/Security.evtx",
                    b"ElfFile\0".to_vec(),
                )
                .with_file("Windows/notes.txt", b"text".to_vec())
                .with_file("Users/alice/NTUSER.DAT", b"regf".to_vec()),
        )
    }

    #[test]
    fn lists_every_entry_once_in_a_stable_order() {
        let (mut a, mut b) = (MemoryInventory::new(), MemoryInventory::new());
        let stats = InventoryBuilder::new().build(&fs(), &mut a).unwrap();
        InventoryBuilder::new().build(&fs(), &mut b).unwrap();
        assert_eq!(stats.files, 3);
        let paths: Vec<String> = a.entries().map(|e| e.unwrap().path).collect();
        let again: Vec<String> = b.entries().map(|e| e.unwrap().path).collect();
        assert_eq!(paths, again);
        let unique: std::collections::BTreeSet<&String> = paths.iter().collect();
        assert_eq!(unique.len(), paths.len());
        assert!(paths.iter().any(|p| p.ends_with("Security.evtx")));
        let txt = a
            .entries()
            .map(Result::unwrap)
            .find(|e| e.path.ends_with("notes.txt"))
            .unwrap();
        assert_eq!((txt.kind, txt.size), (EntryKind::File, Some(4)));
    }

    /// The same tree on another host's filesystem: directories report a different size and
    /// every entry different birth and access times, as an ext4 and an XFS copy do.
    struct OtherHost {
        inner: Arc<dyn FileSystem>,
        dir_size: u64,
        stamp: i64,
    }

    impl FileSystem for OtherHost {
        fn open(&self, path: &FPath) -> ForensicResult<Box<dyn crate::traits::vfs::VirtualFile>> {
            self.inner.open(path)
        }
        fn metadata(&self, path: &FPath) -> ForensicResult<crate::traits::vfs::VMetadata> {
            let mut meta = self.inner.metadata(path)?;
            if meta.file_type == VFileType::Directory {
                meta.size = self.dir_size;
            }
            let t = crate::utils::time::ForensicTimestamp::from_unix_secs(self.stamp);
            meta.times.created = Some(t);
            meta.times.accessed = Some(t);
            Ok(meta)
        }
        fn read_dir(
            &self,
            path: &FPath,
        ) -> ForensicResult<
            Box<dyn Iterator<Item = ForensicResult<crate::traits::vfs::DirEntry>> + '_>,
        > {
            // No metadata in the listing, so every entry's metadata comes from `metadata`.
            Ok(Box::new(self.inner.read_dir(path)?.map(|entry| {
                entry.map(|mut entry| {
                    entry.metadata = None;
                    entry
                })
            })))
        }
        fn source(&self) -> crate::traits::vfs::SourceKind {
            self.inner.source()
        }
        fn case_sensitivity(&self) -> crate::traits::vfs::CaseSensitivity {
            self.inner.case_sensitivity()
        }
    }

    #[test]
    fn the_same_tree_on_another_host_gives_the_same_inventory() {
        let entries = |dir_size, stamp| {
            let host: Arc<dyn FileSystem> = Arc::new(OtherHost {
                inner: fs(),
                dir_size,
                stamp,
            });
            let mut inventory = MemoryInventory::new();
            InventoryBuilder::new()
                .build(&host, &mut inventory)
                .unwrap();
            inventory.entries().map(Result::unwrap).collect::<Vec<_>>()
        };
        let (ext4, xfs) = (entries(4096, 1_700_000_000), entries(54, 1_800_000_000));
        assert_eq!(ext4, xfs);
        let directories: Vec<&InventoryEntry> = ext4
            .iter()
            .filter(|e| e.kind == EntryKind::Directory)
            .collect();
        assert!(!directories.is_empty());
        assert!(
            directories.iter().all(|e| e.size.is_none()),
            "{directories:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_inventoried_with_its_stored_target() {
        use crate::core::fs::{ChRootFileSystem, StdVirtualFS};

        let base =
            std::env::temp_dir().join(format!("forensic_rs_inv_links_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/hosts"), b"127.0.0.1").unwrap();
        std::os::unix::fs::symlink("/dev/null", base.join("etc/masked.service")).unwrap();
        let root = base.to_string_lossy().into_owned();
        let vfs: Arc<dyn FileSystem> = Arc::new(ChRootFileSystem::new(
            root.as_str(),
            Arc::new(StdVirtualFS::confined_to(&root).unwrap()),
        ));
        let mut inventory = MemoryInventory::new();
        let stats = InventoryBuilder::new().build(&vfs, &mut inventory).unwrap();
        std::fs::remove_dir_all(&base).unwrap();

        assert_eq!((stats.symlinks, stats.errors), (1, 0));
        let entries: Vec<InventoryEntry> = inventory.entries().map(|e| e.unwrap()).collect();
        let target = |name: &str| {
            entries
                .iter()
                .find(|e| e.path.ends_with(name))
                .map(|e| e.link_target.clone())
        };
        assert_eq!(
            target("masked.service"),
            Some(Some("/dev/null".to_string()))
        );
        assert_eq!(target("hosts"), Some(None));
        #[cfg(feature = "serde")]
        {
            let hosts = entries.iter().find(|e| e.path.ends_with("hosts")).unwrap();
            let json = serde_json::to_string(hosts).unwrap();
            assert!(!json.contains("link_target"), "{json}");
        }
    }

    #[test]
    fn hashes_an_entry_on_demand() {
        struct Sum(u64);
        impl Digest for Sum {
            fn algorithm(&self) -> crate::traits::digest::DigestAlgorithm {
                crate::traits::digest::DigestAlgorithm::Other("sum")
            }
            fn update(&mut self, bytes: &[u8]) {
                self.0 += bytes.iter().map(|b| u64::from(*b)).sum::<u64>();
            }
            fn finish(self: Box<Self>) -> ContentAddress {
                ContentAddress::new(self.algorithm(), self.0.to_le_bytes().to_vec())
            }
        }
        let mut inventory = MemoryInventory::new();
        InventoryBuilder::new()
            .build(&fs(), &mut inventory)
            .unwrap();
        let entry = inventory
            .entries()
            .map(Result::unwrap)
            .find(|e| e.path.ends_with("notes.txt"))
            .unwrap();
        let address = hash_entry(fs().as_ref(), &entry, Box::new(Sum(0))).unwrap();
        let expected: u64 = b"text".iter().map(|b| u64::from(*b)).sum();
        assert_eq!(address.bytes.as_ref(), expected.to_le_bytes());
    }
}
