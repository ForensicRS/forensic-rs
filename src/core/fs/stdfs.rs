use std::{io::ErrorKind, time::SystemTime};

use crate::{
    core::path::{FPath, FPathBuf},
    err::{ForensicError, ForensicResult},
    traits::vfs::{
        DirEntry, FileAttributes, FileSystem, MacbTimes, SourceKind, VFileType, VMetadata,
        VirtualFile,
    },
    utils::time::ForensicTimestamp,
};

/// this is an error handling routine.
///
/// - if `ts_res` contains a valid system timestamp `ts`, then `Ok(Some(ts))` is returned
/// - if `ts_res` contains a value outside the canonical timestamp range, then Err(_) is returned
/// - if `ts_res` contains an error, then:
///    - if `kind() == Unsupported` then Ok(None) is returned (because this is not an error)
///    - otherwise, the error is returned
fn timestamp_from(
    ts_res: std::io::Result<SystemTime>,
) -> ForensicResult<Option<ForensicTimestamp>> {
    match ts_res {
        Ok(ts) => ForensicTimestamp::try_from_system_time(ts)
            .map(Some)
            .map_err(|_| {
                ForensicError::illegal_timestamp(
                    0,
                    format!("timestamp {ts:?} cannot be represented").into(),
                )
            }),
        Err(why) => {
            if why.kind() == ErrorKind::Unsupported {
                Ok(None)
            } else {
                Err(why.into())
            }
        }
    }
}

/// A basic Virtual filesystem that uses the Rust standard library filesystem
///
/// [`StdVirtualFS::new`] reads any host path and follows symlinks wherever they lead.
/// [`StdVirtualFS::confined_to`] is for a folder of evidence: a symlink is still followed when
/// it resolves inside the folder (collectors keep links such as `etc/localtime`), but a path
/// whose real location leaves the folder is never opened or measured. It is an error naming the
/// link and its stored target, so the host's own files can't stand in for evidence.
#[derive(Clone, Default)]
pub struct StdVirtualFS {
    /// The canonical root a confined filesystem never reads outside of.
    root: Option<std::path::PathBuf>,
}

impl StdVirtualFS {
    pub fn new() -> Self {
        Self::default()
    }

    /// A filesystem that reads only inside `root` (see the type's documentation). `root` must
    /// exist.
    pub fn confined_to(root: impl AsRef<std::path::Path>) -> ForensicResult<Self> {
        Ok(Self {
            root: Some(std::fs::canonicalize(root)?),
        })
    }

    /// `path` on the host, after checking it stays inside the root of a confined filesystem.
    fn checked(&self, path: &FPath) -> ForensicResult<std::path::PathBuf> {
        let host = path.to_std_path();
        let Some(root) = &self.root else {
            return Ok(host);
        };
        // A path that does not exist fails here with its own I/O error, as `open` would.
        let real = std::fs::canonicalize(&host)?;
        if real.starts_with(root) {
            return Ok(host);
        }
        Err(ForensicError::io_error(
            ErrorKind::PermissionDenied,
            format!(
                "{} leaves the evidence folder: a symlink is not followed out of it",
                escaping_link(root, &host)
            ),
        ))
    }
}

/// The symlink that takes `host` out of `root`, as `relative/link -> stored target`: the
/// evidence's own view of the escape, never the host path it resolves to (docs/adr/
/// 0005-determinism-contract.md). Only a link inside `root` whose target leaves it counts: a
/// link above the folder (macOS's `/var -> /private/var`) or one that stays inside is not the
/// escape.
fn escaping_link(root: &std::path::Path, host: &std::path::Path) -> String {
    let mut prefix = std::path::PathBuf::new();
    for component in host.components() {
        prefix.push(component);
        let is_link = std::fs::symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink());
        if !is_link {
            continue;
        }
        let Some(parent) = prefix
            .parent()
            .and_then(|p| std::fs::canonicalize(p).ok())
            .filter(|p| p.starts_with(root))
        else {
            continue;
        };
        let leaves = std::fs::canonicalize(&prefix).map_or(true, |real| !real.starts_with(root));
        if !leaves {
            continue;
        }
        let name = prefix.file_name().unwrap_or_default();
        let relative = parent.join(name);
        let relative = relative
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| name.to_string_lossy().into_owned());
        let target = std::fs::read_link(&prefix)
            .map(|t| t.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "?".to_string());
        return format!("{relative} -> {target}");
    }
    "a path".to_string()
}

pub struct StdVirtualFile {
    pub file: std::fs::File,
}

impl std::io::Read for StdVirtualFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }
}
impl std::io::Seek for StdVirtualFile {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.file.seek(pos)
    }
}
impl VirtualFile for StdVirtualFile {
    fn metadata(&self) -> ForensicResult<VMetadata> {
        let metadata = self.file.metadata()?;
        let file_type = if metadata.file_type().is_dir() {
            VFileType::Directory
        } else if metadata.file_type().is_symlink() {
            VFileType::Symlink
        } else {
            VFileType::File
        };
        let created = timestamp_from(metadata.created())?;
        let accessed = timestamp_from(metadata.accessed())?;
        let modified = timestamp_from(metadata.modified())?;

        Ok(VMetadata {
            file_type,
            size: metadata.len(),
            allocated_size: None,
            times: MacbTimes {
                modified,
                accessed,
                changed: None,
                created,
                filename_times: None,
            },
            id: None,
            attributes: FileAttributes::empty(),
        })
    }

    /// `pread` on a duplicated descriptor: shares nothing with this handle's cursor, so any
    /// number of readers can use it at once. Unix only -- Windows' `seek_read` moves the
    /// cursor of the file object both handles share, so there the caller gets the locked
    /// fallback from `into_read_at` instead of a reader that silently disturbs this one.
    #[cfg(unix)]
    fn as_read_at(&self) -> Option<std::sync::Arc<dyn crate::traits::vfs::ReadAt>> {
        let file = self.file.try_clone().ok()?;
        let size = file.metadata().ok()?.len();
        Some(std::sync::Arc::new(StdReadAt { file, size }))
    }
}

/// Positional reads over a duplicated descriptor. The size is fixed when it is created: an
/// image being analysed does not grow, and a file that does is live evidence, read as it was
/// when the reader was made.
#[cfg(unix)]
struct StdReadAt {
    file: std::fs::File,
    size: u64,
}

#[cfg(unix)]
impl crate::traits::vfs::ReadAt for StdReadAt {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        if offset >= self.size {
            return Ok(0);
        }
        let remaining = self.size - offset;
        let want = usize::try_from(remaining).map_or(buf.len(), |r| buf.len().min(r));
        self.file.read_at(&mut buf[..want], offset)
    }

    fn size(&self) -> u64 {
        self.size
    }
}

// ---------------------------------------------------------------------
// RFC 0001 FileSystem redesign.
// ---------------------------------------------------------------------
impl FileSystem for StdVirtualFS {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        Ok(Box::new(StdVirtualFile {
            file: std::fs::File::open(self.checked(path)?)?,
        }))
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        let metadata = std::fs::metadata(self.checked(path)?)?;
        let file_type = if metadata.file_type().is_dir() {
            VFileType::Directory
        } else if metadata.file_type().is_symlink() {
            VFileType::Symlink
        } else {
            VFileType::File
        };

        let created = timestamp_from(metadata.created())?;
        let accessed = timestamp_from(metadata.accessed())?;
        let modified = timestamp_from(metadata.modified())?;

        Ok(VMetadata {
            file_type,
            size: metadata.len(),
            allocated_size: None,
            times: MacbTimes {
                modified,
                accessed,
                changed: None,
                created,
                filename_times: None,
            },
            id: None,
            attributes: FileAttributes::empty(),
        })
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        // `std::fs::read_dir` yields entries in whatever order the host filesystem keeps them,
        // which differs between machines and filesystems for the same files. Sort by path so a
        // walk over a folder of evidence is a function of the evidence alone
        // (docs/adr/0005-determinism-contract.md). Entries that fail to read keep their relative
        // order, after the sorted ones.
        let iter = std::fs::read_dir(self.checked(path)?)?;
        let (mut entries, errors): (Vec<_>, Vec<_>) = iter
            .map(|entry| {
                let entry = entry?;
                let file_type = entry.file_type()?;
                let file_type = if file_type.is_dir() {
                    VFileType::Directory
                } else if file_type.is_symlink() {
                    VFileType::Symlink
                } else {
                    VFileType::File
                };
                Ok(DirEntry {
                    path: FPathBuf::from(entry.path().to_string_lossy().into_owned()),
                    file_type,
                    metadata: None,
                })
            })
            .partition(|entry: &ForensicResult<DirEntry>| entry.is_ok());
        entries.sort_by(|a, b| match (a, b) {
            (Ok(a), Ok(b)) => a.path.as_str().cmp(b.path.as_str()),
            _ => std::cmp::Ordering::Equal,
        });
        Ok(Box::new(entries.into_iter().chain(errors)))
    }

    fn source(&self) -> SourceKind {
        SourceKind::Live
    }
}

#[cfg(test)]
mod tst {
    use std::io::Write;

    use crate::core::fs::StdVirtualFS;

    const CONTENT: &str = "File_Content_Of_VFS";

    #[cfg(unix)]
    #[test]
    fn a_confined_filesystem_follows_links_inside_and_refuses_links_out() {
        use crate::core::path::FPath;
        use crate::traits::vfs::{FileSystem, FileSystemExt, VFileType};
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("forensic_rs_stdfs_confined_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // The folder is reached through a symlinked parent, as every temp directory is on
        // macOS (`/var -> /private/var`): that link is above the evidence, not an escape.
        std::fs::create_dir_all(base.join("real")).unwrap();
        symlink(base.join("real"), base.join("alias")).unwrap();
        let (root, outside) = (base.join("alias").join("evidence"), base.join("host"));
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("etc/zone"), b"Europe/Madrid").unwrap();
        std::fs::write(outside.join("secret"), b"host file").unwrap();
        symlink("zone", root.join("etc/localtime")).unwrap(); // inside
        symlink(outside.join("secret"), root.join("etc/passwd")).unwrap(); // out, a file
        symlink(&outside, root.join("hostdir")).unwrap(); // out, a directory

        let at = |p: &str| root.join(p).to_string_lossy().into_owned();
        let fs = StdVirtualFS::confined_to(&root).unwrap();
        assert_eq!(
            fs.read_all(FPath::new(&at("etc/localtime"))).unwrap(),
            b"Europe/Madrid"
        );
        for (path, link) in [
            ("etc/passwd", "etc/passwd -> "),
            ("hostdir/secret", "hostdir -> "),
        ] {
            let error = fs
                .open(FPath::new(&at(path)))
                .err()
                .expect("refused")
                .to_string();
            assert!(error.contains(link), "{error}");
            assert!(error.contains("leaves the evidence folder"), "{error}");
            assert!(fs.metadata(FPath::new(&at(path))).is_err());
        }
        assert!(fs.read_dir(FPath::new(&at("hostdir"))).is_err());
        // The links are still listed, as links.
        let kinds: Vec<(String, VFileType)> = fs
            .read_dir(FPath::new(&at("etc")))
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| (e.file_name().unwrap().to_string(), e.file_type))
            .collect();
        assert!(
            kinds.contains(&("passwd".to_string(), VFileType::Symlink)),
            "{kinds:?}"
        );
        // Unconfined, the host is reachable as before.
        assert_eq!(
            StdVirtualFS::new()
                .read_all(FPath::new(&at("etc/passwd")))
                .unwrap(),
            b"host file"
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn read_dir_lists_entries_sorted_by_path() {
        use crate::core::path::FPath;
        use crate::traits::vfs::FileSystem;

        let dir =
            std::env::temp_dir().join(format!("forensic_rs_stdfs_sorted_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // Created out of order, so a listing in creation order would not be sorted. No two
        // names differ only by case: NTFS and APFS would make them one file.
        for name in ["d.evtx", "c.evtx", "a.evtx", "B.evtx"] {
            std::fs::write(dir.join(name), b"x").unwrap();
        }
        std::fs::create_dir(dir.join("0sub")).unwrap();

        let dir_str = dir.to_string_lossy().into_owned();
        let names: Vec<String> = FileSystem::read_dir(&StdVirtualFS::new(), FPath::new(&dir_str))
            .unwrap()
            .map(|e| e.unwrap().file_name().unwrap().to_string())
            .collect();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(names, ["0sub", "B.evtx", "a.evtx", "c.evtx", "d.evtx"]);
    }

    #[test]
    fn new_filesystem_trait_reads_the_same_file() {
        use crate::core::path::FPath;
        use crate::traits::vfs::{FileSystem, FileSystemExt, SourceKind};

        // An isolated per-test subdirectory, not the bare shared system temp
        // root: `read_dir` below lists this directory's full contents, and
        // other tests in this suite write into the shared root directly.
        let dir = std::env::temp_dir().join(format!(
            "forensic_rs_stdfs_new_trait_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let tmp_file = dir.join("test_vfs_file_new_trait.txt");
        let mut file = std::fs::File::create(&tmp_file).unwrap();
        file.write_all(CONTENT.as_bytes()).unwrap();
        drop(file);

        let fs = StdVirtualFS::new();
        assert_eq!(fs.source(), SourceKind::Live);
        let tmp_file_str = tmp_file.to_string_lossy().into_owned();
        let path = FPath::new(&tmp_file_str);
        assert_eq!(fs.read_all(path).unwrap(), CONTENT.as_bytes());
        assert!(fs.exists(path));

        let dir_str = dir.to_string_lossy().into_owned();
        let dir_path = FPath::new(&dir_str);
        let names: Vec<String> = FileSystem::read_dir(&fs, dir_path)
            .unwrap()
            .filter_map(|e| e.ok().and_then(|e| e.file_name().map(str::to_string)))
            .collect();
        assert!(names.contains(&"test_vfs_file_new_trait.txt".to_string()));

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
