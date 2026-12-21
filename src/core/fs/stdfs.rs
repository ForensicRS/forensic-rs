use std::{io::ErrorKind, time::SystemTime};

use crate::{
    core::path::{FPath, FPathBuf},
    err::{ForensicError, ForensicResult},
    traits::vfs::{
        CaseSensitivity, DirEntry, FileAttributes, FileSystem, MacbTimes, SourceKind, VFileType,
        VMetadata, VirtualFile,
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
/// [`StdVirtualFS::confined_to`] is for a folder of evidence, and never reads outside it. It
/// resolves every symlink itself, the way the system the evidence came from would, as if the
/// folder were its root (a chroot):
///
/// - a relative target resolves from the link's directory (`etc/localtime -> zone`);
/// - an absolute target resolves from the folder, not from the examiner's root: in a collected
///   Linux root, `etc/systemd/system/syslog.service -> /usr/lib/systemd/system/rsyslog.service`
///   is the collection's own `usr/lib/...`, and an absolute target never reaches a host file;
/// - a `..` that would climb above the folder is an error naming the link and its stored
///   target: a folder of evidence is not always a filesystem root, so nothing it could mean is
///   inside the evidence;
/// - more than [`MAX_LINK_HOPS`] links on one path (a loop) is an error.
///
/// The file opened is the resolved path, so the operating system follows no link of its own.
#[derive(Clone, Default)]
pub struct StdVirtualFS {
    /// The root of a confined filesystem.
    root: Option<ConfinedRoot>,
}

#[derive(Clone)]
struct ConfinedRoot {
    /// As given (made absolute): the prefix the caller's paths carry.
    given: std::path::PathBuf,
    /// Canonical: where links are resolved from.
    real: std::path::PathBuf,
    /// Whether the host treats names that differ in case as one, probed at the root.
    sensitivity: CaseSensitivity,
}

/// The most symlinks one confined path may go through, as Linux's `MAXSYMLINKS`.
pub const MAX_LINK_HOPS: usize = 40;

impl StdVirtualFS {
    pub fn new() -> Self {
        Self::default()
    }

    /// A filesystem that reads only inside `root` (see the type's documentation). `root` must
    /// exist.
    pub fn confined_to(root: impl AsRef<std::path::Path>) -> ForensicResult<Self> {
        let root = root.as_ref();
        Ok(Self {
            root: Some(ConfinedRoot {
                given: std::path::absolute(root)?,
                real: std::fs::canonicalize(root)?,
                sensitivity: probe_case_sensitivity(root),
            }),
        })
    }

    /// Where to read `path` on the host: as it is when unconfined, or resolved inside the root
    /// of a confined filesystem.
    fn checked(&self, path: &FPath) -> ForensicResult<std::path::PathBuf> {
        let host = path.to_std_path();
        let Some(root) = &self.root else {
            return Ok(host);
        };
        let host = std::path::absolute(&host)?;
        let relative = host
            .strip_prefix(&root.given)
            .or_else(|_| host.strip_prefix(&root.real))
            .map_err(|_| {
                ForensicError::io_error(
                    ErrorKind::PermissionDenied,
                    "the path is not inside the evidence folder".to_string(),
                )
            })?;
        resolve_in_root(&root.real, relative)
    }
}

/// Whether the directory `dir` is on a file system that treats names differing only in case as
/// one. It takes an entry of the directory whose name has a letter, swaps the case of its ASCII
/// letters and looks the result up: found as the same file means insensitive, not found means
/// sensitive, and found as another file (both spellings exist) means sensitive. A directory with
/// no such entry cannot say, and gets the platform's usual answer (insensitive on Windows and
/// macOS, sensitive elsewhere). A per-directory setting (Windows, ext4 casefold) is the
/// directory's own; a caller that needs another directory's answer probes that one.
pub fn probe_case_sensitivity(dir: &std::path::Path) -> CaseSensitivity {
    let default = if cfg!(any(windows, target_os = "macos")) {
        CaseSensitivity::Insensitive
    } else {
        CaseSensitivity::Sensitive
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return default;
    };
    // Sorted, and bounded: the answer does not depend on the host's listing order.
    let mut names: Vec<std::ffi::OsString> = entries
        .filter_map(Result::ok)
        .map(|e| e.file_name())
        .take(4096)
        .collect();
    names.sort();
    for name in names.iter().filter_map(|n| n.to_str()) {
        let swapped: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c
                }
            })
            .collect();
        if swapped == name {
            continue;
        }
        let Ok(original) = std::fs::symlink_metadata(dir.join(name)) else {
            continue;
        };
        return match std::fs::symlink_metadata(dir.join(&swapped)) {
            Ok(other) if same_file(&original, &other) => CaseSensitivity::Insensitive,
            Ok(_) => CaseSensitivity::Sensitive,
            Err(e) if e.kind() == ErrorKind::NotFound => CaseSensitivity::Sensitive,
            Err(_) => continue,
        };
    }
    default
}

#[cfg(unix)]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Without file identities, the same type, size and modification time are taken as the same
/// file: two different files with all three equal would need to differ in case only, which is
/// the question being asked.
#[cfg(not(unix))]
fn same_file(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.file_type() == b.file_type() && a.len() == b.len() && a.modified().ok() == b.modified().ok()
}

/// `relative` resolved inside `root` with chroot semantics (see [`StdVirtualFS`]): a path with
/// no symlink left in it, always under `root`. A missing component ends the resolution; the
/// rest is appended as it is, and opening it fails with its own "not found".
fn resolve_in_root(
    root: &std::path::Path,
    relative: &std::path::Path,
) -> ForensicResult<std::path::PathBuf> {
    use std::collections::VecDeque;
    use std::path::Component;

    let mut current = root.to_path_buf();
    let mut pending: VecDeque<std::ffi::OsString> = VecDeque::new();
    let push_front = |pending: &mut VecDeque<std::ffi::OsString>, path: &std::path::Path| {
        let parts: Vec<std::ffi::OsString> = path
            .components()
            .filter_map(|c| match c {
                Component::Normal(n) => Some(n.to_os_string()),
                Component::ParentDir => Some("..".into()),
                // A drive, root or `.`: an absolute target restarts at the root (below).
                _ => None,
            })
            .collect();
        for part in parts.into_iter().rev() {
            pending.push_front(part);
        }
    };
    push_front(&mut pending, relative);
    // The link whose target is being resolved, for an error: `relative/link -> target`.
    let mut via: Option<String> = None;
    let mut hops = 0usize;
    let mut missing = false;
    while let Some(part) = pending.pop_front() {
        if missing {
            current.push(part);
            continue;
        }
        if part == ".." {
            if current == root {
                let what = via.unwrap_or_else(|| "the path".to_string());
                return Err(ForensicError::io_error(
                    ErrorKind::PermissionDenied,
                    format!(
                        "{what} leaves the evidence folder: a symlink is not followed out of it"
                    ),
                ));
            }
            current.pop();
            continue;
        }
        let next = current.join(&part);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_LINK_HOPS {
                    return Err(ForensicError::io_error(
                        ErrorKind::InvalidInput,
                        format!(
                            "more than {MAX_LINK_HOPS} symlinks on one path (a loop): {}",
                            evidence_view(root, &next)
                        ),
                    ));
                }
                let target = std::fs::read_link(&next)?;
                via = Some(format!(
                    "{} -> {}",
                    evidence_view(root, &next),
                    target.to_string_lossy()
                ));
                if target.has_root() {
                    current = root.to_path_buf();
                }
                push_front(&mut pending, &target);
            }
            Ok(_) => current = next,
            Err(_) => {
                missing = true;
                current = next;
            }
        }
    }
    Ok(current)
}

/// `path` relative to `root`, as the evidence names it: never the host path it is at
/// (docs/adr/0005-determinism-contract.md).
fn evidence_view(root: &std::path::Path, path: &std::path::Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "?".to_string())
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
        // Listed from where `path` resolves to, named under `path` itself: a directory reached
        // through a link lists as the link's children.
        let logical = path.to_std_path();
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
                    path: FPathBuf::from(
                        logical
                            .join(entry.file_name())
                            .to_string_lossy()
                            .into_owned(),
                    ),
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

    /// What the host does, probed (see [`probe_case_sensitivity`]): the evidence folder's
    /// volume when confined, the temporary directory's otherwise. A Windows collection read on
    /// Linux reports `Sensitive`; wrap it in [`CaseFoldFs`](crate::core::fs::CaseFoldFs) to read
    /// it with Windows spellings.
    fn case_sensitivity(&self) -> CaseSensitivity {
        match &self.root {
            Some(root) => root.sensitivity,
            None => {
                static HOST: std::sync::OnceLock<CaseSensitivity> = std::sync::OnceLock::new();
                *HOST.get_or_init(|| probe_case_sensitivity(&std::env::temp_dir()))
            }
        }
    }

    /// The link itself is read, never followed; its parent resolves as [`open`](Self::open)
    /// resolves it (inside the root, when confined). The target comes back as stored, so an
    /// absolute target names a path of the evidence, not of the host.
    fn read_link(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        let host = path.to_std_path();
        let link = match &self.root {
            None => host,
            Some(_) => {
                let (Some(parent), Some(name)) = (host.parent(), host.file_name()) else {
                    return Err(ForensicError::io_error(
                        ErrorKind::InvalidInput,
                        format!("{path} names no link"),
                    ));
                };
                let parent = parent.to_string_lossy();
                self.checked(FPath::new(&parent))?.join(name)
            }
        };
        if !std::fs::symlink_metadata(&link)?.file_type().is_symlink() {
            return Err(ForensicError::io_error(
                ErrorKind::InvalidInput,
                format!("{path} is not a symlink"),
            ));
        }
        let target = std::fs::read_link(&link)?;
        Ok(FPathBuf::from(target.to_string_lossy().into_owned()))
    }
}

#[cfg(test)]
mod case_tests {
    use super::*;
    use crate::core::fs::{CaseFoldFs, ChRootFileSystem};
    use crate::traits::vfs::FileSystemExt;
    use std::sync::Arc;

    fn temp(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("forensic_rs_case_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn the_probe_says_what_the_host_does() {
        let dir = temp("probe");
        std::fs::write(dir.join("Probe_Case.txt"), b"x").unwrap();
        // The independent check: does the swapped spelling open?
        let expected = if std::fs::metadata(dir.join("pROBE_cASE.TXT")).is_ok() {
            CaseSensitivity::Insensitive
        } else {
            CaseSensitivity::Sensitive
        };
        assert_eq!(probe_case_sensitivity(&dir), expected);
        assert_eq!(
            StdVirtualFS::confined_to(&dir).unwrap().case_sensitivity(),
            expected
        );
        // The same answer however many times, whatever the listing order.
        assert_eq!(probe_case_sensitivity(&dir), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_directory_that_cannot_say_gets_the_platform_default() {
        let dir = temp("empty");
        let expected = if cfg!(any(windows, target_os = "macos")) {
            CaseSensitivity::Insensitive
        } else {
            CaseSensitivity::Sensitive
        };
        assert_eq!(probe_case_sensitivity(&dir), expected);
        // An entry with no letters cannot say either.
        std::fs::write(dir.join("123"), b"x").unwrap();
        assert_eq!(probe_case_sensitivity(&dir), expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn two_spellings_that_are_two_files_are_sensitive() {
        let dir = temp("twins");
        std::fs::write(dir.join("Twin"), b"a").unwrap();
        // Only a case-sensitive file system can hold both.
        if std::fs::write(dir.join("tWIN"), b"b").is_ok()
            && std::fs::read(dir.join("Twin")).unwrap() == b"a"
        {
            assert_eq!(probe_case_sensitivity(&dir), CaseSensitivity::Sensitive);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Windows collection extracted with capitals, read with Windows spellings, through a
    /// chroot and the folding view: it works whatever the host does.
    #[test]
    fn a_collection_in_capitals_reads_with_windows_spellings_on_any_host() {
        let dir = temp("collection");
        std::fs::create_dir_all(dir.join("WINDOWS/System32/config")).unwrap();
        std::fs::write(dir.join("WINDOWS/System32/config/SYSTEM"), b"hive").unwrap();
        let root = ChRootFileSystem::new(
            dir.to_string_lossy().into_owned(),
            Arc::new(StdVirtualFS::confined_to(&dir).unwrap()),
        );
        let view = CaseFoldFs::new(Arc::new(root));
        assert_eq!(view.case_sensitivity(), CaseSensitivity::Insensitive);
        assert_eq!(
            view.read_all(FPath::new("C:\\Windows\\System32\\config\\SYSTEM"))
                .unwrap(),
            b"hive"
        );
        assert!(view.exists(FPath::new("windows/SYSTEM32/CONFIG/system")));
        assert!(!view.exists(FPath::new("windows/system32/config/software")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tst {
    use std::io::Write;

    use crate::core::fs::StdVirtualFS;

    const CONTENT: &str = "File_Content_Of_VFS";

    #[cfg(unix)]
    #[test]
    fn a_confined_filesystem_resolves_links_as_if_the_folder_were_root() {
        use crate::core::path::FPath;
        use crate::traits::vfs::{FileSystem, FileSystemExt, VFileType};
        use std::os::unix::fs::symlink;

        let base =
            std::env::temp_dir().join(format!("forensic_rs_stdfs_confined_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        // The folder is reached through a symlinked parent, as every temp directory is on
        // macOS (`/var -> /private/var`): that link is above the evidence, not in it.
        std::fs::create_dir_all(base.join("real")).unwrap();
        symlink(base.join("real"), base.join("alias")).unwrap();
        let (root, outside) = (base.join("alias").join("evidence"), base.join("host"));
        for dir in [
            "etc/systemd/system",
            "usr/lib/systemd/system",
            "usr/share/zoneinfo",
        ] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("usr/share/zoneinfo/UTC"), b"evidence zone").unwrap();
        std::fs::write(
            root.join("usr/lib/systemd/system/rsyslog.service"),
            b"[Unit]",
        )
        .unwrap();
        std::fs::write(outside.join("secret"), b"host file").unwrap();
        // Relative, inside.
        symlink("../usr/share/zoneinfo/UTC", root.join("etc/localtime")).unwrap();
        // Absolute, as a collected Linux root keeps them: the evidence's own /usr.
        symlink(
            "/usr/lib/systemd/system/rsyslog.service",
            root.join("etc/systemd/system/syslog.service"),
        )
        .unwrap();
        symlink("/usr/lib", root.join("lib")).unwrap(); // an absolute link to a directory
        // Absolute, to the examiner's own file: resolved in the evidence, where it isn't.
        symlink(outside.join("secret"), root.join("etc/passwd")).unwrap();
        // Relative, climbing out of the folder.
        symlink("../../host", root.join("hostdir")).unwrap();
        // A loop.
        symlink("loop-b", root.join("loop-a")).unwrap();
        symlink("loop-a", root.join("loop-b")).unwrap();

        let at = |p: &str| root.join(p).to_string_lossy().into_owned();
        let fs = StdVirtualFS::confined_to(&root).unwrap();
        assert_eq!(
            fs.read_all(FPath::new(&at("etc/localtime"))).unwrap(),
            b"evidence zone"
        );
        assert_eq!(
            fs.read_all(FPath::new(&at("etc/systemd/system/syslog.service")))
                .unwrap(),
            b"[Unit]"
        );
        assert!(
            fs.metadata(FPath::new(&at("lib/systemd/system/rsyslog.service")))
                .is_ok()
        );
        // A directory reached through a link lists under the link's name.
        let listed: Vec<String> = fs
            .read_dir(FPath::new(&at("lib/systemd/system")))
            .unwrap()
            .map(|e| e.unwrap().path.as_str().to_string())
            .collect();
        assert_eq!(listed, [at("lib/systemd/system/rsyslog.service")]);

        // The host's file is never read: the link resolves inside the evidence, to nothing.
        let error = fs
            .open(FPath::new(&at("etc/passwd")))
            .err()
            .expect("missing");
        assert!(error.to_string().contains("NotFound"), "{error}");

        let error = fs
            .open(FPath::new(&at("hostdir/secret")))
            .err()
            .expect("refused")
            .to_string();
        assert!(error.contains("hostdir -> ../../host"), "{error}");
        assert!(error.contains("leaves the evidence folder"), "{error}");
        assert!(fs.metadata(FPath::new(&at("hostdir/secret"))).is_err());
        assert!(fs.read_dir(FPath::new(&at("hostdir"))).is_err());

        let error = fs
            .open(FPath::new(&at("loop-a")))
            .err()
            .expect("a loop")
            .to_string();
        assert!(error.contains("a loop"), "{error}");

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
        // A link's target reads back as stored, absolute or relative, even when it resolves
        // to nothing or out of the folder; a plain file is not a link.
        let link = |p: &str| {
            fs.read_link(FPath::new(&at(p)))
                .map(|t| t.as_str().to_string())
        };
        assert_eq!(link("etc/localtime").unwrap(), "../usr/share/zoneinfo/UTC");
        // `..` after a link climbs from where the link led (`usr/lib/systemd/system`), as
        // Linux resolves it: four levels to the root.
        assert_eq!(
            link("lib/systemd/system/../../../../etc/systemd/system/syslog.service").unwrap(),
            "/usr/lib/systemd/system/rsyslog.service"
        );
        assert_eq!(link("hostdir").unwrap(), "../../host");
        assert_eq!(link("loop-a").unwrap(), "loop-b");
        let error = link("usr/share/zoneinfo/UTC")
            .expect_err("not a link")
            .to_string();
        assert!(error.contains("not a symlink"), "{error}");
        assert!(link("etc/missing").is_err());
        assert!(
            link("hostdir/secret").is_err(),
            "its parent leaves the folder"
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
