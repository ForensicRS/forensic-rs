//! A case-insensitive view over a case-sensitive file system.
//!
//! Evidence from a Windows machine (an NTFS volume, a triage collection copied to a Linux or
//! macOS disk) is addressed with Windows spellings: `C:\Windows\System32\config\SYSTEM`. A
//! collection extracted on a case-sensitive host may spell the same directory `WINDOWS`, and a
//! lookup by the spelling the evidence's own system would use then fails. [`CaseFoldFs`]
//! resolves such a path against the directory listings of the file system it wraps.
//!
//! The rules (docs/adr/0005-determinism-contract.md applies: nothing here depends on host order):
//!
//! - **The wrapped file system reports the truth.** [`FileSystem::case_sensitivity`] is a property
//!   of the file system read, never of the path. [`CaseFoldFs`] wraps a file system that reports
//!   `Sensitive` and reports `Insensitive` itself. When the wrapped one is already
//!   `Insensitive` (Windows, macOS's default volumes) the view passes every call through and does
//!   nothing.
//! - **An exact match always wins.** Each component is tried as spelled first. Folding is only a
//!   fallback for a name that does not exist as written, so a directory that really is case
//!   sensitive (Windows per-directory case sensitivity, `ext4` casefold off) never answers with
//!   the wrong entry.
//! - **Ambiguity is an error, not a guess.** If two or more entries fold to the same name and none
//!   is the exact spelling (a collection holding both `Windows` and `WINDOWS`), the lookup fails
//!   and names the candidates.
//! - **The fold is NTFS's**: simple per-character upper-casing (what the `$UpCase` table does),
//!   with no Unicode normalization and no multi-character mappings.
//! - **Confinement is kept.** The view only substitutes names the wrapped file system itself
//!   listed; it never builds a path the wrapped one did not show, and `..` handling is left to it.
//! - **Memory is bounded.** Listings and resolved paths are kept in capped caches (see
//!   [`MAX_CACHED_DIRS`], [`MAX_CACHED_PATHS`]). The caches assume the evidence does not change
//!   while it is read, as for every evidence tree here.
//! - **Not covered**: a symbolic link whose target is spelled in another case is resolved by the
//!   wrapped file system, with its own case rules; the name of an alternate stream
//!   (`file:stream`) is passed through as spelled.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use crate::core::path::{Component, FPath, FPathBuf};
use crate::err::{ForensicError, ForensicResult};
use crate::traits::vfs::{
    AlternateStreams, CaseSensitivity, DeletedEntry, DeletedFiles, DirEntry, FileSystem, MediaMap,
    MediaOffset, PathAttributes, SourceKind, StreamInfo, Unallocated, VMetadata, VirtualFile,
};

/// Directory listings kept (names only).
pub const MAX_CACHED_DIRS: usize = 128;
/// Resolved paths kept.
pub const MAX_CACHED_PATHS: usize = 4096;
/// Candidates named in an ambiguity error.
const MAX_NAMED: usize = 8;

/// The NTFS-style fold of a name: each character upper-cased when that is one character.
pub fn fold(name: &str) -> String {
    name.chars()
        .map(|c| {
            let mut up = c.to_uppercase();
            match (up.next(), up.next()) {
                (Some(u), None) => u,
                _ => c,
            }
        })
        .collect()
}

/// A map that forgets its oldest entry past a capacity.
struct Bounded<V> {
    map: BTreeMap<String, V>,
    order: VecDeque<String>,
    cap: usize,
}

impl<V: Clone> Bounded<V> {
    fn new(cap: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            order: VecDeque::new(),
            cap,
        }
    }
    fn get(&self, k: &str) -> Option<V> {
        self.map.get(k).cloned()
    }
    fn put(&mut self, k: String, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.map.remove(&old);
                }
            }
        }
    }
}

/// The names of one directory, by fold.
type Listing = Arc<BTreeMap<String, Vec<String>>>;

struct Caches {
    dirs: Bounded<Listing>,
    paths: Bounded<FPathBuf>,
}

/// A case-insensitive view of a file system that is case sensitive (see the module docs).
pub struct CaseFoldFs {
    inner: Arc<dyn FileSystem>,
    /// False when the wrapped file system is already insensitive: everything passes through.
    folding: bool,
    caches: Mutex<Caches>,
}

impl CaseFoldFs {
    /// A view of `inner` that resolves paths without regard to case.
    pub fn new(inner: Arc<dyn FileSystem>) -> Self {
        let folding = !matches!(inner.case_sensitivity(), CaseSensitivity::Insensitive);
        Self {
            inner,
            folding,
            caches: Mutex::new(Caches {
                dirs: Bounded::new(MAX_CACHED_DIRS),
                paths: Bounded::new(MAX_CACHED_PATHS),
            }),
        }
    }

    /// Whether this view folds case (the wrapped file system is sensitive), or only passes
    /// calls through.
    pub fn is_folding(&self) -> bool {
        self.folding
    }

    fn caches(&self) -> MutexGuard<'_, Caches> {
        // A panic while the lock was held leaves only a cache behind.
        self.caches.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn listing(&self, dir: &str) -> Option<Listing> {
        if let Some(l) = self.caches().dirs.get(dir) {
            return Some(l);
        }
        let entries = self.inner.read_dir(FPath::new(dir)).ok()?;
        let mut by_fold: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for entry in entries.flatten() {
            let name = entry
                .path
                .as_str()
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(entry.path.as_str())
                .to_string();
            by_fold.entry(fold(&name)).or_default().push(name);
        }
        for names in by_fold.values_mut() {
            names.sort();
            names.dedup();
        }
        let l = Arc::new(by_fold);
        self.caches().dirs.put(dir.to_string(), l.clone());
        Some(l)
    }

    /// `path` spelled as the wrapped file system has it.
    pub fn resolve(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        if !self.folding {
            return Ok(FPathBuf::from(path));
        }
        if let Some(p) = self.caches().paths.get(path.as_str()) {
            return Ok(p);
        }
        let mut drive: Option<String> = None;
        let mut rooted = false;
        let mut segs: Vec<String> = Vec::new();
        let mut settled = false; // a component was not found: the rest is left as spelled
        let join = |drive: &Option<String>, rooted: bool, segs: &[String]| -> String {
            let head = match (drive, rooted) {
                (Some(d), _) => format!("{d}/"),
                (None, true) => "/".to_string(),
                (None, false) => String::new(),
            };
            format!("{head}{}", segs.join("/"))
        };
        for comp in path.components() {
            match comp {
                Component::RootDir => rooted = true,
                Component::Drive(d) => drive = Some(d.to_string()),
                Component::CurDir => {}
                Component::ParentDir => {
                    // Only a real segment is popped; a `..` that climbs out of the start stays,
                    // and the wrapped file system decides what it means.
                    if segs.last().is_some_and(|s| s != "..") {
                        segs.pop();
                    } else {
                        segs.push("..".to_string());
                    }
                }
                Component::Normal(s) if settled => segs.push(s.to_string()),
                Component::Normal(s) => {
                    // `file:stream`: the stream's name is not folded.
                    let (head, tail) = match s.find(':') {
                        Some(i) if i > 0 => s.split_at(i),
                        _ => (s, ""),
                    };
                    let dir = join(&drive, rooted, &segs);
                    let exact = format!(
                        "{}{}{head}",
                        dir,
                        if dir.is_empty() || dir.ends_with('/') {
                            ""
                        } else {
                            "/"
                        }
                    );
                    if self.inner.metadata(FPath::new(&exact)).is_ok() {
                        segs.push(s.to_string());
                        continue;
                    }
                    let candidates = self
                        .listing(&dir)
                        .and_then(|l| l.get(&fold(head)).cloned())
                        .unwrap_or_default();
                    match candidates.as_slice() {
                        [] => {
                            settled = true;
                            segs.push(s.to_string());
                        }
                        [one] => segs.push(format!("{one}{tail}")),
                        many if many.iter().any(|n| n == head) => segs.push(s.to_string()),
                        many => {
                            let shown: Vec<&str> =
                                many.iter().take(MAX_NAMED).map(String::as_str).collect();
                            return Err(ForensicError::other(
                                "CaseFoldFs",
                                format!(
                                    "'{head}' is ambiguous under {}: {} entries differ only in case ({})",
                                    if dir.is_empty() { "." } else { dir.as_str() },
                                    many.len(),
                                    shown.join(", ")
                                ),
                            ));
                        }
                    }
                }
            }
        }
        let out = FPathBuf::from(join(&drive, rooted, &segs));
        self.caches()
            .paths
            .put(path.as_str().to_string(), out.clone());
        Ok(out)
    }
}

fn missing(capability: &str) -> ForensicError {
    ForensicError::other(
        "CaseFoldFs",
        format!("the wrapped filesystem has no {capability} support"),
    )
}

impl FileSystem for CaseFoldFs {
    fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
        self.inner.open(self.resolve(path)?.as_path())
    }

    fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
        self.inner.metadata(self.resolve(path)?.as_path())
    }

    fn read_link(&self, path: &FPath) -> ForensicResult<FPathBuf> {
        self.inner.read_link(self.resolve(path)?.as_path())
    }

    fn read_dir(
        &self,
        path: &FPath,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
        self.inner.read_dir(self.resolve(path)?.as_path())
    }

    fn source(&self) -> SourceKind {
        self.inner.source()
    }

    fn case_sensitivity(&self) -> CaseSensitivity {
        if self.folding {
            CaseSensitivity::Insensitive
        } else {
            self.inner.case_sensitivity()
        }
    }

    fn as_streams(&self) -> Option<&dyn AlternateStreams> {
        self.inner
            .as_streams()
            .map(|_| self as &dyn AlternateStreams)
    }

    fn as_unallocated(&self) -> Option<&dyn Unallocated> {
        self.inner
            .as_unallocated()
            .map(|_| self as &dyn Unallocated)
    }

    fn as_attributes(&self) -> Option<&dyn PathAttributes> {
        self.inner
            .as_attributes()
            .map(|_| self as &dyn PathAttributes)
    }

    fn as_media_map(&self) -> Option<&dyn MediaMap> {
        self.inner.as_media_map().map(|_| self as &dyn MediaMap)
    }

    fn as_deleted(&self) -> Option<&dyn DeletedFiles> {
        self.inner.as_deleted().map(|_| self as &dyn DeletedFiles)
    }
}

impl AlternateStreams for CaseFoldFs {
    fn streams(&self, path: &FPath) -> ForensicResult<Vec<StreamInfo>> {
        let inner = self
            .inner
            .as_streams()
            .ok_or_else(|| missing("alternate stream"))?;
        inner.streams(self.resolve(path)?.as_path())
    }

    fn open_stream(&self, path: &FPath, stream: &str) -> ForensicResult<Box<dyn VirtualFile>> {
        let inner = self
            .inner
            .as_streams()
            .ok_or_else(|| missing("alternate stream"))?;
        inner.open_stream(self.resolve(path)?.as_path(), stream)
    }
}

impl Unallocated for CaseFoldFs {
    fn unallocated_regions(&self) -> ForensicResult<Vec<crate::traits::vfs::Region>> {
        let inner = self
            .inner
            .as_unallocated()
            .ok_or_else(|| missing("unallocated"))?;
        inner.unallocated_regions()
    }

    fn open_unallocated(
        &self,
        region: &crate::traits::vfs::Region,
    ) -> ForensicResult<Box<dyn VirtualFile>> {
        let inner = self
            .inner
            .as_unallocated()
            .ok_or_else(|| missing("unallocated"))?;
        inner.open_unallocated(region)
    }
}

impl PathAttributes for CaseFoldFs {
    fn attributes(
        &self,
        path: &FPath,
    ) -> ForensicResult<BTreeMap<crate::field::Text, crate::field::Field>> {
        let inner = self
            .inner
            .as_attributes()
            .ok_or_else(|| missing("attribute"))?;
        inner.attributes(self.resolve(path)?.as_path())
    }
}

impl MediaMap for CaseFoldFs {
    fn to_parent(&self, path: &FPath, offset: u64) -> ForensicResult<Option<MediaOffset>> {
        let inner = self
            .inner
            .as_media_map()
            .ok_or_else(|| missing("media map"))?;
        inner.to_parent(self.resolve(path)?.as_path(), offset)
    }
}

impl DeletedFiles for CaseFoldFs {
    fn deleted_entries(
        &self,
        scope: &FPath,
    ) -> ForensicResult<(
        Vec<crate::recovery::Recovered<DeletedEntry>>,
        crate::recovery::RecoveryReport,
    )> {
        let inner = self
            .inner
            .as_deleted()
            .ok_or_else(|| missing("deleted-file"))?;
        inner.deleted_entries(self.resolve(scope)?.as_path())
    }

    fn open_deleted(
        &self,
        scope: &FPath,
        id: u64,
    ) -> ForensicResult<crate::recovery::Recovered<Box<dyn VirtualFile>>> {
        let inner = self
            .inner
            .as_deleted()
            .ok_or_else(|| missing("deleted-file"))?;
        inner.open_deleted(self.resolve(scope)?.as_path(), id)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::traits::vfs::{FileAttributes, FileSystemExt, MacbTimes, VFileType};

    /// A case-sensitive tree of files; directories are implied by the paths. Like a chroot, it
    /// ignores a leading root or drive.
    struct Tree {
        files: BTreeMap<String, Vec<u8>>,
        sensitivity: CaseSensitivity,
    }

    struct Bytes(Cursor<Vec<u8>>);
    impl std::io::Read for Bytes {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buf)
        }
    }
    impl std::io::Seek for Bytes {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            self.0.seek(pos)
        }
    }
    impl VirtualFile for Bytes {
        fn metadata(&self) -> ForensicResult<VMetadata> {
            Ok(meta(VFileType::File, self.0.get_ref().len() as u64))
        }
    }

    fn meta(file_type: VFileType, size: u64) -> VMetadata {
        VMetadata {
            file_type,
            size,
            allocated_size: None,
            times: MacbTimes::default(),
            id: None,
            attributes: FileAttributes::empty(),
        }
    }

    fn tree(paths: &[&str]) -> Arc<Tree> {
        Arc::new(Tree {
            files: paths
                .iter()
                .map(|p| (p.to_string(), p.as_bytes().to_vec()))
                .collect(),
            sensitivity: CaseSensitivity::Sensitive,
        })
    }

    fn key(path: &FPath) -> String {
        let s = path.as_str().replace('\\', "/");
        let s = s.strip_prefix("C:").unwrap_or(&s);
        s.trim_matches('/').to_string()
    }

    impl FileSystem for Tree {
        fn open(&self, path: &FPath) -> ForensicResult<Box<dyn VirtualFile>> {
            let bytes = self
                .files
                .get(&key(path))
                .cloned()
                .ok_or_else(|| ForensicError::path_not_found(path.to_string()))?;
            Ok(Box::new(Bytes(Cursor::new(bytes))))
        }
        fn metadata(&self, path: &FPath) -> ForensicResult<VMetadata> {
            let k = key(path);
            if let Some(b) = self.files.get(&k) {
                return Ok(meta(VFileType::File, b.len() as u64));
            }
            let prefix = format!("{k}/");
            if k.is_empty() || self.files.keys().any(|f| f.starts_with(&prefix)) {
                return Ok(meta(VFileType::Directory, 0));
            }
            Err(ForensicError::path_not_found(path.to_string()))
        }
        fn read_dir(
            &self,
            path: &FPath,
        ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<DirEntry>> + '_>> {
            let k = key(path);
            let prefix = if k.is_empty() {
                String::new()
            } else {
                format!("{k}/")
            };
            let mut seen: BTreeMap<String, VFileType> = BTreeMap::new();
            for f in self.files.keys().filter(|f| f.starts_with(&prefix)) {
                let rest = &f[prefix.len()..];
                match rest.split_once('/') {
                    Some((dir, _)) => seen.insert(dir.to_string(), VFileType::Directory),
                    None => seen.insert(rest.to_string(), VFileType::File),
                };
            }
            if seen.is_empty() && !k.is_empty() {
                return Err(ForensicError::path_not_found(path.to_string()));
            }
            let entries: Vec<ForensicResult<DirEntry>> = seen
                .into_iter()
                .map(|(name, file_type)| {
                    Ok(DirEntry {
                        path: FPathBuf::from(format!("{prefix}{name}")),
                        file_type,
                        metadata: None,
                    })
                })
                .collect();
            Ok(Box::new(entries.into_iter()))
        }
        fn source(&self) -> SourceKind {
            SourceKind::Memory
        }
        fn case_sensitivity(&self) -> CaseSensitivity {
            self.sensitivity
        }
    }

    #[test]
    fn the_fold_is_a_simple_upper_case() {
        assert_eq!(fold("System32"), "SYSTEM32");
        assert_eq!(fold("ñandú.txt"), "ÑANDÚ.TXT");
        // One character does not become two: `ß` stays, as in NTFS's table.
        assert_eq!(fold("straße"), "STRAßE");
        // No normalization: a composed and a decomposed é are different names.
        assert_ne!(fold("\u{e9}"), fold("e\u{301}"));
    }

    #[test]
    fn a_path_in_another_case_resolves_through_the_listings() {
        let fs = CaseFoldFs::new(tree(&[
            "WINDOWS/System32/Config/SYSTEM",
            "WINDOWS/notepad.exe",
        ]));
        assert!(fs.is_folding());
        assert_eq!(fs.case_sensitivity(), CaseSensitivity::Insensitive);
        let bytes = fs
            .read_all(FPath::new("C:\\Windows\\system32\\CONFIG\\system"))
            .unwrap();
        assert_eq!(bytes, b"WINDOWS/System32/Config/SYSTEM");
        assert_eq!(
            fs.resolve(FPath::new("/windows/NOTEPAD.EXE"))
                .unwrap()
                .as_str(),
            "/WINDOWS/notepad.exe"
        );
        assert!(fs.exists(FPath::new("windows")));
        let names: Vec<String> = fs
            .read_dir(FPath::new("windows/SYSTEM32"))
            .unwrap()
            .map(|e| e.unwrap().path.to_string())
            .collect();
        assert_eq!(names, ["WINDOWS/System32/Config"]);
    }

    #[test]
    fn the_exact_spelling_wins_and_a_tie_is_an_error() {
        let fs = CaseFoldFs::new(tree(&["Dir/a", "DIR/b", "dir/c"]));
        // Each spelling that exists is its own directory.
        assert_eq!(fs.read_all(FPath::new("Dir/a")).unwrap(), b"Dir/a");
        assert_eq!(fs.read_all(FPath::new("DIR/b")).unwrap(), b"DIR/b");
        assert_eq!(fs.read_all(FPath::new("dir/c")).unwrap(), b"dir/c");
        // None is exact: three candidates, no guess, and they are named.
        let e = fs.read_all(FPath::new("dIr/a")).unwrap_err().to_string();
        assert!(
            e.contains("ambiguous") && e.contains("DIR") && e.contains("Dir"),
            "{e}"
        );
    }

    #[test]
    fn a_missing_name_is_the_wrapped_file_systems_own_error() {
        let fs = CaseFoldFs::new(tree(&["A/b"]));
        assert!(fs.open(FPath::new("a/nope")).is_err());
        assert!(fs.open(FPath::new("nope/deeper/still")).is_err());
        assert!(!fs.exists(FPath::new("a/B/c")));
        // The view builds no path the wrapped one did not list: `..` is left to it.
        assert_eq!(
            fs.resolve(FPath::new("../../x")).unwrap().as_str(),
            "../../x"
        );
        assert!(fs.open(FPath::new("../../x")).is_err());
    }

    #[test]
    fn an_insensitive_file_system_is_passed_through() {
        let mut t = Tree {
            files: BTreeMap::new(),
            sensitivity: CaseSensitivity::Insensitive,
        };
        t.files.insert("WINDOWS/x".into(), vec![1]);
        let fs = CaseFoldFs::new(Arc::new(t));
        assert!(!fs.is_folding());
        assert_eq!(fs.case_sensitivity(), CaseSensitivity::Insensitive);
        // Nothing is folded: this fake file system is the one that decides, and it says no.
        assert!(!fs.exists(FPath::new("windows/x")));
        assert!(fs.exists(FPath::new("WINDOWS/x")));
    }

    #[test]
    fn non_ascii_names_and_stream_suffixes() {
        let fs = CaseFoldFs::new(tree(&["ÁRBOL/ñandú.txt", "Ext/$UsnJrnl"]));
        assert_eq!(
            fs.read_all(FPath::new("árbol/ÑANDÚ.TXT")).unwrap(),
            "ÁRBOL/ñandú.txt".as_bytes()
        );
        assert_eq!(
            fs.resolve(FPath::new("ext/$USNJRNL:$J")).unwrap().as_str(),
            "Ext/$UsnJrnl:$J",
            "the base name folds and the stream name is kept as spelled"
        );
    }

    #[test]
    fn the_caches_are_bounded() {
        let names: Vec<String> = (0..MAX_CACHED_DIRS + 40)
            .map(|i| format!("D{i}/f"))
            .collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let fs = CaseFoldFs::new(tree(&refs));
        for i in 0..MAX_CACHED_DIRS + 40 {
            assert!(fs.exists(FPath::new(&format!("d{i}/F"))));
            // Each lookup lists the root once, the directory once.
        }
        let c = fs.caches();
        assert!(c.dirs.map.len() <= MAX_CACHED_DIRS);
        assert!(c.paths.map.len() <= MAX_CACHED_PATHS);
        assert_eq!(c.dirs.map.len(), c.dirs.order.len());
    }
}
