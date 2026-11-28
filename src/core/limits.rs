//! Resource budgets for processing hostile/untrusted evidence containers.
//!
//! Triage evidence is attacker-influenced input: a zip bomb, a deeply
//! nested archive, or a forward-only compressed stream that needs full
//! materialization to seek can each turn a bounded triage run into an
//! unbounded one. [`Limits`] and [`SpillStore`] give the mount resolver
//! (`crate::core::resolver::MountResolver`) somewhere to enforce budgets
//! deterministically, with every refusal reported rather than silently
//! swallowed or truncated.

use std::io::{Cursor, Read, Seek, SeekFrom};

use crate::err::{ForensicError, ForensicResult};
use crate::traits::vfs::{FileAttributes, MacbTimes, VFileType, VMetadata, VirtualFile};

/// Resource budgets applied while resolving nested containers.
///
/// `Clone` so a resolver can hand a narrowed copy (e.g. a smaller remaining
/// byte budget) down into a recursive mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum containment/interpretation/embedding hops from the top-level
    /// evidence item.
    pub max_nesting_depth: u32,
    /// Maximum total bytes materialized across every mount in one
    /// resolution (not per-container -- a budget shared across the whole
    /// chain, so ten small archives cannot each individually pass a
    /// per-container check and still sum to an unbounded expansion).
    pub max_expanded_bytes: u64,
    /// Maximum directory/archive entries read from one container.
    pub max_entries_per_container: u64,
    /// Maximum ratio of expanded bytes to compressed input bytes, a
    /// zip-bomb-specific guard independent of the absolute byte budget.
    pub max_expansion_ratio: u32,
    /// Below this size, in-memory materialization is used directly, no
    /// [`SpillStore`] call. Above it, the resolver asks the configured
    /// `SpillStore` to hand back a seekable backing.
    pub materialize_in_memory_limit: usize,
    /// Maximum bytes held resident in [`crate::core::resolver::MountResolver`]'s mount cache at
    /// once, sized by each mounted container's own input byte size. Above this, the
    /// least-recently-used mount is evicted to make room for a new one -- so walking many
    /// containers (a whole disk image's worth of documents, say) does not retain every parsed
    /// container in memory forever. A single mount larger than this whole budget is still
    /// mounted and handed back, just never retained in the cache -- refusing it outright would
    /// make a legitimate large container unreadable purely because of a cache policy, not
    /// because of anything wrong with the container itself.
    ///
    /// Eviction never re-charges [`Limits::max_expanded_bytes`]/[`Limits::max_expansion_ratio`]
    /// on a later re-mount of the same locator: those budgets track bytes *ever* expanded during
    /// this resolution, not bytes currently resident, so whether a run hits them must depend
    /// only on the evidence, never on cache pressure.
    pub max_resident_bytes: u64,
    /// Byte budget of a [`BlockCache`](crate::core::cache::BlockCache) built with
    /// `BlockCache::with_limits`: the blocks of evidence files and file-backed stores kept
    /// resident between reads (ADR-0008).
    pub max_read_cache_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_nesting_depth: 8,
            max_expanded_bytes: 1 << 30, // 1 GiB
            max_entries_per_container: 100_000,
            max_expansion_ratio: 200,
            materialize_in_memory_limit: 32 << 20, // 32 MiB
            max_resident_bytes: 256 << 20,         // 256 MiB
            max_read_cache_bytes: 64 << 20,        // 64 MiB
        }
    }
}

/// Why a resolution step was refused by [`Limits`] enforcement.
///
/// Every variant is meant to become a `Finding` at the call site -- a zip
/// bomb inside a triage collection is itself a reportable observation, not
/// a silent stop.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitExceeded {
    NestingDepth {
        at: u32,
        max: u32,
    },
    ExpandedBytes {
        would_total: u64,
        max: u64,
    },
    EntriesPerContainer {
        at: u64,
        max: u64,
    },
    ExpansionRatio {
        observed: u32,
        max: u32,
    },
    /// Content that must be held in memory is larger than the in-memory
    /// materialization budget. `at` is the size seen (declared or read so far).
    MaterializedBytes {
        at: u64,
        max: u64,
    },
}

impl std::fmt::Display for LimitExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LimitExceeded::NestingDepth { at, max } => {
                write!(f, "nesting depth {at} exceeds limit {max}")
            }
            LimitExceeded::ExpandedBytes { would_total, max } => write!(
                f,
                "expanding would total {would_total} bytes, exceeding limit {max}"
            ),
            LimitExceeded::EntriesPerContainer { at, max } => {
                write!(f, "container entry count {at} exceeds limit {max}")
            }
            LimitExceeded::ExpansionRatio { observed, max } => {
                write!(f, "expansion ratio {observed}:1 exceeds limit {max}:1")
            }
            LimitExceeded::MaterializedBytes { at, max } => {
                write!(
                    f,
                    "{at} bytes exceed the in-memory materialization limit of {max}"
                )
            }
        }
    }
}

/// Provides a seekable backing for content that must be fully materialized
/// to be interpreted (e.g. a SQLite database mounted over a forward-only
/// deflate stream) but is too large to hold as a plain in-memory buffer.
///
/// Writing evidence-derived bytes to disk is a decision an examiner must
/// own, not a library default: core ships only [`MemorySpillStore`], which
/// refuses rather than spilling to a temp file. A `TempDirSpillStore` is a
/// downstream concern, with the spill directory chosen explicitly by the
/// caller.
pub trait SpillStore: Send + Sync {
    fn spill(
        &self,
        src: &mut dyn Read,
        size_hint: Option<u64>,
    ) -> ForensicResult<Box<dyn VirtualFile>>;
}

/// The only [`SpillStore`] core ships: materializes into memory up to
/// [`Limits::materialize_in_memory_limit`] and refuses past it.
#[derive(Debug, Clone, Copy)]
pub struct MemorySpillStore {
    pub limit: usize,
}

/// Matches [`Limits::default()`]'s `materialize_in_memory_limit`, so a
/// defaulted store agrees with a defaulted budget.
///
/// Deliberately hand-written rather than derived: `#[derive(Default)]` over a
/// single byte budget yields `limit: 0`, and a zero-limit store silently
/// refuses every non-empty stream. A store that refuses on purpose is
/// [`MemorySpillStore::new(0)`](MemorySpillStore::new), spelled out at the
/// call site.
impl Default for MemorySpillStore {
    fn default() -> Self {
        Self {
            limit: Limits::default().materialize_in_memory_limit,
        }
    }
}

impl MemorySpillStore {
    pub fn new(limit: usize) -> Self {
        Self { limit }
    }
}

struct MemoryFile(Cursor<Vec<u8>>);

impl Read for MemoryFile {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Seek for MemoryFile {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        self.0.seek(pos)
    }
}

impl VirtualFile for MemoryFile {
    fn metadata(&self) -> ForensicResult<VMetadata> {
        Ok(VMetadata {
            file_type: VFileType::File,
            size: self.0.get_ref().len() as u64,
            allocated_size: None,
            times: MacbTimes::default(),
            id: None,
            attributes: FileAttributes::empty(),
        })
    }
}

impl SpillStore for MemorySpillStore {
    fn spill(
        &self,
        src: &mut dyn Read,
        size_hint: Option<u64>,
    ) -> ForensicResult<Box<dyn VirtualFile>> {
        if let Some(hint) = size_hint
            && hint as usize > self.limit
        {
            return Err(ForensicError::limit_exceeded(
                "MemorySpillStore",
                LimitExceeded::MaterializedBytes {
                    at: hint,
                    max: self.limit as u64,
                },
            ));
        }
        // Read one byte past the limit to detect an unbounded/lying
        // size_hint without ever holding more than limit+1 bytes.
        let mut buf = Vec::with_capacity(size_hint.unwrap_or(0).min(self.limit as u64) as usize);
        let mut chunk = [0u8; 64 * 1024];
        loop {
            let n = src.read(&mut chunk).map_err(|e| {
                ForensicError::io_error_with_source(e, "MemorySpillStore: reading content")
            })?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
            if buf.len() > self.limit {
                return Err(ForensicError::limit_exceeded(
                    "MemorySpillStore",
                    LimitExceeded::MaterializedBytes {
                        at: buf.len() as u64,
                        max: self.limit as u64,
                    },
                ));
            }
        }
        Ok(Box::new(MemoryFile(Cursor::new(buf))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spill_within_limit_succeeds_and_is_readable() {
        let store = MemorySpillStore::new(1024);
        let mut src: &[u8] = b"hello world";
        let mut file = store.spill(&mut src, Some(11)).unwrap();
        let mut out = Vec::new();
        file.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn spill_rejects_declared_size_over_limit_without_reading() {
        let store = MemorySpillStore::new(4);
        let mut src: &[u8] = b"way too big for this";
        assert!(store.spill(&mut src, Some(1000)).is_err());
    }

    #[test]
    fn spill_rejects_actual_content_over_limit_even_with_no_hint() {
        let store = MemorySpillStore::new(4);
        let mut src: &[u8] = b"way too big for this";
        assert!(store.spill(&mut src, None).is_err());
    }

    #[test]
    fn default_store_accepts_a_spill_instead_of_refusing_everything() {
        // Regression: a derived `Default` gave `limit: 0`, so the default
        // store rejected every non-empty stream.
        let store = MemorySpillStore::default();
        assert_eq!(store.limit, Limits::default().materialize_in_memory_limit);
        let mut src: &[u8] = b"hello world";
        let mut file = store.spill(&mut src, Some(11)).unwrap();
        let mut out = Vec::new();
        file.read_to_end(&mut out).unwrap();
        assert_eq!(out, b"hello world");
    }

    #[test]
    fn an_explicit_zero_limit_still_refuses() {
        let store = MemorySpillStore::new(0);
        let mut src: &[u8] = b"anything";
        assert!(store.spill(&mut src, None).is_err());
    }

    #[test]
    fn limit_exceeded_display_is_human_readable() {
        let err = LimitExceeded::NestingDepth { at: 9, max: 8 };
        assert_eq!(err.to_string(), "nesting depth 9 exceeds limit 8");
    }
}
