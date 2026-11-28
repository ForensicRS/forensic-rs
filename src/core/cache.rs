//! A byte-bounded cache of file accesses: [`BlockCache`] and [`CachedReadAt`].
//!
//! Parsers and file-backed stores read the same regions of large files over and over (B-tree
//! branch pages, a record table, an EVTX chunk header). Copying a whole multi-GB file into
//! memory to avoid re-reading makes resident memory grow with the evidence (ADR-0008); this
//! keeps the hot blocks instead, within a fixed byte budget shared by every file that uses
//! it.
//!
//! - Blocks are fixed-size and aligned; the last block of a file may be shorter.
//! - Eviction is least-recently-used by an access counter (never a clock), so the same
//!   sequence of reads keeps the same blocks resident on every run.
//! - A block is loaded outside the cache lock: two readers may load the same block at once,
//!   and the second simply replaces the first.
//! - The budget counts block bytes; the bookkeeping per block is a few dozen bytes on top.
//!
//! ```
//! use std::sync::Arc;
//! use forensic_rs::core::cache::{BlockCache, CachedReadAt};
//! use forensic_rs::traits::vfs::ReadAt;
//!
//! # struct Bytes(Vec<u8>);
//! # impl ReadAt for Bytes {
//! #     fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
//! #         let start = (offset as usize).min(self.0.len());
//! #         let n = buf.len().min(self.0.len() - start);
//! #         buf[..n].copy_from_slice(&self.0[start..start + n]);
//! #         Ok(n)
//! #     }
//! #     fn size(&self) -> u64 { self.0.len() as u64 }
//! # }
//! let cache = BlockCache::new(1 << 20, 4096); // 1 MiB budget, 4 KiB blocks
//! let file = CachedReadAt::new(Bytes(vec![7u8; 10_000]), Arc::clone(&cache));
//! let mut buf = [0u8; 16];
//! file.read_exact_at(5_000, &mut buf).unwrap();
//! assert_eq!(buf, [7u8; 16]);
//! assert!(cache.resident_bytes() <= 1 << 20);
//! ```

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};

use crate::traits::vfs::ReadAt;

/// Default block size: 64 KiB.
pub const DEFAULT_BLOCK_SIZE: usize = 64 << 10;

type BlockKey = (u64, u64);

#[derive(Debug, Default)]
struct CacheState {
    blocks: HashMap<BlockKey, (Arc<[u8]>, u64)>,
    /// Access counter -> block, oldest first: the eviction order.
    recency: BTreeMap<u64, BlockKey>,
    resident: u64,
    tick: u64,
    next_file: u64,
    hits: u64,
    misses: u64,
}

/// A shared, byte-bounded LRU of fixed-size blocks from any number of files.
#[derive(Debug)]
pub struct BlockCache {
    state: Mutex<CacheState>,
    budget: u64,
    block_size: usize,
}

impl BlockCache {
    /// A cache holding at most `budget` bytes of blocks of `block_size` bytes (at least 1).
    pub fn new(budget: u64, block_size: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(CacheState::default()),
            budget,
            block_size: block_size.max(1),
        })
    }

    /// A cache with [`Limits::max_read_cache_bytes`](crate::core::limits::Limits) of budget
    /// and [`DEFAULT_BLOCK_SIZE`] blocks.
    pub fn with_limits(limits: &crate::core::limits::Limits) -> Arc<Self> {
        Self::new(limits.max_read_cache_bytes, DEFAULT_BLOCK_SIZE)
    }

    fn lock(&self) -> MutexGuard<'_, CacheState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn block_size(&self) -> usize {
        self.block_size
    }

    pub fn budget(&self) -> u64 {
        self.budget
    }

    /// Bytes of blocks currently held. Never above [`budget`](Self::budget).
    pub fn resident_bytes(&self) -> u64 {
        self.lock().resident
    }

    /// `(hits, misses)` so far.
    pub fn stats(&self) -> (u64, u64) {
        let state = self.lock();
        (state.hits, state.misses)
    }

    /// A fresh id for a file whose blocks this cache will hold.
    pub fn register_file(&self) -> u64 {
        let mut state = self.lock();
        let id = state.next_file;
        state.next_file += 1;
        id
    }

    /// Drops block `block` of file `file`, if held. For a file that grows (an append-only
    /// store): its last block was cached short, and must be re-read once more bytes are
    /// written into it.
    pub fn invalidate(&self, file: u64, block: u64) {
        let mut state = self.lock();
        if let Some((data, last)) = state.blocks.remove(&(file, block)) {
            state.recency.remove(&last);
            state.resident -= data.len() as u64;
        }
    }

    /// The block `block` of file `file`, loading it with `load` on a miss.
    pub fn get_or_load(
        &self,
        file: u64,
        block: u64,
        load: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<Arc<[u8]>> {
        let key = (file, block);
        {
            let mut state = self.lock();
            state.tick += 1;
            let tick = state.tick;
            if let Some((data, last)) = state.blocks.get_mut(&key) {
                let data = Arc::clone(data);
                let previous = std::mem::replace(last, tick);
                state.recency.remove(&previous);
                state.recency.insert(tick, key);
                state.hits += 1;
                return Ok(data);
            }
            state.misses += 1;
        }
        let data: Arc<[u8]> = load()?.into();
        self.insert(key, Arc::clone(&data));
        Ok(data)
    }

    fn insert(&self, key: BlockKey, data: Arc<[u8]>) {
        let weight = data.len() as u64;
        if weight > self.budget {
            return; // Handed back to the reader, never kept.
        }
        let mut state = self.lock();
        if let Some((old, last)) = state.blocks.remove(&key) {
            state.recency.remove(&last);
            state.resident -= old.len() as u64;
        }
        while state.resident + weight > self.budget {
            let Some((_, victim)) = state.recency.pop_first() else {
                break;
            };
            if let Some((evicted, _)) = state.blocks.remove(&victim) {
                state.resident -= evicted.len() as u64;
            }
        }
        state.tick += 1;
        let tick = state.tick;
        state.recency.insert(tick, key);
        state.blocks.insert(key, (data, tick));
        state.resident += weight;
    }
}

/// A [`ReadAt`] that reads `inner` through a shared [`BlockCache`].
pub struct CachedReadAt<R> {
    inner: R,
    cache: Arc<BlockCache>,
    file: u64,
}

impl<R: ReadAt> CachedReadAt<R> {
    pub fn new(inner: R, cache: Arc<BlockCache>) -> Self {
        let file = cache.register_file();
        Self { inner, cache, file }
    }

    pub fn inner(&self) -> &R {
        &self.inner
    }

    fn load_block(&self, block: u64) -> io::Result<Vec<u8>> {
        let size = self.inner.size();
        let start = block.saturating_mul(self.cache.block_size() as u64);
        let len = size
            .saturating_sub(start)
            .min(self.cache.block_size() as u64) as usize;
        let mut data = vec![0u8; len];
        let mut filled = 0;
        while filled < len {
            match self
                .inner
                .read_at(start + filled as u64, &mut data[filled..])
            {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        data.truncate(filled);
        Ok(data)
    }
}

impl<R: ReadAt> ReadAt for CachedReadAt<R> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let block_size = self.cache.block_size() as u64;
        let mut copied = 0usize;
        while copied < buf.len() {
            let at = offset + copied as u64;
            if at >= self.inner.size() {
                break;
            }
            let block = at / block_size;
            let data = self
                .cache
                .get_or_load(self.file, block, || self.load_block(block))?;
            let within = (at - block * block_size) as usize;
            if within >= data.len() {
                break; // Short block: the source ended early.
            }
            let n = (data.len() - within).min(buf.len() - copied);
            buf[copied..copied + n].copy_from_slice(&data[within..within + n]);
            copied += n;
        }
        Ok(copied)
    }

    fn size(&self) -> u64 {
        self.inner.size()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// Bytes `0, 1, 2, ...` (mod 251), counting every read that reaches it.
    struct Counting {
        len: u64,
        reads: AtomicU64,
        fail: bool,
    }

    impl Counting {
        fn new(len: u64) -> Self {
            Self {
                len,
                reads: AtomicU64::new(0),
                fail: false,
            }
        }
    }

    impl ReadAt for Counting {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            if self.fail {
                return Err(io::Error::other("broken source"));
            }
            self.reads.fetch_add(1, Ordering::Relaxed);
            let n = (self.len.saturating_sub(offset) as usize).min(buf.len());
            for (i, b) in buf[..n].iter_mut().enumerate() {
                *b = ((offset + i as u64) % 251) as u8;
            }
            Ok(n)
        }
        fn size(&self) -> u64 {
            self.len
        }
    }

    fn expected(offset: u64, len: usize) -> Vec<u8> {
        (0..len as u64)
            .map(|i| ((offset + i) % 251) as u8)
            .collect()
    }

    #[test]
    fn reads_across_blocks_and_the_short_last_block() {
        let cache = BlockCache::new(1 << 20, 100);
        let file = CachedReadAt::new(Counting::new(1_050), Arc::clone(&cache));
        let mut buf = vec![0u8; 300];
        file.read_exact_at(950, &mut buf[..100]).unwrap();
        assert_eq!(&buf[..100], expected(950, 100).as_slice());
        file.read_exact_at(50, &mut buf).unwrap();
        assert_eq!(buf, expected(50, 300));
        // Past the end: a short read, then nothing.
        assert_eq!(file.read_at(1_000, &mut buf).unwrap(), 50);
        assert_eq!(file.read_at(1_050, &mut buf).unwrap(), 0);
    }

    #[test]
    fn hits_do_not_reach_the_source() {
        let cache = BlockCache::new(1 << 20, 64);
        let file = CachedReadAt::new(Counting::new(4_096), Arc::clone(&cache));
        let mut buf = [0u8; 32];
        file.read_exact_at(10, &mut buf).unwrap();
        let reads = file.inner().reads.load(Ordering::Relaxed);
        for _ in 0..100 {
            file.read_exact_at(10, &mut buf).unwrap();
        }
        assert_eq!(file.inner().reads.load(Ordering::Relaxed), reads);
        assert_eq!(cache.stats(), (100, 1));
    }

    #[test]
    fn never_exceeds_its_budget_and_evicts_least_recently_used() {
        let cache = BlockCache::new(300, 100); // three blocks
        let file = CachedReadAt::new(Counting::new(200_000), Arc::clone(&cache));
        let mut buf = [0u8; 1];
        for block in 0..1_000u64 {
            file.read_exact_at(block * 100, &mut buf).unwrap();
            assert!(cache.resident_bytes() <= 300);
        }
        // Blocks 997, 998, 999 are resident; touching 997 then loading 1000 evicts 998.
        file.read_exact_at(997 * 100, &mut buf).unwrap();
        file.read_exact_at(1_000 * 100, &mut buf).unwrap();
        let (hits, misses) = cache.stats();
        file.read_exact_at(997 * 100, &mut buf).unwrap();
        assert_eq!(cache.stats(), (hits + 1, misses));
        file.read_exact_at(998 * 100, &mut buf).unwrap();
        assert_eq!(cache.stats(), (hits + 1, misses + 1));
    }

    #[test]
    fn files_sharing_a_cache_do_not_see_each_others_blocks() {
        let cache = BlockCache::new(1 << 20, 64);
        let a = CachedReadAt::new(Counting::new(1_000), Arc::clone(&cache));
        let b = CachedReadAt::new(Counting::new(10), Arc::clone(&cache));
        let mut buf = [0u8; 8];
        a.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(b.read_at(0, &mut buf).unwrap(), 8);
        assert_eq!(b.inner().reads.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_block_bigger_than_the_budget_is_served_but_not_kept() {
        let cache = BlockCache::new(10, 100);
        let file = CachedReadAt::new(Counting::new(1_000), Arc::clone(&cache));
        let mut buf = [0u8; 4];
        file.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(cache.resident_bytes(), 0);
    }

    #[test]
    fn an_invalidated_block_is_read_again() {
        let cache = BlockCache::new(1 << 20, 64);
        let file = CachedReadAt::new(Counting::new(1_000), Arc::clone(&cache));
        let mut buf = [0u8; 4];
        file.read_exact_at(0, &mut buf).unwrap();
        cache.invalidate(0, 0);
        assert_eq!(cache.resident_bytes(), 0);
        file.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(cache.stats(), (0, 2));
    }

    #[test]
    fn source_errors_propagate() {
        let cache = BlockCache::new(1 << 20, 64);
        let mut source = Counting::new(1_000);
        source.fail = true;
        let file = CachedReadAt::new(source, cache);
        assert!(file.read_at(0, &mut [0u8; 4]).is_err());
    }
}
