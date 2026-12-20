//! RFC 0001 Registry redesign: a minimal, mechanical, `Send + Sync` core
//! trait ([`Registry`]) plus a lifetime-tied RAII key guard ([`RegKey`])
//! that makes registry handle-lifetime bugs a compile error instead of a
//! runtime one.
//!
//! Replaces the legacy `RegistryReader`/`RegKeyHandle` design (removed once
//! every backend and consumer moved over — see the RFC 0001 implementation
//! plan, workstream D).
//!
//! The compile-time guarantees this design provides (a [`RegKey`] cannot
//! outlive its [`Registry`], cannot cross readers, and [`RawKey`] cannot be
//! duplicated) are proven by the `trybuild` fixtures under
//! `tests/compile_fail/` (RFC 0001 implementation plan, workstream F).

use super::{RegString, RegValue};
use crate::core::fs::glob::{Component, parse_component, segment_matches};
use crate::err::{ForensicError, ForensicResult};
use crate::recovery::Recovered;
use crate::traits::vfs::CaseSensitivity;
use crate::utils::time::ForensicTimestamp;
use std::marker::PhantomData;

/// Root hive discriminant for the [`Registry`] core trait. Distinct from the
/// legacy `RegHiveKey`, which conflated "one of nine well-known roots" with
/// "an arbitrary raw handle value" (`RegHiveKey::Hkey(isize)`). Seeding a
/// backend from an externally-supplied raw handle is now a
/// backend-constructor concern, not part of this enum.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PredefinedHive {
    ClassesRoot,
    CurrentConfig,
    CurrentUser,
    LocalMachine,
    Users,
    PerformanceData,
    PerformanceText,
    PerformanceNlsText,
    DynData,
}

impl std::fmt::Display for PredefinedHive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            PredefinedHive::ClassesRoot => "HKEY_CLASSES_ROOT",
            PredefinedHive::CurrentConfig => "HKEY_CURRENT_CONFIG",
            PredefinedHive::CurrentUser => "HKEY_CURRENT_USER",
            PredefinedHive::LocalMachine => "HKEY_LOCAL_MACHINE",
            PredefinedHive::Users => "HKEY_USERS",
            PredefinedHive::PerformanceData => "HKEY_PERFORMANCE_DATA",
            PredefinedHive::PerformanceText => "HKEY_PERFORMANCE_TEXT",
            PredefinedHive::PerformanceNlsText => "HKEY_PERFORMANCE_NLSTEXT",
            PredefinedHive::DynData => "HKEY_DYN_DATA",
        };
        write!(f, "{s}")
    }
}

/// Opaque, backend-assigned key identifier. Deliberately not `Copy`/`Clone`
/// — a `RawKey` is owned by exactly one [`RegKey`], never duplicated. Only a
/// [`Registry`] implementation constructs or meaningfully inspects one.
#[derive(Debug, PartialEq, Eq, Hash)]
pub struct RawKey(u64);

impl RawKey {
    /// Backend-only constructor.
    pub fn from_raw(id: u64) -> Self {
        RawKey(id)
    }
    /// Backend-only accessor.
    pub fn raw(&self) -> u64 {
        self.0
    }
}

/// A key name paired with its last-write time, as returned by
/// [`Registry::keys_raw`]. Reopen it with [`RegKey::open_entry`], which goes
/// by the stored name rather than its decoded text.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct KeyEntry {
    /// The name as stored, with its decoded text.
    pub name: RegString,
    pub last_write: Option<ForensicTimestamp>,
    /// `false` when recovered from an unallocated (deleted) cell rather than
    /// read live. Always `true` for backends without deleted-cell recovery.
    pub allocated: bool,
}

impl KeyEntry {
    pub fn new(
        name: impl Into<RegString>,
        last_write: Option<ForensicTimestamp>,
        allocated: bool,
    ) -> Self {
        Self {
            name: name.into(),
            last_write,
            allocated,
        }
    }
}

/// Metadata about an open key, analogous to `RegQueryInfoKey`. Parallels the
/// legacy `RegistryKeyInfo` during the migration.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyInfo {
    pub subkeys: u32,
    pub max_subkey_name_length: u32,
    pub values: u32,
    pub max_value_name_length: u32,
    pub max_value_length: u32,
    pub last_write_time: Option<ForensicTimestamp>,
}

/// Everything a backend must implement: seven mechanical, `&self`-based
/// methods, plus the two required lazy-enumeration methods below. `Vec`-returning rather than
/// visitor-callback for the seven core methods — every backend in this
/// crate already materializes the full list before a visitor loop would run
/// anyway, so the callback style buys early-exit ergonomics but no real
/// streaming savings (see the RFC 0001 implementation plan, workstream D1,
/// for the full justification).
///
/// [`values_iter_raw`](Registry::values_iter_raw)/[`keys_iter_raw`](Registry::keys_iter_raw)
/// are yet another, orthogonal concern: they avoid materializing a *single*
/// enumeration's result at all, producing entries on demand. Required, not
/// optional — see their own doc comments for why a default would defeat the
/// purpose.
pub trait Registry: Send + Sync {
    fn root(&self, hive: PredefinedHive) -> ForensicResult<RawKey>;
    /// `name` may be a full multi-segment relative path (e.g.
    /// `"Microsoft\\Windows\\CurrentVersion"`), not just one component —
    /// matches the legacy `open_key`'s contract, so a backend need not pay
    /// one round trip per path segment.
    fn open_raw(&self, parent: &RawKey, name: &str) -> ForensicResult<RawKey>;
    /// Opens a single child by its *exact*, literal name — unlike
    /// [`open_raw`](Registry::open_raw), `name` is never split into path
    /// segments, even if it contains `/` or `\`. Use this to re-open a child
    /// by the literal name returned from [`keys_raw`](Registry::keys_raw)/
    /// [`keys_iter_raw`](Registry::keys_iter_raw): some registry data (e.g.
    /// AmCache's `InventoryDriverBinary`, keyed by full lowercase file
    /// paths) legitimately has flat child names containing path-separator
    /// characters that are not a hierarchy to descend.
    ///
    /// Defaults to [`open_raw`](Registry::open_raw), which is correct as
    /// long as `name` has no separator characters — the common case. A
    /// backend whose enumerated child names can contain `/`/`\` should
    /// override this to open by exact match instead of path-splitting.
    fn open_child_raw(&self, parent: &RawKey, name: &str) -> ForensicResult<RawKey> {
        self.open_raw(parent, name)
    }
    /// Infallible: called from [`RegKey`]'s `Drop` impl, which cannot
    /// propagate an error. A backend that can fail to close should log
    /// internally; [`RegKey::close`] is the fallible, explicit escape hatch.
    fn close_raw(&self, key: &RawKey);
    fn read_raw(&self, key: &RawKey, value: &str) -> ForensicResult<RegValue>;
    /// Every value of `key`: its stored name and its data.
    fn values_raw(&self, key: &RawKey) -> ForensicResult<Vec<(RegString, RegValue)>>;
    fn keys_raw(&self, key: &RawKey) -> ForensicResult<Vec<KeyEntry>>;
    fn info_raw(&self, key: &RawKey) -> ForensicResult<KeyInfo>;

    /// Capability probe for deleted-key/value recovery. `None` by default.
    fn as_recovery(&self) -> Option<&dyn RecoverDeleted> {
        None
    }

    /// The source of the hive that holds `key`, when the reader knows it: the hive file a
    /// file-backed reader opened, or a hive in a memory image. Parsers put it in front of the
    /// key path in their provenance ([`SourceKey::Chain`](crate::provenance::SourceKey::Chain)),
    /// so the same key read from two hives (the disk `SYSTEM` file and that hive in memory) is
    /// two sources, never one. A [`Locus::Hive`](crate::provenance::Locus::Hive) cell is then
    /// relative to this source. `None` by default: a live or merged registry has no single
    /// hive to name.
    fn hive_source(&self, _key: &RawKey) -> Option<crate::provenance::SourceKey> {
        None
    }

    /// The offset of the key's cell in its hive's data (the `nk` cell, as a hive-relative
    /// offset), when the reader knows it. It is the `cell` of the key's
    /// [`Locus::Hive`](crate::provenance::Locus::Hive), relative to
    /// [`hive_source`](Registry::hive_source). `None` by default: a live or merged registry has
    /// no cell, and a predefined root is no cell.
    fn key_cell(&self, _key: &RawKey) -> Option<u32> {
        None
    }

    /// Reopens a child by the name a [`keys_raw`](Registry::keys_raw) entry
    /// carries. A backend overrides it to match the *stored* name: two names
    /// that decode alike, or a name whose decode is lossy, then still reopen
    /// the key that was listed. Defaults to
    /// [`open_child_raw`](Registry::open_child_raw) on the decoded text.
    fn open_entry_raw(&self, parent: &RawKey, name: &RegString) -> ForensicResult<RawKey> {
        self.open_child_raw(parent, name.as_str())
    }
    /// Reads a value by the name a [`values_raw`](Registry::values_raw)
    /// entry carries; see [`open_entry_raw`](Registry::open_entry_raw).
    /// Defaults to [`read_raw`](Registry::read_raw) on the decoded text.
    fn read_entry_raw(&self, key: &RawKey, name: &RegString) -> ForensicResult<RegValue> {
        self.read_raw(key, name.as_str())
    }

    /// Like [`keys_raw`](Registry::keys_raw), but one entry that cannot be read does not fail
    /// the listing: the entries that could be read come back with what went wrong
    /// ([`Listing`]). In a memory image one paged-out cell is common, and a listing that fails
    /// whole hides every readable sibling.
    ///
    /// The default collects [`keys_iter_raw`](Registry::keys_iter_raw), whose items already are
    /// per-entry results. A partial listing is **not** proof of absence: a name missing from it
    /// may be one of the unreadable entries, so a lookup that misses must not conclude "the key
    /// does not exist" while `!listing.is_complete()`.
    fn keys_partial_raw(&self, key: &RawKey) -> ForensicResult<Listing<KeyEntry>> {
        Ok(Listing::collect(self.keys_iter_raw(key)?))
    }
    /// The values counterpart of [`keys_partial_raw`](Registry::keys_partial_raw).
    fn values_partial_raw(&self, key: &RawKey) -> ForensicResult<Listing<(RegString, RegValue)>> {
        Ok(Listing::collect(self.values_iter_raw(key)?))
    }

    /// Lazily enumerates values, one at a time, with no `Vec` of the full
    /// result ever materialized. `Box<dyn Iterator<...> + '_>` rather than
    /// `-> impl Iterator` — [`Registry`] must stay object-safe (`dyn
    /// Registry` is the canonical currency type throughout the framework,
    /// see [`RegKey`]'s doc comment), and `-> impl Trait` in a trait method
    /// is not dyn-compatible. A `Box<dyn Iterator>` is still a concrete,
    /// `Sized` return type, so it costs one small heap allocation for the
    /// iterator object itself — not one per enumerated item — while letting
    /// an early-exit consumer (`.find(...)`, `.take(n)`) skip producing
    /// entries it never looks at.
    ///
    /// Each item is a `Result`: one value that cannot be read is an `Err`
    /// item and the rest still come, rather than the iteration ending or the
    /// value silently disappearing.
    ///
    /// Deliberately no default: a default that boxed `values_raw`'s `Vec`
    /// would type-check while silently defeating the entire point of this
    /// method — every backend must say explicitly how it produces entries
    /// one at a time.
    #[allow(clippy::type_complexity)]
    fn values_iter_raw<'a>(
        &'a self,
        key: &RawKey,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<(RegString, RegValue)>> + 'a>>;
    /// Like [`keys_raw`](Registry::keys_raw); see
    /// [`values_iter_raw`](Registry::values_iter_raw) for the laziness
    /// contract, the object-safety rationale, and why there's no default.
    fn keys_iter_raw<'a>(
        &'a self,
        key: &RawKey,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<KeyEntry>> + 'a>>;
}

/// How many unreadable entries a [`Listing`] keeps the error of; the rest are only counted.
pub const MAX_LISTING_ERRORS: usize = 64;

/// A listing that may be partial: the entries that could be read, and what went wrong with the
/// ones that could not ([`Registry::keys_partial_raw`], [`Registry::values_partial_raw`]).
///
/// A listing with unreadable entries is evidence of a gap, not of absence: nothing here says what
/// the unreadable entries were called.
#[derive(Debug)]
pub struct Listing<T> {
    /// The entries that could be read, in the backend's order.
    pub entries: Vec<T>,
    /// The error of each unreadable entry, the first [`MAX_LISTING_ERRORS`] of them.
    pub errors: Vec<ForensicError>,
    /// How many entries were unreadable, errors kept or not.
    pub unreadable: usize,
}

impl<T> Listing<T> {
    /// A listing in which every entry was read.
    pub fn complete(entries: Vec<T>) -> Self {
        Self {
            entries,
            errors: Vec::new(),
            unreadable: 0,
        }
    }

    /// Splits per-entry results into the entries and the errors.
    pub fn collect(items: impl IntoIterator<Item = ForensicResult<T>>) -> Self {
        let mut listing = Self::complete(Vec::new());
        for item in items {
            match item {
                Ok(entry) => listing.entries.push(entry),
                Err(e) => {
                    listing.unreadable += 1;
                    if listing.errors.len() < MAX_LISTING_ERRORS {
                        listing.errors.push(e);
                    }
                }
            }
        }
        listing
    }

    /// Whether every entry was read.
    pub fn is_complete(&self) -> bool {
        self.unreadable == 0
    }

    /// The entries when none was unreadable, else the first error: the all-or-nothing reading of
    /// [`Registry::keys_raw`].
    pub fn into_complete(mut self) -> ForensicResult<Vec<T>> {
        if self.errors.is_empty() {
            Ok(self.entries)
        } else {
            Err(self.errors.swap_remove(0))
        }
    }
}

/// RAII guard for an open registry key, tied to the `&'r T` it was opened
/// from by a lifetime parameter. This is what makes the RFC 0001 P2 bug
/// class a compile error:
///
/// - a key cannot outlive its reader — the borrow checker rejects it
///   (`E0515`)
/// - a key cannot be used with a *different* reader — there is no method
///   that accepts a foreign `RegKey`, and its fields are private
///   (`E0616` if code tries to reach in directly)
/// - a key cannot leak — no `Copy`/`Clone`, unconditional `Drop`
/// - a key cannot be used after close — `close_key` does not exist in this
///   API; closing *is* dropping (`E0382` on any post-move use)
///
/// Generic over `T: Registry + ?Sized` (defaulting to `dyn Registry`, the
/// canonical currency type throughout the framework — see
/// [`crate::traits::vfs::FileSystem`]'s `Arc<dyn FileSystem>` for the same
/// convention) for the same reason [`crate::core::fs::walk::Walk`] is
/// generic over its filesystem type: [`RegistryExt`]'s default methods must
/// build a `RegKey` from `&Self` without an unsized coercion, which doesn't
/// type-check generically when `Self` may already be a trait object.
pub struct RegKey<'r, T: Registry + ?Sized = dyn Registry> {
    reg: &'r T,
    raw: RawKey,
    // Mirrors the legacy `RegKeyHandle`'s thread-confinement contract for
    // backends with thread-confined live handles (e.g. a raw Win32 HKEY).
    // `Registry: Send + Sync` would otherwise make `&'r T` unconditionally
    // shareable; this keeps `RegKey` itself `!Send`/`!Sync`.
    _not_send_sync: PhantomData<*mut ()>,
}

impl<T: Registry + ?Sized> std::fmt::Debug for RegKey<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Deliberately doesn't require `T: Debug` (nor prints the raw
        // handle id, which is backend-internal) — just enough for
        // `.unwrap()`/`.expect()` on a `Result<RegKey, _>` to work.
        f.debug_struct("RegKey").finish_non_exhaustive()
    }
}

impl<T: Registry + ?Sized> Drop for RegKey<'_, T> {
    fn drop(&mut self) {
        self.reg.close_raw(&self.raw);
    }
}

impl<'r, T: Registry + ?Sized> RegKey<'r, T> {
    /// Backend/[`RegistryExt`]-only constructor.
    pub fn from_raw(reg: &'r T, raw: RawKey) -> Self {
        RegKey {
            reg,
            raw,
            _not_send_sync: PhantomData,
        }
    }

    pub fn open(&self, name: &str) -> ForensicResult<RegKey<'r, T>> {
        let raw = self.reg.open_raw(&self.raw, name)?;
        Ok(RegKey::from_raw(self.reg, raw))
    }
    /// Like [`open`](RegKey::open), but opens `name` as a single literal
    /// child rather than a possibly multi-segment path — see
    /// [`Registry::open_child_raw`].
    pub fn open_child(&self, name: &str) -> ForensicResult<RegKey<'r, T>> {
        let raw = self.reg.open_child_raw(&self.raw, name)?;
        Ok(RegKey::from_raw(self.reg, raw))
    }
    /// Reopens a child listed by [`keys`](RegKey::keys), by its stored name —
    /// see [`Registry::open_entry_raw`]. Prefer it over
    /// `open_child(&entry.name)`, which goes by the decoded text.
    pub fn open_entry(&self, entry: &KeyEntry) -> ForensicResult<RegKey<'r, T>> {
        let raw = self.reg.open_entry_raw(&self.raw, &entry.name)?;
        Ok(RegKey::from_raw(self.reg, raw))
    }
    /// Opens the child whose stored name is `name` (as a listing gave it) — see
    /// [`Registry::open_entry_raw`].
    pub fn open_stored(&self, name: &RegString) -> ForensicResult<RegKey<'r, T>> {
        let raw = self.reg.open_entry_raw(&self.raw, name)?;
        Ok(RegKey::from_raw(self.reg, raw))
    }
    pub fn value(&self, name: &str) -> ForensicResult<RegValue> {
        self.reg.read_raw(&self.raw, name)
    }
    pub fn values(&self) -> ForensicResult<Vec<(RegString, RegValue)>> {
        self.reg.values_raw(&self.raw)
    }
    /// Reads a value by the stored name a [`values`](Self::values) entry
    /// carries — see [`Registry::read_entry_raw`].
    pub fn value_of(&self, name: &RegString) -> ForensicResult<RegValue> {
        self.reg.read_entry_raw(&self.raw, name)
    }
    pub fn keys(&self) -> ForensicResult<Vec<KeyEntry>> {
        self.reg.keys_raw(&self.raw)
    }
    /// The subkeys that could be read and what went wrong with the rest — see
    /// [`Registry::keys_partial_raw`].
    pub fn keys_partial(&self) -> ForensicResult<Listing<KeyEntry>> {
        self.reg.keys_partial_raw(&self.raw)
    }
    /// The values that could be read and what went wrong with the rest — see
    /// [`Registry::values_partial_raw`].
    pub fn values_partial(&self) -> ForensicResult<Listing<(RegString, RegValue)>> {
        self.reg.values_partial_raw(&self.raw)
    }
    /// Lazy counterpart to [`values`](RegKey::values) — see
    /// [`Registry::values_iter_raw`] for the laziness contract.
    #[allow(clippy::type_complexity)]
    pub fn values_iter(
        &self,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<(RegString, RegValue)>> + '_>> {
        self.reg.values_iter_raw(&self.raw)
    }
    /// Lazy counterpart to [`keys`](RegKey::keys) — see
    /// [`Registry::keys_iter_raw`] for the laziness contract.
    pub fn keys_iter(
        &self,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<KeyEntry>> + '_>> {
        self.reg.keys_iter_raw(&self.raw)
    }
    /// The source of the hive holding this key ([`Registry::hive_source`]).
    pub fn hive_source(&self) -> Option<crate::provenance::SourceKey> {
        self.reg.hive_source(&self.raw)
    }
    /// The key's cell in its hive ([`Registry::key_cell`]).
    pub fn key_cell(&self) -> Option<u32> {
        self.reg.key_cell(&self.raw)
    }
    pub fn info(&self) -> ForensicResult<KeyInfo> {
        self.reg.info_raw(&self.raw)
    }

    /// Explicit early close. Prefer letting the key drop; use this only
    /// when a close failure must be observed by the caller.
    pub fn close(self) -> ForensicResult<()> {
        self.reg.close_raw(&self.raw);
        std::mem::forget(self);
        Ok(())
    }
}

/// `Arc`-owning counterpart to [`RegKey`], for a caller that must own its
/// reader (e.g. a parser that discovers and mounts its own hive out of a
/// [`crate::traits::vfs::FileSystem`]) rather than borrowing one handed to it
/// by lifetime.
///
/// Same four guarantees as [`RegKey`], enforced by ownership instead of a
/// lifetime parameter: cannot outlive its registry (it keeps an `Arc` to it
/// alive), cannot cross readers (private fields, no method takes a foreign
/// key), cannot leak (no `Copy`/`Clone`, unconditional `Drop`), cannot be
/// used after close (`close(self)` consumes it). Deliberately no `fn
/// borrow(&self) -> RegKey<'_>` — `RegKey::drop` would close the handle and
/// then `OwnedRegKey::drop` would double-close it.
pub struct OwnedRegKey {
    reg: std::sync::Arc<dyn Registry>,
    raw: RawKey,
    // Mirrors RegKey's thread-confinement contract (see RegKey's field of
    // the same name) for backends with thread-confined live handles.
    _not_send_sync: PhantomData<*mut ()>,
}

impl std::fmt::Debug for OwnedRegKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnedRegKey").finish_non_exhaustive()
    }
}

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        self.reg.close_raw(&self.raw);
    }
}

impl OwnedRegKey {
    /// Backend/parser-only constructor.
    pub fn new(reg: std::sync::Arc<dyn Registry>, raw: RawKey) -> Self {
        OwnedRegKey {
            reg,
            raw,
            _not_send_sync: PhantomData,
        }
    }

    pub fn open(&self, name: &str) -> ForensicResult<OwnedRegKey> {
        let raw = self.reg.open_raw(&self.raw, name)?;
        Ok(OwnedRegKey::new(std::sync::Arc::clone(&self.reg), raw))
    }
    /// Like [`open`](OwnedRegKey::open), but opens `name` as a single
    /// literal child rather than a possibly multi-segment path — see
    /// [`Registry::open_child_raw`].
    pub fn open_child(&self, name: &str) -> ForensicResult<OwnedRegKey> {
        let raw = self.reg.open_child_raw(&self.raw, name)?;
        Ok(OwnedRegKey::new(std::sync::Arc::clone(&self.reg), raw))
    }
    /// Reopens a child listed by [`keys`](OwnedRegKey::keys), by its stored
    /// name — see [`Registry::open_entry_raw`].
    pub fn open_entry(&self, entry: &KeyEntry) -> ForensicResult<OwnedRegKey> {
        let raw = self.reg.open_entry_raw(&self.raw, &entry.name)?;
        Ok(OwnedRegKey::new(std::sync::Arc::clone(&self.reg), raw))
    }
    pub fn value(&self, name: &str) -> ForensicResult<RegValue> {
        self.reg.read_raw(&self.raw, name)
    }
    pub fn values(&self) -> ForensicResult<Vec<(RegString, RegValue)>> {
        self.reg.values_raw(&self.raw)
    }
    /// Reads a value by the stored name a [`values`](Self::values) entry
    /// carries — see [`Registry::read_entry_raw`].
    pub fn value_of(&self, name: &RegString) -> ForensicResult<RegValue> {
        self.reg.read_entry_raw(&self.raw, name)
    }
    pub fn keys(&self) -> ForensicResult<Vec<KeyEntry>> {
        self.reg.keys_raw(&self.raw)
    }
    /// The subkeys that could be read and what went wrong with the rest — see
    /// [`Registry::keys_partial_raw`].
    pub fn keys_partial(&self) -> ForensicResult<Listing<KeyEntry>> {
        self.reg.keys_partial_raw(&self.raw)
    }
    /// The values that could be read and what went wrong with the rest — see
    /// [`Registry::values_partial_raw`].
    pub fn values_partial(&self) -> ForensicResult<Listing<(RegString, RegValue)>> {
        self.reg.values_partial_raw(&self.raw)
    }
    /// Lazy counterpart to [`values`](OwnedRegKey::values) — see
    /// [`Registry::values_iter_raw`] for the laziness contract.
    #[allow(clippy::type_complexity)]
    pub fn values_iter(
        &self,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<(RegString, RegValue)>> + '_>> {
        self.reg.values_iter_raw(&self.raw)
    }
    /// Lazy counterpart to [`keys`](OwnedRegKey::keys) — see
    /// [`Registry::keys_iter_raw`] for the laziness contract.
    pub fn keys_iter(
        &self,
    ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<KeyEntry>> + '_>> {
        self.reg.keys_iter_raw(&self.raw)
    }
    /// The source of the hive holding this key ([`Registry::hive_source`]).
    pub fn hive_source(&self) -> Option<crate::provenance::SourceKey> {
        self.reg.hive_source(&self.raw)
    }
    /// The key's cell in its hive ([`Registry::key_cell`]).
    pub fn key_cell(&self) -> Option<u32> {
        self.reg.key_cell(&self.raw)
    }
    pub fn info(&self) -> ForensicResult<KeyInfo> {
        self.reg.info_raw(&self.raw)
    }

    /// Explicit early close. Prefer letting the key drop; use this only
    /// when a close failure must be observed by the caller.
    pub fn close(self) -> ForensicResult<()> {
        self.reg.close_raw(&self.raw);
        std::mem::forget(self);
        Ok(())
    }
}

/// Path-based convenience over [`Registry`], blanket-impl'd. A backend
/// author never implements this directly.
pub trait RegistryExt: Registry {
    /// `path` is `"HKLM\\Software\\Microsoft\\...\\Run"`-shaped: a hive
    /// designator (accepts both short (`HKLM`) and long
    /// (`HKEY_LOCAL_MACHINE`) forms, case-insensitively) followed by an
    /// optional `\`-separated subpath.
    fn key(&self, path: &str) -> ForensicResult<RegKey<'_, Self>> {
        let (hive, sub) = parse_hive_path(path)?;
        let root = self.root(hive)?;
        let root_key = RegKey::from_raw(self, root);
        if sub.is_empty() {
            Ok(root_key)
        } else {
            root_key.open(sub)
        }
    }
    fn value(&self, path: &str, name: &str) -> ForensicResult<RegValue> {
        self.key(path)?.value(name)
    }
    fn keys_at(&self, path: &str) -> ForensicResult<Vec<KeyEntry>> {
        self.key(path)?.keys()
    }
    fn values_at(&self, path: &str) -> ForensicResult<Vec<(RegString, RegValue)>> {
        self.key(path)?.values()
    }
    /// Expands `*` over user SIDs under `HKEY_USERS` — the most repeated
    /// loop in DFIR code. Skips `_Classes`-suffixed per-user class roots.
    ///
    /// SIDs are visited in sorted order. A user whose key can't be opened, or
    /// whose callback returns `Err`, is reported to `on_error` with its SID,
    /// and the loop goes on: one bad hive never hides the other users. Only
    /// failing to enumerate `HKEY_USERS` itself is an `Err`.
    fn for_each_user_hive(
        &self,
        f: &mut dyn FnMut(&str, RegKey<'_, Self>) -> ForensicResult<()>,
        on_error: &mut dyn FnMut(&str, ForensicError),
    ) -> ForensicResult<()> {
        let hku = self.root(PredefinedHive::Users)?;
        let hku_key = RegKey::from_raw(self, hku);
        let mut sids: Vec<String> = hku_key
            .keys()?
            .into_iter()
            .map(|entry| entry.name.into_string())
            .filter(|name| name.starts_with("S-") && !name.ends_with("_Classes"))
            .collect();
        sids.sort();
        for sid in &sids {
            if let Err(e) = hku_key.open(sid).and_then(|user_key| f(sid, user_key)) {
                on_error(sid, e);
            }
        }
        Ok(())
    }
    /// Expands a key-path pattern into the paths of the keys that exist and
    /// match it, sorted.
    ///
    /// The hive designator must be literal, and it is kept as written. Each
    /// later `\`-separated segment uses the same syntax as a file glob
    /// component (`*`, `?`, `[..]`, `**`, `**N`), matched case-insensitively
    /// against subkey names; wildcard matches take the key's real name.
    /// For example `HKU\*\Software\Microsoft\Windows\CurrentVersion\Run`
    /// or `HKLM\Software\Google\Chrome\Extensions\**5`.
    ///
    /// A key that doesn't exist only means no match. Any other read error
    /// is returned. A bare `**` is capped at [`KEY_PATTERN_DEPTH_CAP`] levels.
    fn expand_key_pattern(&self, pattern: &str) -> ForensicResult<Vec<String>> {
        let paths = self.expand_key_pattern_paths(pattern)?;
        let shown: std::collections::BTreeSet<String> =
            paths.into_iter().map(|p| p.to_string()).collect();
        Ok(shown.into_iter().collect())
    }

    /// Like [`expand_key_pattern`](RegistryExt::expand_key_pattern), but each match is a
    /// [`KeyPath`] that keeps every wildcard-matched segment's stored name, so
    /// [`open_key_path`](RegistryExt::open_key_path) reopens it even when that name decodes
    /// lossily (and two such keys whose names decode alike stay two matches). Sorted by their
    /// text.
    fn expand_key_pattern_paths(&self, pattern: &str) -> ForensicResult<Vec<KeyPath>> {
        let (hive, sub) = parse_hive_path(pattern)?;
        let root = pattern[..pattern.len() - sub.len()].trim_end_matches('\\');
        let comps: Vec<Component<'_>> = sub
            .split('\\')
            .filter(|s| !s.is_empty())
            .map(parse_component)
            .collect();
        let mut out = std::collections::BTreeSet::new();
        // A source with no such hive (no user hives: no `HKEY_USERS`) has no match.
        let root_raw = match self.root(hive) {
            Ok(root) => root,
            Err(e) if e.is_registry_not_found() => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        // The leading literal segments open in one call from the hive root, as a path: a backend
        // may resolve an alias there only (frnsc-hive's `CurrentControlSet` under `SYSTEM`).
        // From the first wildcard on, children open from their parent by stored name.
        let literal = comps
            .iter()
            .take_while(|c| matches!(c, Component::Segment(seg) if !is_wildcard(seg)))
            .count();
        let mut start = KeyPath::new(root, hive);
        let root_key = RegKey::from_raw(self, root_raw);
        let key = if literal == 0 {
            root_key
        } else {
            let mut joined = Vec::with_capacity(literal);
            for comp in &comps[..literal] {
                if let Component::Segment(seg) = comp {
                    joined.push(*seg);
                    start = start.child(KeySegment::Named(seg.to_string()));
                }
            }
            match root_key.open(&joined.join("\\")) {
                Ok(key) => key,
                Err(e) if e.is_registry_not_found() => return Ok(Vec::new()),
                Err(e) => return Err(e),
            }
        };
        expand_key_components(&key, &start, &comps[literal..], &mut out)?;
        Ok(out.into_iter().collect())
    }

    /// Opens a key an expansion matched: each literal segment by its text, each matched one by
    /// its stored name.
    fn open_key_path(&self, path: &KeyPath) -> ForensicResult<RegKey<'_, Self>> {
        let mut key = RegKey::from_raw(self, self.root(path.hive)?);
        // The leading literal segments as one path, as the expansion opened them.
        let literal = path
            .segments
            .iter()
            .take_while(|s| matches!(s, KeySegment::Named(_)))
            .count();
        if literal > 0 {
            let joined: Vec<&str> = path.segments[..literal]
                .iter()
                .map(KeySegment::as_str)
                .collect();
            key = key.open(&joined.join("\\"))?;
        }
        for segment in &path.segments[literal..] {
            key = match segment {
                KeySegment::Named(name) => key.open(name)?,
                KeySegment::Stored(name) => key.open_stored(name)?,
            };
        }
        Ok(key)
    }
}
impl<T: Registry + ?Sized> RegistryExt for T {}

/// How deep a bare `**` descends in [`RegistryExt::expand_key_pattern`].
pub const KEY_PATTERN_DEPTH_CAP: u32 = 64;

/// One segment of a [`KeyPath`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeySegment {
    /// A literal segment of the pattern, opened by its text (with [`RegKey::open`], so a
    /// backend's aliases such as `CurrentControlSet` resolve).
    Named(String),
    /// A segment a wildcard matched, as the key listing gave it: opened by its stored name.
    Stored(RegString),
}

impl KeySegment {
    /// The segment's text (a stored name's decoded text).
    pub fn as_str(&self) -> &str {
        match self {
            KeySegment::Named(name) => name,
            KeySegment::Stored(name) => name.as_str(),
        }
    }
}

/// A key a pattern expansion matched: the hive as the pattern wrote it, and every segment
/// below it. Displays as the `\`-joined path [`RegistryExt::expand_key_pattern`] returns; orders
/// by that text first, so sorting by `KeyPath` sorts by path.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyPath {
    root: String,
    hive: PredefinedHive,
    segments: Vec<KeySegment>,
    display: String,
}

impl KeyPath {
    fn new(root: &str, hive: PredefinedHive) -> Self {
        KeyPath {
            root: root.to_string(),
            hive,
            segments: Vec::new(),
            display: root.to_string(),
        }
    }

    fn child(&self, segment: KeySegment) -> Self {
        let mut child = self.clone();
        child.display.push('\\');
        child.display.push_str(segment.as_str());
        child.segments.push(segment);
        child
    }

    /// The hive designator as the pattern wrote it (`HKEY_LOCAL_MACHINE`, `HKU`, ...).
    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn hive(&self) -> PredefinedHive {
        self.hive
    }

    pub fn segments(&self) -> &[KeySegment] {
        &self.segments
    }

    /// Whether a segment was matched by a name that decodes lossily, so the text of this path
    /// does not reopen the key: use [`RegistryExt::open_key_path`].
    pub fn is_lossy(&self) -> bool {
        self.segments
            .iter()
            .any(|s| matches!(s, KeySegment::Stored(name) if name.is_lossy()))
    }
}

impl std::fmt::Display for KeyPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.display)
    }
}

impl PartialOrd for KeyPath {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for KeyPath {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.display
            .cmp(&other.display)
            .then_with(|| self.segments.cmp(&other.segments))
    }
}

/// Depth-first step of [`RegistryExt::expand_key_pattern_paths`]: `key` is the key matched so
/// far, open, at `path`. Children are opened from it (by their stored names), never by reopening
/// the whole path from the hive root.
fn expand_key_components<R: Registry + ?Sized>(
    key: &RegKey<'_, R>,
    path: &KeyPath,
    comps: &[Component<'_>],
    out: &mut std::collections::BTreeSet<KeyPath>,
) -> ForensicResult<()> {
    // A key that disappears, or has no subkeys list, is no match; any other failure is an error.
    let children = || -> ForensicResult<Vec<KeyEntry>> {
        match key.keys() {
            Ok(entries) => Ok(entries),
            Err(e) if e.is_registry_not_found() => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    };
    let descend = |entry: &KeyEntry, rest: &[Component<'_>], out: &mut _| -> ForensicResult<()> {
        match key.open_stored(&entry.name) {
            Ok(child) => expand_key_components(
                &child,
                &path.child(KeySegment::Stored(entry.name.clone())),
                rest,
                out,
            ),
            Err(e) if e.is_registry_not_found() => Ok(()),
            Err(e) => Err(e),
        }
    };
    match comps.first() {
        None => {
            out.insert(path.clone());
            Ok(())
        }
        Some(Component::Segment(seg)) if !is_wildcard(seg) => {
            // `open`, not `open_child`: a backend resolves its aliases and mounts there
            // (`CurrentControlSet`, the hives under a synthetic `HKLM` root), as it did when
            // the expansion reopened the whole path by text.
            match key.open(seg) {
                Ok(child) => expand_key_components(
                    &child,
                    &path.child(KeySegment::Named(seg.to_string())),
                    &comps[1..],
                    out,
                ),
                Err(e) if e.is_registry_not_found() => Ok(()),
                Err(e) => Err(e),
            }
        }
        Some(Component::Segment(seg)) => {
            for entry in children()? {
                if segment_matches(seg, entry.name.as_str(), CaseSensitivity::Insensitive) {
                    descend(&entry, &comps[1..], out)?;
                }
            }
            Ok(())
        }
        Some(Component::Globstar(limit)) => {
            expand_key_components(key, path, &comps[1..], out)?;
            let budget = limit.unwrap_or(KEY_PATTERN_DEPTH_CAP);
            if budget == 0 {
                return Ok(());
            }
            let mut rest = comps.to_vec();
            rest[0] = Component::Globstar(Some(budget - 1));
            for entry in children()? {
                descend(&entry, &rest, out)?;
            }
            Ok(())
        }
    }
}

fn is_wildcard(segment: &str) -> bool {
    segment.contains(['*', '?', '['])
}

fn parse_hive_path(path: &str) -> ForensicResult<(PredefinedHive, &str)> {
    let sep_pos = path.find('\\').unwrap_or(path.len());
    let (root, sub) = (&path[..sep_pos], path.get(sep_pos + 1..).unwrap_or(""));
    let hive = resolve_hive(root)?;
    Ok((hive, sub))
}

fn resolve_hive(name: &str) -> ForensicResult<PredefinedHive> {
    let hive = match name.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => PredefinedHive::LocalMachine,
        "HKCU" | "HKEY_CURRENT_USER" => PredefinedHive::CurrentUser,
        "HKU" | "HKEY_USERS" => PredefinedHive::Users,
        "HKCR" | "HKEY_CLASSES_ROOT" => PredefinedHive::ClassesRoot,
        "HKCC" | "HKEY_CURRENT_CONFIG" => PredefinedHive::CurrentConfig,
        "HKPD" | "HKEY_PERFORMANCE_DATA" => PredefinedHive::PerformanceData,
        "HKEY_PERFORMANCE_TEXT" => PredefinedHive::PerformanceText,
        "HKEY_PERFORMANCE_NLSTEXT" => PredefinedHive::PerformanceNlsText,
        "HKDD" | "HKEY_DYN_DATA" => PredefinedHive::DynData,
        other => {
            return Err(crate::err::ForensicError::other(
                "registry",
                format!("unknown hive designator: {other}"),
            ));
        }
    };
    Ok(hive)
}

/// A registry key path in one form, for identity ([`EntityId::registry_key`](crate::entity::EntityId::registry_key)):
/// the same key named by different readers compares equal.
///
/// - The root becomes its short designator: `HKEY_LOCAL_MACHINE`, `HKLM` and the kernel's
///   `\REGISTRY\MACHINE` are all `HKLM`; `HKEY_USERS` and `\REGISTRY\USER` are `HKU`; the other
///   predefined roots get their usual abbreviation. An unknown root is kept as a name.
/// - Separators are one `\`, with no leading, trailing or repeated ones. `/` is a name
///   character in the registry, so it is kept.
/// - Names are upper-cased one character at a time (registry names compare without case), and
///   a character whose upper case is several characters (`ß`) is kept as it is.
pub fn canonical_key_path(path: &str) -> String {
    let mut parts = path.split('\\').filter(|p| !p.is_empty()).peekable();
    let mut out = String::with_capacity(path.len());
    let root = match parts.peek().map(|p| p.to_ascii_uppercase()) {
        Some(r) if r == "REGISTRY" => {
            parts.next();
            match parts.peek().map(|p| p.to_ascii_uppercase()).as_deref() {
                Some("MACHINE") => Some("HKLM"),
                Some("USER") => Some("HKU"),
                _ => Some("REGISTRY"),
            }
        }
        Some(r) => match r.as_str() {
            "HKLM" | "HKEY_LOCAL_MACHINE" => Some("HKLM"),
            "HKU" | "HKEY_USERS" => Some("HKU"),
            "HKCU" | "HKEY_CURRENT_USER" => Some("HKCU"),
            "HKCR" | "HKEY_CLASSES_ROOT" => Some("HKCR"),
            "HKCC" | "HKEY_CURRENT_CONFIG" => Some("HKCC"),
            "HKPD" | "HKEY_PERFORMANCE_DATA" => Some("HKPD"),
            "HKDD" | "HKEY_DYN_DATA" => Some("HKDD"),
            _ => None,
        },
        None => None,
    };
    if let Some(root) = root {
        out.push_str(root);
        if root != "REGISTRY" {
            parts.next();
        }
    }
    for part in parts {
        if !out.is_empty() {
            out.push('\\');
        }
        for c in part.chars() {
            let mut upper = c.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(u), None) => out.push(u),
                _ => out.push(c),
            }
        }
    }
    out
}

/// Deleted-cell recovery capability, discovered via [`Registry::as_recovery`].
///
/// Returns [`Recovered`]`<RecoveredKey>`/`<RecoveredValue>`, not the
/// bare structs: a carved cell has no allocation marking it live, so
/// checklist rule 4 applies here exactly as it does to
/// [`RecoverRows`](crate::traits::db::RecoverRows) on the
/// database side — an unlabelled recovery is a false claim of confidence.
/// [`Recovered::locus`](crate::recovery::Recovered::locus) is `Locus::Hive { cell, value_index }` for a carved
/// value, or `Locus::Hive { cell, value_index: 0 }` for a key (a key has no
/// value index of its own; callers reading this back should treat a key's
/// `value_index` as meaningless rather than as a real zero-th value).
/// `parent_hint`/`key_hint` stay on the inner structs — those are *name*
/// hints, not addresses, and `Locus` does not replace them.
pub trait RecoverDeleted: Registry {
    fn deleted_keys(&self) -> ForensicResult<Vec<Recovered<RecoveredKey>>>;
    fn deleted_values(&self) -> ForensicResult<Vec<Recovered<RecoveredValue>>>;
}

#[derive(Debug, Clone)]
pub struct RecoveredKey {
    pub name: RegString,
    pub last_write: Option<ForensicTimestamp>,
    pub parent_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RecoveredValue {
    pub key_hint: Option<String>,
    pub name: RegString,
    /// The value's data, or `None` when it can no longer be traced back to
    /// this value (its data cell was reused or is unreadable). Never a
    /// placeholder value standing in for data that was not recovered.
    pub value: Option<RegValue>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// Minimal in-file `Registry` test double: a tree of `path -> (values,
    /// children)`. Proves object-safety and the `RegistryExt` blanket impl.
    /// `TestingRegistry` gains a real `Registry` impl in workstream D8.
    ///
    /// Uses `Mutex` rather than `RefCell` for interior mutability: `Registry:
    /// Send + Sync` requires implementors to be `Sync`, and `RefCell` isn't.
    // path ("" for root, else "Sub\\Key") -> (values, child names)
    type MiniRegistryNode = (Vec<(String, RegValue)>, Vec<String>);

    struct MiniRegistry {
        tree: BTreeMap<String, MiniRegistryNode>,
        cache: Mutex<BTreeMap<u64, String>>,
        counter: Mutex<u64>,
    }

    impl MiniRegistry {
        fn new() -> Self {
            let mut tree = BTreeMap::new();
            tree.insert(
                "Software".to_string(),
                (
                    vec![("InstallDate".to_string(), RegValue::DWord(20240101))],
                    vec!["Run".to_string()],
                ),
            );
            tree.insert(
                "Software\\Run".to_string(),
                (
                    vec![("Updater".to_string(), RegValue::new_sz("updater.exe"))],
                    vec![],
                ),
            );
            MiniRegistry {
                tree,
                cache: Mutex::new(BTreeMap::new()),
                counter: Mutex::new(0),
            }
        }

        fn intern(&self, path: String) -> RawKey {
            let mut counter = self.counter.lock().unwrap();
            *counter += 1;
            let id = *counter;
            self.cache.lock().unwrap().insert(id, path);
            RawKey::from_raw(id)
        }

        fn path_of(&self, key: &RawKey) -> ForensicResult<String> {
            self.cache
                .lock()
                .unwrap()
                .get(&key.raw())
                .cloned()
                .ok_or_else(|| {
                    crate::err::ForensicError::other("registry", "unknown handle".to_string())
                })
        }
    }

    impl Registry for MiniRegistry {
        fn root(&self, hive: PredefinedHive) -> ForensicResult<RawKey> {
            // This minimal double uses one flat tree for every hive it
            // supports; a real backend maps each hive to a distinct root.
            if !matches!(hive, PredefinedHive::LocalMachine | PredefinedHive::Users) {
                return Err(crate::err::ForensicError::other(
                    "registry",
                    "unsupported hive".to_string(),
                ));
            }
            Ok(self.intern(String::new()))
        }
        fn open_raw(&self, parent: &RawKey, name: &str) -> ForensicResult<RawKey> {
            let parent_path = self.path_of(parent)?;
            let full = if parent_path.is_empty() {
                name.to_string()
            } else {
                format!("{parent_path}\\{name}")
            };
            if !self.tree.contains_key(&full) {
                return Err(crate::err::ForensicError::other(
                    "registry",
                    format!("no such key: {full}"),
                ));
            }
            Ok(self.intern(full))
        }
        fn close_raw(&self, key: &RawKey) {
            self.cache.lock().unwrap().remove(&key.raw());
        }
        fn read_raw(&self, key: &RawKey, value: &str) -> ForensicResult<RegValue> {
            let path = self.path_of(key)?;
            self.tree
                .get(&path)
                .and_then(|(values, _)| values.iter().find(|(n, _)| n == value))
                .map(|(_, v)| v.clone())
                .ok_or_else(|| {
                    crate::err::ForensicError::other("registry", "value not found".to_string())
                })
        }
        fn values_raw(&self, key: &RawKey) -> ForensicResult<Vec<(RegString, RegValue)>> {
            let path = self.path_of(key)?;
            Ok(self
                .tree
                .get(&path)
                .map(|(v, _)| {
                    v.iter()
                        .map(|(n, v)| (RegString::from_text(n.as_str()), v.clone()))
                        .collect()
                })
                .unwrap_or_default())
        }
        fn keys_raw(&self, key: &RawKey) -> ForensicResult<Vec<KeyEntry>> {
            let path = self.path_of(key)?;
            Ok(self
                .tree
                .get(&path)
                .map(|(_, children)| {
                    children
                        .iter()
                        .map(|name| KeyEntry::new(name.as_str(), None, true))
                        .collect()
                })
                .unwrap_or_default())
        }
        fn info_raw(&self, key: &RawKey) -> ForensicResult<KeyInfo> {
            let path = self.path_of(key)?;
            let (values, children) = self.tree.get(&path).cloned().unwrap_or_default();
            Ok(KeyInfo {
                subkeys: children.len() as u32,
                values: values.len() as u32,
                ..Default::default()
            })
        }

        fn values_iter_raw<'a>(
            &'a self,
            key: &RawKey,
        ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<(RegString, RegValue)>> + 'a>>
        {
            let path = self.path_of(key)?;
            Ok(match self.tree.get(&path) {
                Some((values, _)) => Box::new(
                    values
                        .iter()
                        .map(|(n, v)| Ok((RegString::from_text(n.as_str()), v.clone()))),
                ),
                None => Box::new(std::iter::empty()),
            })
        }

        fn keys_iter_raw<'a>(
            &'a self,
            key: &RawKey,
        ) -> ForensicResult<Box<dyn Iterator<Item = ForensicResult<KeyEntry>> + 'a>> {
            let path = self.path_of(key)?;
            Ok(match self.tree.get(&path) {
                Some((_, children)) => Box::new(
                    children
                        .iter()
                        .map(|name| Ok(KeyEntry::new(name.as_str(), None, true))),
                ),
                None => Box::new(std::iter::empty()),
            })
        }

        fn as_recovery(&self) -> Option<&dyn RecoverDeleted> {
            Some(self)
        }
    }

    impl RecoverDeleted for MiniRegistry {
        fn deleted_keys(&self) -> ForensicResult<Vec<Recovered<RecoveredKey>>> {
            Ok(vec![Recovered::new(
                RecoveredKey {
                    name: "OldUpdater".into(),
                    last_write: None,
                    parent_hint: Some("Software\\Run".to_string()),
                },
                crate::provenance::Recovery::DeletedMetadata,
                crate::provenance::Locus::Hive {
                    cell: 0x2C10,
                    value_index: 0,
                },
            )])
        }

        fn deleted_values(&self) -> ForensicResult<Vec<Recovered<RecoveredValue>>> {
            Ok(vec![Recovered::new(
                RecoveredValue {
                    key_hint: Some("Software\\Run".to_string()),
                    name: "Beacon".into(),
                    value: Some(RegValue::new_sz("beacon.exe")),
                },
                crate::provenance::Recovery::DeletedMetadata,
                crate::provenance::Locus::Hive {
                    cell: 0x2C40,
                    value_index: 1,
                },
            )])
        }
    }

    /// A backend implementing [`RecoverDeleted`] must hand back values that
    /// self-report as recovered, not as trustworthy as a live read — the
    /// exact false-confidence claim checklist rule 4 warns about, and the
    /// reason `deleted_keys`/`deleted_values` return `Recovered<T>` rather
    /// than the bare structs.
    #[test]
    fn recovered_registry_values_carry_their_own_recovery_and_locus() {
        let reg = MiniRegistry::new();
        let recovery = Registry::as_recovery(&reg).expect("MiniRegistry advertises recovery");

        let keys = recovery.deleted_keys().unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(
            keys[0].recovery(),
            crate::provenance::Recovery::DeletedMetadata
        );
        assert_ne!(keys[0].locus(), crate::provenance::Locus::Api);
        assert_eq!(keys[0].value().name, "OldUpdater");

        let values = recovery.deleted_values().unwrap();
        assert_eq!(values.len(), 1);
        assert_eq!(
            values[0].recovery(),
            crate::provenance::Recovery::DeletedMetadata
        );
        assert_eq!(
            values[0].locus(),
            crate::provenance::Locus::Hive {
                cell: 0x2C40,
                value_index: 1
            }
        );
    }

    fn accepts_dyn_registry(_r: &dyn Registry) {}

    #[test]
    fn registry_is_object_safe() {
        let reg = MiniRegistry::new();
        accepts_dyn_registry(&reg);
    }

    #[test]
    fn key_reads_values_via_path() {
        let reg = MiniRegistry::new();
        let value = reg.value("HKLM\\Software", "InstallDate").unwrap();
        assert_eq!(value, RegValue::DWord(20240101));
    }

    #[test]
    fn nested_key_open_reads_value() {
        let reg = MiniRegistry::new();
        let run = reg.key("HKLM\\Software\\Run").unwrap();
        assert_eq!(
            run.value("Updater").unwrap(),
            RegValue::new_sz("updater.exe")
        );
    }

    #[test]
    fn missing_key_errors_not_panics() {
        let reg = MiniRegistry::new();
        assert!(reg.key("HKLM\\DoesNotExist").is_err());
    }

    #[test]
    fn key_closes_on_drop() {
        let reg = MiniRegistry::new();
        {
            let _k = reg.key("HKLM\\Software").unwrap();
            // The intermediate root handle used to reach "Software" is
            // already closed by the time `key()` returns (mirrors real
            // Windows Registry API usage: close the parent once the child
            // is obtained) — only "Software" itself remains open.
            assert_eq!(reg.cache.lock().unwrap().len(), 1);
        }
        assert_eq!(reg.cache.lock().unwrap().len(), 0);
    }

    #[test]
    fn explicit_close_removes_handle_immediately() {
        let reg = MiniRegistry::new();
        let k = reg.key("HKLM\\Software").unwrap();
        k.close().unwrap();
        assert_eq!(reg.cache.lock().unwrap().len(), 0);
    }

    #[test]
    fn for_each_user_hive_visits_only_sid_keys() {
        let mut tree = BTreeMap::new();
        tree.insert(
            String::new(),
            (
                vec![],
                vec![
                    "S-1-5-21-1".to_string(),
                    "S-1-5-21-1_Classes".to_string(),
                    ".DEFAULT".to_string(),
                ],
            ),
        );
        tree.insert("S-1-5-21-1".to_string(), (vec![], vec![]));
        tree.insert("S-1-5-21-1_Classes".to_string(), (vec![], vec![]));
        tree.insert(".DEFAULT".to_string(), (vec![], vec![]));
        let reg = MiniRegistry {
            tree,
            cache: Mutex::new(BTreeMap::new()),
            counter: Mutex::new(0),
        };
        let mut visited = Vec::new();
        reg.for_each_user_hive(
            &mut |sid, _key| {
                visited.push(sid.to_string());
                Ok(())
            },
            &mut |sid, e| panic!("{sid}: {e}"),
        )
        .unwrap();
        assert_eq!(visited, vec!["S-1-5-21-1".to_string()]);
    }

    #[test]
    fn for_each_user_hive_reports_a_failing_user_and_visits_the_rest_in_order() {
        let mut tree = BTreeMap::new();
        tree.insert(
            String::new(),
            (
                vec![],
                vec!["S-1-5-21-2".to_string(), "S-1-5-21-1".to_string()],
            ),
        );
        tree.insert("S-1-5-21-1".to_string(), (vec![], vec![]));
        tree.insert("S-1-5-21-2".to_string(), (vec![], vec![]));
        let reg = MiniRegistry {
            tree,
            cache: Mutex::new(BTreeMap::new()),
            counter: Mutex::new(0),
        };
        let mut visited = Vec::new();
        let mut failed = Vec::new();
        reg.for_each_user_hive(
            &mut |sid, _key| {
                visited.push(sid.to_string());
                if sid == "S-1-5-21-1" {
                    return Err(ForensicError::other("test", "corrupt hive".into()));
                }
                Ok(())
            },
            &mut |sid, _e| failed.push(sid.to_string()),
        )
        .unwrap();
        assert_eq!(
            visited,
            vec!["S-1-5-21-1".to_string(), "S-1-5-21-2".to_string()]
        );
        assert_eq!(failed, vec!["S-1-5-21-1".to_string()]);
    }

    #[test]
    fn values_iter_and_keys_iter_yield_same_entries_as_vec_returning_methods() {
        let reg = MiniRegistry::new();
        let key = reg.key("HKLM\\Software").unwrap();

        let expected_values = key.values().unwrap();
        let expected_keys = key.keys().unwrap();

        let values_via_iter: Vec<_> = key.values_iter().unwrap().map(Result::unwrap).collect();
        assert_eq!(values_via_iter, expected_values);

        let keys_via_iter: Vec<_> = key.keys_iter().unwrap().map(Result::unwrap).collect();
        assert_eq!(keys_via_iter.len(), expected_keys.len());
        assert_eq!(keys_via_iter[0].name, expected_keys[0].name);
    }

    #[test]
    fn a_partial_listing_keeps_what_was_read_and_counts_the_rest() {
        use crate::err::ForensicError;
        let items: Vec<ForensicResult<u32>> = vec![
            Ok(1),
            Err(ForensicError::other("registry", "paged out".to_string())),
            Ok(3),
            Err(ForensicError::other("registry", "paged out".to_string())),
        ];
        let listing = Listing::collect(items);
        assert_eq!(listing.entries, [1, 3]);
        assert_eq!(listing.unreadable, 2);
        assert_eq!(listing.errors.len(), 2);
        assert!(!listing.is_complete());
        assert!(listing.into_complete().is_err());

        // Only the first MAX_LISTING_ERRORS errors are kept; every one is counted.
        let many = (0..MAX_LISTING_ERRORS + 10)
            .map(|_| Err::<u32, _>(ForensicError::other("registry", "x".to_string())));
        let listing = Listing::collect(many);
        assert_eq!(listing.errors.len(), MAX_LISTING_ERRORS);
        assert_eq!(listing.unreadable, MAX_LISTING_ERRORS + 10);

        let whole = Listing::complete(vec![1, 2]);
        assert!(whole.is_complete());
        assert_eq!(whole.into_complete().unwrap(), [1, 2]);
    }

    #[test]
    fn the_default_partial_listings_match_the_whole_ones_on_a_healthy_registry() {
        let reg = MiniRegistry::new();
        let key = reg.key("HKLM\\Software").unwrap();
        let keys = key.keys_partial().unwrap();
        let values = key.values_partial().unwrap();
        assert!(keys.is_complete() && values.is_complete());
        assert_eq!(keys.entries.len(), key.keys().unwrap().len());
        assert_eq!(values.entries, key.values().unwrap());
    }

    #[test]
    fn values_iter_supports_partial_consumption() {
        let reg = MiniRegistry::new();
        let key = reg.key("HKLM\\Software").unwrap();
        // `values_iter` returns a real `Iterator`, so a caller can take just
        // the first `n` entries via `.next()`/`.take(n)` without collecting
        // into a `Vec` first.
        let mut iter = key.values_iter().unwrap();
        let (name, value) = iter.next().unwrap().unwrap();
        assert_eq!(name, "InstallDate");
        assert_eq!(value, RegValue::DWord(20240101));
        assert!(iter.next().is_none());
    }

    #[test]
    fn resolve_hive_accepts_short_and_long_forms_case_insensitively() {
        assert_eq!(resolve_hive("hklm").unwrap(), PredefinedHive::LocalMachine);
        assert_eq!(
            resolve_hive("HKEY_LOCAL_MACHINE").unwrap(),
            PredefinedHive::LocalMachine
        );
        assert!(resolve_hive("NOT_A_HIVE").is_err());
    }

    #[test]
    fn canonical_key_paths_have_one_form() {
        let want = r"HKLM\SYSTEM\CURRENTCONTROLSET\SERVICES\A/B";
        for p in [
            r"HKLM\System\CurrentControlSet\Services\a/b",
            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\A/B",
            r"\REGISTRY\MACHINE\system\currentcontrolset\services\a/b",
            r"hklm\\System\CurrentControlSet\Services\a/b\",
        ] {
            assert_eq!(canonical_key_path(p), want, "{p}");
        }
        assert_eq!(
            canonical_key_path(r"\REGISTRY\USER\S-1-5-21-1\Software"),
            r"HKU\S-1-5-21-1\SOFTWARE"
        );
        assert_eq!(canonical_key_path(r"HKEY_USERS\.DEFAULT"), r"HKU\.DEFAULT");
        assert_eq!(canonical_key_path(r"\REGISTRY\A\{x}"), r"REGISTRY\A\{X}");
        assert_eq!(canonical_key_path(r"Software\Straße"), r"SOFTWARE\STRAßE");
        assert_eq!(canonical_key_path(r"HKLM\Ünï"), r"HKLM\ÜNÏ");
        assert_eq!(canonical_key_path(""), "");
    }

    #[test]
    fn arc_dyn_registry_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<std::sync::Arc<dyn Registry>>();
    }

    fn owned_root(reg: &std::sync::Arc<dyn Registry>) -> OwnedRegKey {
        let raw = reg.root(PredefinedHive::LocalMachine).unwrap();
        OwnedRegKey::new(std::sync::Arc::clone(reg), raw)
    }

    #[test]
    fn owned_reg_key_opens_and_reads_like_reg_key() {
        let reg: std::sync::Arc<dyn Registry> = std::sync::Arc::new(MiniRegistry::new());
        let root = owned_root(&reg);
        let software = root.open("Software").unwrap();
        assert_eq!(
            software.value("InstallDate").unwrap(),
            RegValue::DWord(20240101)
        );
        let run = software.open("Run").unwrap();
        assert_eq!(
            run.value("Updater").unwrap(),
            RegValue::new_sz("updater.exe")
        );
    }

    #[test]
    fn owned_reg_key_closes_on_drop() {
        let mini = std::sync::Arc::new(MiniRegistry::new());
        let reg: std::sync::Arc<dyn Registry> = mini.clone();
        {
            let root = owned_root(&reg);
            let _software = root.open("Software").unwrap();
            assert_eq!(mini.cache.lock().unwrap().len(), 2);
        }
        assert_eq!(mini.cache.lock().unwrap().len(), 0);
    }

    #[test]
    fn owned_reg_key_explicit_close_removes_handle_immediately() {
        let mini = std::sync::Arc::new(MiniRegistry::new());
        let reg: std::sync::Arc<dyn Registry> = mini.clone();
        let root = owned_root(&reg);
        let software = root.open("Software").unwrap();
        software.close().unwrap();
        assert_eq!(mini.cache.lock().unwrap().len(), 1); // root itself still open
    }

    #[test]
    fn owned_reg_key_outlives_the_key_that_created_it() {
        // The whole point: an OwnedRegKey does not borrow the RegKey (or
        // anything) that produced its parent — it can be returned from a
        // function whose local `Arc<dyn Registry>` has gone out of scope
        // everywhere except inside the key itself.
        fn open_software() -> OwnedRegKey {
            let reg: std::sync::Arc<dyn Registry> = std::sync::Arc::new(MiniRegistry::new());
            let root = owned_root(&reg);
            root.open("Software").unwrap()
        }
        let software = open_software();
        assert_eq!(
            software.value("InstallDate").unwrap(),
            RegValue::DWord(20240101)
        );
    }
}

#[cfg(test)]
mod key_pattern_tests {
    use super::*;
    use crate::utils::testing::TestingRegistry;

    #[test]
    fn a_wildcard_reaches_a_key_whose_name_decodes_lossily() {
        // Two subkeys whose names (an unpaired surrogate, then "A") decode to the same text.
        let first = RegString::utf16le(vec![0x00, 0xD8, 0x41, 0x00]);
        let second = RegString::utf16le(vec![0x01, 0xD8, 0x41, 0x00]);
        let mut reg = TestingRegistry::empty();
        for (name, n) in [(&first, 1u32), (&second, 2u32)] {
            let child = reg.add_key_raw(r"HKLM\Soft\Vendors", name.clone());
            reg.add_value(&format!(r"{child}\Run"), "N", RegValue::DWord(n));
        }
        let paths = reg
            .expand_key_pattern_paths(r"HKLM\Soft\Vendors\*\Run")
            .unwrap();
        assert_eq!(paths.len(), 2, "names that decode alike are still two keys");
        let mut seen = Vec::new();
        for path in &paths {
            assert!(path.is_lossy());
            assert_eq!(
                path.to_string(),
                format!(r"HKLM\Soft\Vendors\{}\Run", first.as_str())
            );
            seen.push(reg.open_key_path(path).unwrap().value("N").unwrap());
        }
        seen.sort_by_key(|v| v.as_dword());
        assert_eq!(seen, vec![RegValue::DWord(1), RegValue::DWord(2)]);
        // The text view can only show one of them.
        assert_eq!(
            reg.expand_key_pattern(r"HKLM\Soft\Vendors\*\Run")
                .unwrap()
                .len(),
            1
        );
    }

    const ALICE: &str = "S-1-5-21-1-2-3-1001";
    const BOB: &str = "S-1-5-21-1-2-3-1002";

    fn registry() -> TestingRegistry {
        let mut reg = TestingRegistry::empty();
        for sid in [ALICE, BOB] {
            reg.add_key(&format!(
                "HKU\\{sid}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
            ));
        }
        reg.add_key(&format!("HKU\\{ALICE}_Classes\\Local Settings"));
        reg.add_key("HKLM\\Software\\Google\\Chrome\\Extensions\\abc\\1.0\\meta");
        reg.add_key("HKLM\\Software\\Google\\Chrome\\Extensions\\def");
        reg
    }

    #[test]
    fn star_enumerates_subkeys_and_keeps_only_existing_matches() {
        let got = registry()
            .expand_key_pattern("HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
            .unwrap();
        assert_eq!(
            got,
            vec![
                format!("HKU\\{ALICE}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
                format!("HKU\\{BOB}\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
            ]
        );
    }

    #[test]
    fn segment_patterns_filter_subkey_names() {
        let got = registry().expand_key_pattern("HKU\\S-*[0-9]").unwrap();
        assert_eq!(got, vec![format!("HKU\\{ALICE}"), format!("HKU\\{BOB}")]);
    }

    #[test]
    fn bounded_globstar_limits_the_depth() {
        let reg = registry();
        let two = reg
            .expand_key_pattern("HKLM\\Software\\Google\\Chrome\\Extensions\\**2")
            .unwrap();
        assert_eq!(
            two,
            vec![
                "HKLM\\Software\\Google\\Chrome\\Extensions",
                "HKLM\\Software\\Google\\Chrome\\Extensions\\abc",
                "HKLM\\Software\\Google\\Chrome\\Extensions\\abc\\1.0",
                "HKLM\\Software\\Google\\Chrome\\Extensions\\def",
            ]
        );
        let five = reg
            .expand_key_pattern("HKLM\\Software\\Google\\Chrome\\Extensions\\**5")
            .unwrap();
        assert!(
            five.contains(
                &"HKLM\\Software\\Google\\Chrome\\Extensions\\abc\\1.0\\meta".to_string()
            )
        );
    }

    #[test]
    fn a_missing_key_is_no_match_not_an_error() {
        let reg = registry();
        assert!(
            reg.expand_key_pattern("HKLM\\Software\\Nope\\*")
                .unwrap()
                .is_empty()
        );
        assert!(
            reg.expand_key_pattern("HKLM\\Software\\Nope")
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn wildcard_segments_match_case_insensitively() {
        let got = registry()
            .expand_key_pattern("hklm\\Software\\Google\\Chrome\\Extensions\\D*")
            .unwrap();
        assert_eq!(got, vec!["hklm\\Software\\Google\\Chrome\\Extensions\\def"]);
    }
}
