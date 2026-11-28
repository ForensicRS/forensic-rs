//! [`ErrorLog`]: the non-fatal errors of a run, kept as a bounded sample plus counts.
//!
//! A damaged image can fail millions of records, and every failure is already emitted as a
//! [`Finding`](super::finding::Finding) that reaches the sinks. Keeping each one again in the
//! run result would make resident memory grow with the evidence (ADR-0008), so a run keeps
//! the first [`MAX_KEPT_ERRORS`] in full and counts the rest by [`ErrorKind`].

use std::collections::BTreeMap;

use crate::err::{ErrorKind, ForensicError};

/// How many errors an [`ErrorLog`] keeps in full; later ones are only counted.
pub const MAX_KEPT_ERRORS: usize = 100;

/// What an [`ErrorLog`] needs from an entry: the kind it is counted under.
pub trait ErrorKindOf {
    fn error_kind(&self) -> ErrorKind;
}

impl ErrorKindOf for ForensicError {
    fn error_kind(&self) -> ErrorKind {
        self.kind()
    }
}

/// A `(task, error)` pair, as a parallel run reports it.
impl ErrorKindOf for (String, ForensicError) {
    fn error_kind(&self) -> ErrorKind {
        self.1.kind()
    }
}

/// The first [`MAX_KEPT_ERRORS`] errors of a run in full, and the count of all of them by
/// [`ErrorKind`].
///
/// [`len`](Self::len) and [`is_empty`](Self::is_empty) count every error, kept or not;
/// [`iter`](Self::iter) walks the kept ones, in the order they happened.
#[derive(Debug)]
pub struct ErrorLog<E = ForensicError> {
    kept: Vec<E>,
    total: u64,
    by_kind: BTreeMap<ErrorKind, u64>,
}

impl<E> Default for ErrorLog<E> {
    fn default() -> Self {
        Self {
            kept: Vec::new(),
            total: 0,
            by_kind: BTreeMap::new(),
        }
    }
}

impl<E: ErrorKindOf> ErrorLog<E> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Counts `error`, and keeps it while fewer than [`MAX_KEPT_ERRORS`] are kept.
    pub fn push(&mut self, error: E) {
        self.count(error.error_kind(), 1);
        if self.kept.len() < MAX_KEPT_ERRORS {
            self.kept.push(error);
        }
    }

    /// Counts `n` errors of `kind` that were not kept (dropped elsewhere, e.g. on a worker).
    pub fn record_dropped(&mut self, kind: ErrorKind, n: u64) {
        self.count(kind, n);
    }

    /// Takes in another log: its kept errors as if pushed here, its dropped ones as counts.
    pub fn absorb(&mut self, other: ErrorLog<E>) {
        for (kind, n) in other.dropped_by_kind() {
            self.record_dropped(kind, n);
        }
        for error in other.kept {
            self.push(error);
        }
    }

    fn count(&mut self, kind: ErrorKind, n: u64) {
        self.total = self.total.saturating_add(n);
        let slot = self.by_kind.entry(kind).or_insert(0);
        *slot = slot.saturating_add(n);
    }

    /// Every error counted, kept or not.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Every error counted, kept or not (as `usize`, saturating).
    pub fn len(&self) -> usize {
        usize::try_from(self.total).unwrap_or(usize::MAX)
    }

    pub fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// The errors kept in full, in the order they happened.
    pub fn kept(&self) -> &[E] {
        &self.kept
    }

    /// Iterates the kept errors.
    pub fn iter(&self) -> std::slice::Iter<'_, E> {
        self.kept.iter()
    }

    /// How many errors were counted but not kept.
    pub fn dropped(&self) -> u64 {
        self.total - self.kept.len() as u64
    }

    /// Every error counted, by kind.
    pub fn by_kind(&self) -> &BTreeMap<ErrorKind, u64> {
        &self.by_kind
    }

    /// The errors counted but not kept, by kind.
    pub fn dropped_by_kind(&self) -> BTreeMap<ErrorKind, u64> {
        let mut dropped = self.by_kind.clone();
        for error in &self.kept {
            if let Some(n) = dropped.get_mut(&error.error_kind()) {
                *n -= 1;
            }
        }
        dropped.retain(|_, n| *n > 0);
        dropped
    }

    /// The kept errors, by value.
    pub fn into_kept(self) -> Vec<E> {
        self.kept
    }
}

impl<E: ErrorKindOf> Extend<E> for ErrorLog<E> {
    fn extend<I: IntoIterator<Item = E>>(&mut self, iter: I) {
        for error in iter {
            self.push(error);
        }
    }
}

impl<'a, E> IntoIterator for &'a ErrorLog<E> {
    type Item = &'a E;
    type IntoIter = std::slice::Iter<'a, E>;

    fn into_iter(self) -> Self::IntoIter {
        self.kept.iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn io(n: u64) -> ForensicError {
        ForensicError::other("test", format!("error {n}"))
    }

    #[test]
    fn keeps_a_bounded_sample_and_counts_everything() {
        let mut log = ErrorLog::new();
        for n in 0..1_000 {
            log.push(io(n));
        }
        assert_eq!(log.total(), 1_000);
        assert_eq!(log.len(), 1_000);
        assert_eq!(log.kept().len(), MAX_KEPT_ERRORS);
        assert_eq!(log.dropped(), 1_000 - MAX_KEPT_ERRORS as u64);
        assert_eq!(log.by_kind().values().sum::<u64>(), 1_000);
        // The first ones are the ones kept.
        assert_eq!(log.iter().next().unwrap().to_string(), io(0).to_string());
    }

    #[test]
    fn absorbing_keeps_totals_and_kinds_exact() {
        let mut worker = ErrorLog::new();
        for n in 0..250 {
            worker.push(io(n));
        }
        let mut run = ErrorLog::new();
        run.push(ForensicError::cancelled("test"));
        run.absorb(worker);
        assert_eq!(run.total(), 251);
        assert_eq!(run.kept().len(), MAX_KEPT_ERRORS);
        assert_eq!(run.by_kind().get(&ErrorKind::Cancelled), Some(&1));
        assert_eq!(run.by_kind().values().sum::<u64>(), 251);
        assert_eq!(run.dropped_by_kind().values().sum::<u64>(), run.dropped());
    }

    #[test]
    fn an_empty_log_is_empty() {
        let log: ErrorLog = ErrorLog::new();
        assert!(log.is_empty());
        assert_eq!(log.dropped(), 0);
        assert!(log.dropped_by_kind().is_empty());
    }
}
