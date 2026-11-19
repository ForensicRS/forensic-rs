//! Forensic timestamps. [`ForensicTimestamp`] is the one timestamp type: a UTC instant with
//! nanosecond precision that records how precise it is and where it came from
//! ([`TimestampPrecision`], [`TimestampSource`]). Build one from the format it was stored in
//! (`from_win_filetime`, `from_unix_secs`, `from_webkit`, `try_from_ole_date`, ...).

mod timestamp128;

pub use timestamp128::{
    ForensicTimestamp, Timestamp128, TimestampFlags, TimestampPrecision, TimestampSource,
};
