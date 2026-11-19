//! Engineer-facing diagnostics, through the [`log`] facade.
//!
//! The macros (`error!`, `warn!`, `info!`, `debug!`, `trace!`, `log!`) are
//! re-exported under their old paths (`forensic_rs::warn`, the prelude), so
//! call sites do not change. They are process-wide: a message logged on any
//! thread (a parallel pipeline worker, the bridge worker) reaches whatever
//! logger the *binary* installed with [`set_logger`]/[`set_boxed_logger`]
//! and [`set_max_level`]. A library never installs one. With none
//! installed, the level filter is `Off` and a log call costs one atomic load
//! (the message is not even formatted).
//!
//! Logs are for the engineer debugging a tool. Anything an analyst would put
//! in a case report is a `Finding` or an `Anomaly`, and a failure is a
//! `ForensicError`.

pub use log::{
    Level, LevelFilter, Log, Metadata, Record, SetLoggerError, max_level, set_boxed_logger,
    set_logger, set_max_level,
};

#[doc(hidden)]
pub use log as __log;

#[macro_use]
pub mod macros;
