//! `forensic_rs::{error, warn, info, debug, trace, log}`: thin forwards to the
//! [`log`] crate's macros, kept so existing `use forensic_rs::warn;` and
//! prelude glob imports keep working. Every form the `log` macros accept
//! (`target: "x", ...`, inline `{var}` captures) is accepted here.

/// Logs a message at the error level.
/// ```rust
/// use forensic_rs::error;
/// error!("The artifact {} cannot be parsed", r"C:\Windows\Prefetch\POWERSHELL.EXE-AE8EDC9B.pf")
/// ```
#[macro_export]
macro_rules! error {
    ($($arg:tt)+) => ($crate::logging::__log::error!($($arg)+))
}

/// Logs a message at the warn level.
/// ```rust
/// use forensic_rs::warn;
/// warn!("The artifact {} cannot be parsed", r"C:\Windows\Prefetch\POWERSHELL.EXE-AE8EDC9B.pf")
/// ```
#[macro_export]
macro_rules! warn {
    ($($arg:tt)+) => ($crate::logging::__log::warn!($($arg)+))
}

/// Logs a message at the info level.
/// ```rust
/// use forensic_rs::info;
/// info!("The artifact {} cannot be parsed", r"C:\Windows\Prefetch\POWERSHELL.EXE-AE8EDC9B.pf")
/// ```
#[macro_export]
macro_rules! info {
    ($($arg:tt)+) => ($crate::logging::__log::info!($($arg)+))
}

/// Logs a message at the debug level.
/// ```rust
/// use forensic_rs::debug;
/// debug!("The artifact {} cannot be parsed", r"C:\Windows\Prefetch\POWERSHELL.EXE-AE8EDC9B.pf")
/// ```
#[macro_export]
macro_rules! debug {
    ($($arg:tt)+) => ($crate::logging::__log::debug!($($arg)+))
}

/// Logs a message at the trace level.
/// ```rust
/// use forensic_rs::trace;
/// trace!("The artifact {} cannot be parsed", r"C:\Windows\Prefetch\POWERSHELL.EXE-AE8EDC9B.pf")
/// ```
#[macro_export]
macro_rules! trace {
    ($($arg:tt)+) => ($crate::logging::__log::trace!($($arg)+))
}

/// Logs a message with the desired level.
/// ```rust
/// use forensic_rs::log;
/// use forensic_rs::logging::Level;
/// log!(Level::Info, "The artifact {} cannot be parsed", r"C:\Windows\Prefetch\POWERSHELL.EXE-AE8EDC9B.pf")
/// ```
#[macro_export]
macro_rules! log {
    ($lvl:expr, $($arg:tt)+) => ($crate::logging::__log::log!($lvl, $($arg)+))
}
