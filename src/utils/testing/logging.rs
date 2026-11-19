//! A capturing [`log`] backend for tests.
//!
//! `log` allows one logger per process, and Rust runs a crate's tests as
//! threads of one process, so [`capture_logs`] installs a single shared
//! capture the first time it is called and every test reads from it. A
//! [`LogCapture`] only sees what was logged *after* it was created, but that
//! still includes other tests running at the same time: assert on messages
//! unique to your test (a marker string), not on counts.

use std::sync::{Mutex, OnceLock};
use std::thread::ThreadId;

use log::{Level, LevelFilter, Log, Metadata, Record};

/// One captured log call.
#[derive(Debug, Clone)]
pub struct CapturedLog {
    pub level: Level,
    pub target: String,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    /// The thread that logged it.
    pub thread: ThreadId,
}

struct CaptureLogger {
    records: Mutex<Vec<CapturedLog>>,
    echo: std::sync::atomic::AtomicBool,
}

impl Log for CaptureLogger {
    fn enabled(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn log(&self, record: &Record) {
        let captured = CapturedLog {
            level: record.level(),
            target: record.target().to_string(),
            message: record.args().to_string(),
            file: record.file().map(str::to_string),
            line: record.line(),
            thread: std::thread::current().id(),
        };
        if self.echo.load(std::sync::atomic::Ordering::Relaxed) {
            eprintln!(
                "{} {} {}:{} {}",
                captured.level,
                captured.target,
                captured.file.as_deref().unwrap_or("?"),
                captured.line.unwrap_or(0),
                captured.message
            );
        }
        // A test that panicked while holding the lock must not hide every
        // later test's logs.
        let mut records = match self.records.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        records.push(captured);
    }

    fn flush(&self) {}
}

static LOGGER: OnceLock<&'static CaptureLogger> = OnceLock::new();

fn logger() -> &'static CaptureLogger {
    LOGGER.get_or_init(|| {
        let logger: &'static CaptureLogger = Box::leak(Box::new(CaptureLogger {
            records: Mutex::new(Vec::new()),
            echo: std::sync::atomic::AtomicBool::new(false),
        }));
        // Fails only if the test binary already installed another logger,
        // in which case nothing reaches this capture: `records()` will say so
        // by staying empty, and the test asserting on it fails loudly.
        if log::set_logger(logger).is_ok() {
            log::set_max_level(LevelFilter::Trace);
        }
        logger
    })
}

/// A view of everything logged, process-wide, since it was created.
pub struct LogCapture {
    start: usize,
}

impl LogCapture {
    /// Every record logged since this capture was created, from any thread.
    pub fn records(&self) -> Vec<CapturedLog> {
        let records = match logger().records.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        records.get(self.start..).unwrap_or_default().to_vec()
    }

    /// The records whose message contains `needle`.
    pub fn containing(&self, needle: &str) -> Vec<CapturedLog> {
        self.records()
            .into_iter()
            .filter(|r| r.message.contains(needle))
            .collect()
    }
}

/// Installs the shared capture logger (once per process) at `Trace` level
/// and returns a view starting now.
pub fn capture_logs() -> LogCapture {
    let logger = logger();
    let start = match logger.records.lock() {
        Ok(guard) => guard.len(),
        Err(poisoned) => poisoned.into_inner().len(),
    };
    LogCapture { start }
}

/// Installs the capture logger and also echoes every record to stderr, for
/// eyeballing a test's diagnostics with `cargo test -- --nocapture`.
pub fn init_testing_logger() {
    let logger = logger();
    logger
        .echo
        .store(true, std::sync::atomic::Ordering::Relaxed);
}
