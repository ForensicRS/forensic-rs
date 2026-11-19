use forensic_rs::logging::Level;
use forensic_rs::utils::testing::capture_logs;
use forensic_rs::{debug, error, info, log, trace, warn};

#[test]
fn every_macro_reaches_the_installed_logger() {
    let capture = capture_logs();
    error!("logging-test-marker {}", "error");
    warn!("logging-test-marker {}", "warn");
    info!("logging-test-marker {}", "info");
    debug!("logging-test-marker {}", "debug");
    trace!("logging-test-marker {}", "trace");
    log!(Level::Info, "logging-test-marker {}", "log");
    let levels: Vec<Level> = capture
        .containing("logging-test-marker")
        .into_iter()
        .map(|r| r.level)
        .collect();
    assert_eq!(
        levels,
        vec![
            Level::Error,
            Level::Warn,
            Level::Info,
            Level::Debug,
            Level::Trace,
            Level::Info
        ]
    );
}

#[test]
fn records_carry_the_call_site_module() {
    let capture = capture_logs();
    warn!("module-marker-81c2");
    let records = capture.containing("module-marker-81c2");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].target, module_path!());
}
