//! Full triage pipeline example.
//!
//! Demonstrates:
//! - Custom `ArtifactParser` reading registry autorun entries
//! - Custom `Enricher` that resolves user SIDs and caches results in `TriageContext`
//! - Custom `Analyzer` that flags suspicious autorun locations
//! - Custom `TriageSink` that prints a report
//! - Built-in `TimelineSink` and `FindingCollector`
//! - `TriagePipeline` builder API
//!
//! Run with: `cargo run --example triage_pipeline`

use std::collections::BTreeMap;

use forensic_rs::prelude::*;
use forensic_rs::utils::testing::TestingRegistry;

// ---------------------------------------------------------------------------
// 1. Parser: reads Windows autorun registry keys
// ---------------------------------------------------------------------------

struct AutorunParser {
    descriptor: ParserDescriptor,
}

impl AutorunParser {
    fn new() -> Self {
        Self {
            descriptor: ParserDescriptor::new(
                "autoruns",
                "autoruns",
                "Reads Run/RunOnce registry keys for all users",
                "0.1.0",
            )
            .with_artifacts(vec![Artifact::from(WindowsArtifacts::Registry(
                RegistryArtifacts::AutoRuns,
            ))]),
        }
    }
}

impl ArtifactParserFactory for AutorunParser {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let registry = ctx.registry().ok_or_else(|| {
            ForensicError::missing_data(
                "Registry source required",
                CompactString::const_new("AutorunParser"),
            )
        })?;
        // Registered here, not injected at construction — the parser is the
        // only thing that knows what its own source key should be.
        let source = ctx.register_source(SourceKey::Live {
            host: ctx.host().to_string(),
            api: "RegistryReader".to_string(),
        });
        let users = reg_windows::users(registry.as_ref())?;
        let mut records = Vec::new();

        for user in &users {
            let run_path = format!(
                r"HKU\{}\Software\Microsoft\Windows\CurrentVersion\Run",
                user.sid
            );
            let key = match registry.key(&run_path) {
                Ok(k) => k,
                // No Run key for this user is normal, not an error...
                Err(ForensicError::Registry(RegistryError::KeyNotFound { .. })) => continue,
                // ...but a key that exists and can't be read is: one `Err` item, and the
                // other users go on.
                Err(e) => {
                    records.push(Err(e));
                    continue;
                }
            };

            let values = match key.values() {
                Ok(v) => v,
                Err(e) => {
                    records.push(Err(e));
                    continue;
                }
            };
            // The key's last write is when *some* value under Run last changed, not when this
            // entry was added, so it is kept as its own field and never used as `@timestamp`.
            let key_last_write = match key.info() {
                Ok(info) => info.last_write_time,
                Err(e) => {
                    records.push(Err(e));
                    None
                }
            };

            for (value_name, reg_val) in &values {
                // Minted with the run's acquisition (live API, image read, ...), not a
                // hardcoded one: the parser doesn't know how the registry was acquired.
                let provenance = source.mint(ctx.acquisition(), Recovery::Allocated);
                let mut data = ForensicData::new(
                    ctx.host(),
                    Artifact::from(WindowsArtifacts::Registry(RegistryArtifacts::AutoRuns)),
                    provenance,
                );
                data.insert(
                    Text::Borrowed("autorun.name"),
                    Field::Text(Text::Owned(value_name.to_string())),
                );
                data.insert(
                    Text::Borrowed("autorun.value"),
                    Field::Text(Text::Owned(format!("{:?}", reg_val))),
                );
                // A SID is an identifier, not a user name.
                data.insert(
                    Text::Borrowed(USER_ID),
                    Field::Text(Text::Owned(user.sid.clone())),
                );
                if let Some(ts) = key_last_write {
                    data.insert(Text::Borrowed("autorun.key_last_write"), Field::Date(ts));
                }

                records.push(Ok(data));
            }
        }

        Ok(ParserRun::pull(records.into_iter()))
    }
}

// ---------------------------------------------------------------------------
// 2. Enricher: resolves user SIDs to readable names using context cache
// ---------------------------------------------------------------------------

struct UserProfileEnricher {
    cache: BTreeMap<String, String>,
}

impl UserProfileEnricher {
    fn new() -> Self {
        Self {
            cache: BTreeMap::new(),
        }
    }
}

impl Enricher for UserProfileEnricher {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn name(&self) -> &str {
        "user_profile_enricher"
    }

    fn enrich(
        &mut self,
        data: &mut ForensicData,
        context: &mut TriageContext,
    ) -> ForensicResult<()> {
        let sid = match data.field(USER_ID) {
            Some(Field::Text(t)) => t.to_string(),
            _ => return Ok(()),
        };

        // Check local cache first
        if let Some(username) = self.cache.get(&sid) {
            data.insert(
                Text::Borrowed("user.resolved_name"),
                Field::Text(Text::Owned(username.clone())),
            );
            return Ok(());
        }

        // Check shared context (another enricher may have resolved it)
        let ctx_key = format!("resolved_user:{}", sid);
        if let Some(Field::Text(name)) = context.get(&ctx_key) {
            let name = name.to_string();
            self.cache.insert(sid, name.clone());
            data.insert(
                Text::Borrowed("user.resolved_name"),
                Field::Text(Text::Owned(name)),
            );
            return Ok(());
        }

        // Simulate SID resolution (in real code, this would query the registry)
        let resolved = format!("User_{}", &sid[sid.len().saturating_sub(3)..]);
        self.cache.insert(sid, resolved.clone());
        context.set(
            Text::Owned(ctx_key),
            Field::Text(Text::Owned(resolved.clone())),
        );
        data.insert(
            Text::Borrowed("user.resolved_name"),
            Field::Text(Text::Owned(resolved)),
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 3. Analyzer: flags suspicious autorun entries
// ---------------------------------------------------------------------------

struct SuspiciousAutorunAnalyzer;

impl Analyzer for SuspiciousAutorunAnalyzer {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn name(&self) -> &str {
        "suspicious_autorun"
    }

    fn supported_artifacts(&self) -> Vec<Artifact> {
        vec![Artifact::from(WindowsArtifacts::Registry(
            RegistryArtifacts::AutoRuns,
        ))]
    }

    fn analyze(
        &mut self,
        data: &ForensicData,
        _context: &TriageContext,
        out: &mut Vec<Finding>,
    ) -> ForensicResult<()> {
        let value = match data.field("autorun.value") {
            Some(Field::Text(t)) => t.to_string().to_lowercase(),
            _ => return Ok(()),
        };

        // Flag autoruns pointing to temp directories or using suspicious tools
        let suspicious_patterns = [
            ("\\temp\\", "Autorun from temp directory"),
            ("powershell", "PowerShell in autorun"),
            ("cmd.exe /c", "cmd.exe with /c flag in autorun"),
            ("wscript", "WScript in autorun"),
            ("mshta", "MSHTA in autorun"),
        ];

        for (pattern, reason) in suspicious_patterns {
            if value.contains(pattern) {
                let name = data
                    .field("autorun.name")
                    .map(|f| format!("{:?}", f))
                    .unwrap_or_default();

                let finding = Finding::new(
                    FindingSeverity::Medium,
                    FindingCategory::SuspiciousActivity,
                    format!("Suspicious autorun: {}", name),
                )
                .with_description(format!("{}: {}", reason, value))
                .with_artifact(Artifact::from(WindowsArtifacts::Registry(
                    RegistryArtifacts::AutoRuns,
                )))
                .with_related_data(data.clone());

                out.push(finding);
            }
        }

        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. Custom Sink: prints a simple report
// ---------------------------------------------------------------------------

struct ReportSink {
    record_count: u64,
    finding_count: u64,
}

impl ReportSink {
    fn new() -> Self {
        Self {
            record_count: 0,
            finding_count: 0,
        }
    }
}

impl TriageSink for ReportSink {
    fn version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn name(&self) -> &str {
        "report_sink"
    }

    fn on_data(&mut self, data: &ForensicData) -> ForensicResult<()> {
        self.record_count += 1;
        println!(
            "  [RECORD] host={} artifact={}",
            data.host(),
            data.artifact()
        );
        for (key, value) in data.iter() {
            println!("    {} = {:?}", key, value);
        }
        Ok(())
    }

    fn on_finding(&mut self, finding: &Finding) -> ForensicResult<()> {
        self.finding_count += 1;
        println!(
            "  [FINDING] [{}] [{}] {}",
            finding.severity, finding.category, finding.title
        );
        if !finding.description.is_empty() {
            println!("    Description: {}", finding.description);
        }
        Ok(())
    }

    fn finalize(&mut self) -> ForensicResult<()> {
        println!("\n--- Report Summary ---");
        println!("Records processed: {}", self.record_count);
        println!("Findings generated: {}", self.finding_count);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Set up mock data sources
    let mut registry = TestingRegistry::new();

    // Add some autorun entries to the test registry
    let user_sid = "S-1-5-21-1366093794-4292800403-1155380978-513";
    let run_path = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Run",
        user_sid
    );

    registry.add_value(
        &format!("HKU\\{}", run_path),
        "SecurityHealth",
        RegValue::new_sz(r"C:\Windows\System32\SecurityHealthSystray.exe"),
    );
    registry.add_value(
        &format!("HKU\\{}", run_path),
        "SuspiciousTask",
        RegValue::new_sz(r"powershell.exe -ep bypass -file C:\temp\update.ps1"),
    );
    registry.add_value(
        &format!("HKU\\{}", run_path),
        "OneDrive",
        RegValue::new_sz(
            r"C:\Users\Tester\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background",
        ),
    );

    let vfs = StdVirtualFS::new();

    let sources = TriageSources::new(std::sync::Arc::new(vfs), std::sync::Arc::new(registry));

    // Build the pipeline. Unlike the old `ArtifactParser` shape, nothing
    // needs to be registered against the provenance store up front — the
    // parser registers its own `SourceKey` from inside `open()`.
    let mut pipeline = TriagePipeline::builder()
        .context(TriageContext::new("WORKSTATION01", "ACME-Corp"))
        .parser(std::sync::Arc::new(AutorunParser::new()))
        .enricher(Box::new(UserProfileEnricher::new()))
        .analyzer(Box::new(SuspiciousAutorunAnalyzer))
        .sink(Box::new(ReportSink::new()))
        .sink(Box::new(TimelineSink::new(TIMESTAMP)))
        .sink(Box::new(FindingCollector::with_min_severity(
            FindingSeverity::Low,
        )))
        .on_parser_error(ErrorAction::Continue)
        .build()?;

    // Run the pipeline
    println!("=== Triage Pipeline Execution ===\n");
    let result = pipeline.run(&sources)?;

    // Print pipeline summary
    println!("\n=== Pipeline Result ===");
    println!("Parsers run: {:?}", result.parsers_run);
    println!("Parsers skipped: {:?}", result.parsers_skipped);
    println!("Items processed: {}", result.items_processed);
    println!("Findings: {}", result.findings_count);
    println!("Errors: {}", result.errors.len());

    Ok(())
}
