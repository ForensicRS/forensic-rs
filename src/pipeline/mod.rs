pub mod context;
pub mod errors;
pub mod evidence_run;
pub mod finding;
pub mod inventory;
pub mod parallel;
pub(crate) mod processor;
pub mod registry;
pub mod registry_collector;
pub mod sinks;
pub mod sources;
pub mod timeline;
pub mod traits;

use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use crate::{
    core::cancel::CancellationToken,
    err::{ForensicError, ForensicResult},
    traits::forensic::{ArtifactParserFactory, ParserRun},
};

use self::{
    context::{ParseContext, TriageContext},
    finding::{AnomalyTally, Finding},
    parallel::TaskStats,
    processor::{RecordProcessor, SinkDestination},
    registry::ParserRegistry,
    sources::TriageSources,
    traits::{Analyzer, Enricher, TriageSink},
};

/// Controls pipeline behavior when a parser produces an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ErrorAction {
    /// Log the error, emit a finding, and continue processing.
    #[default]
    Continue,
    /// Stop the pipeline and return the error.
    Halt,
}

/// Summary of a completed pipeline run.
#[derive(Debug, Default)]
pub struct PipelineResult {
    /// Names of parsers that executed.
    pub parsers_run: Vec<String>,
    /// Names of parsers that were skipped (can_parse returned false).
    pub parsers_skipped: Vec<String>,
    /// Names of parsers that failed to start (`open` returned an error or panicked). Each one's
    /// error is in [`Self::errors`] and its [`Self::parser_stats`] entry.
    pub parsers_failed: Vec<String>,
    /// Per parser that ran or failed to start: its records, findings and errors. A parser that
    /// ran and produced nothing has an entry with zero records, so an empty parser is visible.
    pub parser_stats: std::collections::BTreeMap<String, TaskStats>,
    /// Total ForensicData items processed.
    pub items_processed: u64,
    /// Total findings generated.
    pub findings_count: u64,
    /// Non-fatal errors encountered during the run: the first
    /// [`errors::MAX_KEPT_ERRORS`] in full, all of them counted by kind.
    pub errors: errors::ErrorLog,
}

/// Builder for constructing a `TriagePipeline` with a fluent API.
///
/// # Example
/// ```rust,ignore
/// let pipeline = TriagePipeline::builder()
///     .context(TriageContext::new("WORKSTATION01", "ACME"))
///     .parser(std::sync::Arc::new(my_parser))
///     .enricher(Box::new(my_enricher))
///     .analyzer(Box::new(my_analyzer))
///     .sink(Box::new(TimelineSink::new("@timestamp")))  // stats-only: tracks earliest/latest
///     .sink(Box::new(FindingCollector::new()))             // stats-only: counts by severity
///     .on_parser_error(ErrorAction::Continue)
///     .build()?;
/// ```
pub struct TriagePipelineBuilder {
    context: TriageContext,
    parsers: Vec<Arc<dyn ArtifactParserFactory>>,
    enrichers: Vec<Box<dyn Enricher>>,
    analyzers: Vec<Box<dyn Analyzer>>,
    sinks: Vec<Box<dyn TriageSink>>,
    error_action: ErrorAction,
}

impl Default for TriagePipelineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TriagePipelineBuilder {
    pub fn new() -> Self {
        Self {
            context: TriageContext::default(),
            parsers: Vec::new(),
            enrichers: Vec::new(),
            analyzers: Vec::new(),
            sinks: Vec::new(),
            error_action: ErrorAction::Continue,
        }
    }

    pub fn context(mut self, ctx: TriageContext) -> Self {
        self.context = ctx;
        self
    }

    pub fn parser(mut self, parser: Arc<dyn ArtifactParserFactory>) -> Self {
        self.parsers.push(parser);
        self
    }

    /// Adds every factory in `parsers` — e.g. a downstream crate's own `standard_parsers()`
    /// helper — without a `for` loop of `.parser(...)` calls at every call site.
    pub fn parsers(
        mut self,
        parsers: impl IntoIterator<Item = Arc<dyn ArtifactParserFactory>>,
    ) -> Self {
        self.parsers.extend(parsers);
        self
    }

    /// Adds every factory currently registered in `registry`.
    pub fn parsers_from(mut self, registry: &ParserRegistry) -> Self {
        self.parsers
            .extend(registry.ids().filter_map(|id| registry.get(id)).cloned());
        self
    }

    pub fn enricher(mut self, enricher: Box<dyn Enricher>) -> Self {
        self.enrichers.push(enricher);
        self
    }

    pub fn analyzer(mut self, analyzer: Box<dyn Analyzer>) -> Self {
        self.analyzers.push(analyzer);
        self
    }

    pub fn sink(mut self, sink: Box<dyn TriageSink>) -> Self {
        self.sinks.push(sink);
        self
    }

    pub fn on_parser_error(mut self, action: ErrorAction) -> Self {
        self.error_action = action;
        self
    }

    pub fn build(self) -> ForensicResult<TriagePipeline> {
        Ok(TriagePipeline {
            context: self.context,
            parsers: self.parsers,
            enrichers: self.enrichers,
            analyzers: self.analyzers,
            sinks: self.sinks,
            error_action: self.error_action,
        })
    }
}

/// A staged pipeline for triage artifact analysis.
///
/// Orchestrates the flow: **Parsers → Enrichers → Analyzers → Sinks**.
///
/// Each parser produces a stream of `ForensicData` records. Each record is
/// enriched in-place, then passed through matching analyzers which may produce
/// `Finding`s. Both records and findings are routed to all registered sinks.
///
/// After a parser's stream is exhausted, analyzers produce aggregate findings
/// via `finalize()` (e.g. detecting gaps in event record IDs).
pub struct TriagePipeline {
    context: TriageContext,
    parsers: Vec<Arc<dyn ArtifactParserFactory>>,
    enrichers: Vec<Box<dyn Enricher>>,
    analyzers: Vec<Box<dyn Analyzer>>,
    sinks: Vec<Box<dyn TriageSink>>,
    error_action: ErrorAction,
}

impl TriagePipeline {
    /// Create a builder for constructing a pipeline.
    pub fn builder() -> TriagePipelineBuilder {
        TriagePipelineBuilder::new()
    }

    /// Every parser, enricher, analyzer and sink registered on this pipeline, with its
    /// version, sorted. An engine records this set in its run manifest so the run can be
    /// reproduced (see [`crate::component`]). Format factories are not part of the pipeline;
    /// take them from the [`MountResolver`](crate::core::resolver::MountResolver) that mounted
    /// the evidence.
    pub fn components(&self) -> std::collections::BTreeSet<crate::component::ComponentRef> {
        use crate::component::ComponentRef;
        let parsers = self
            .parsers
            .iter()
            .map(|p| ComponentRef::of_parser(p.as_ref()));
        let enrichers = self
            .enrichers
            .iter()
            .map(|e| ComponentRef::of_enricher(e.as_ref()));
        let analyzers = self
            .analyzers
            .iter()
            .map(|a| ComponentRef::of_analyzer(a.as_ref()));
        let sinks = self.sinks.iter().map(|s| ComponentRef::of_sink(s.as_ref()));
        parsers
            .chain(enrichers)
            .chain(analyzers)
            .chain(sinks)
            .collect()
    }

    /// Execute the pipeline against the given data sources.
    pub fn run(&mut self, sources: &TriageSources) -> ForensicResult<PipelineResult> {
        self.run_with_cancellation(sources, CancellationToken::new())
    }

    /// Execute the pipeline with cooperative cancellation support.
    ///
    /// Checked before each parser starts, between records of a
    /// [`crate::traits::forensic::ParserRun::Pull`] stream, and passed to a
    /// [`crate::traits::forensic::ParserRun::Push`] parser via
    /// [`ParseContext::cancellation`] for it to poll during long stretches
    /// between emits.
    pub fn run_with_cancellation(
        &mut self,
        sources: &TriageSources,
        cancellation: CancellationToken,
    ) -> ForensicResult<PipelineResult> {
        self.context.attach_sources(sources);

        let mut result = PipelineResult::default();
        let analyzer_artifacts: Vec<Vec<crate::artifact::Artifact>> = self
            .analyzers
            .iter()
            .map(|analyzer| analyzer.supported_artifacts())
            .collect();

        // Process each parser in registration order
        for factory in &self.parsers {
            if cancellation.is_cancelled() {
                break;
            }
            let id = factory.descriptor().id.to_string();

            let ctx = ParseContext::new(sources, &self.context, &cancellation);
            // A parser that panics is one failed parser, not a failed run: every stage that runs
            // parser code is caught, and the panic becomes that parser's error.
            let opened = catch_unwind(AssertUnwindSafe(|| {
                if factory.can_parse(&ctx) {
                    Some(factory.open(&ctx))
                } else {
                    None
                }
            }))
            .unwrap_or_else(|payload| Some(Err(panic_error(&id, "starting", payload))));
            let Some(opened) = opened else {
                result.parsers_skipped.push(id);
                continue;
            };

            let run = match opened {
                Ok(run) => run,
                Err(e) => match self.error_action {
                    ErrorAction::Continue => {
                        crate::warn!("Parser '{}' failed to start: {}", id, e);
                        let finding = Finding::from_error(format!("parser '{id}'"), &e);
                        result.findings_count += 1;
                        for sink in &mut self.sinks {
                            if let Err(se) = sink.on_finding(&finding) {
                                result.errors.push(se);
                            }
                        }
                        result.errors.push(e);
                        result
                            .parser_stats
                            .entry(id.clone())
                            .or_default()
                            .errors_total += 1;
                        result.parsers_failed.push(id);
                        continue;
                    }
                    ErrorAction::Halt => return Err(e),
                },
            };

            let mut tally = AnomalyTally::new();
            let mut dest = SinkDestination {
                sinks: &mut self.sinks,
            };
            let mut proc = RecordProcessor::new(
                &mut dest,
                &mut self.enrichers,
                &mut self.analyzers,
                &analyzer_artifacts,
                &mut self.context,
                &mut tally,
                &cancellation,
                self.error_action,
                // The serial pipeline has only ever checked `ErrorAction` at
                // the parser-record stage, never at enricher/analyzer stages
                // — preserved rather than unified, see `processor::RecordProcessor`.
                false,
                &id,
            );

            match run {
                ParserRun::Pull(stream) => {
                    if let Err(payload) = catch_unwind(AssertUnwindSafe(|| proc.drive_pull(stream)))
                    {
                        proc.parser_error(panic_error(&id, "processing its records", payload));
                    }
                }
                ParserRun::Push(drive) => match catch_unwind(AssertUnwindSafe(|| drive(&mut proc)))
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => proc.parser_error(e),
                    Err(payload) => {
                        proc.parser_error(panic_error(&id, "processing its records", payload))
                    }
                },
            }

            // A hard failure (`ErrorAction::Halt`) aborts the whole run
            // immediately, matching this pipeline's long-standing behavior:
            // no finalize, no further parsers.
            if proc.is_halted() {
                let outcome = proc.finish();
                return Err(outcome
                    .halt_error
                    .expect("is_halted() implies halt_error is Some"));
            }

            proc.parser_finished(factory.descriptor());
            proc.flush_tally();
            let outcome = proc.finish();

            let stats = result.parser_stats.entry(id.clone()).or_default();
            stats.items_processed += outcome.items;
            stats.findings_count += outcome.findings;
            stats.errors_total += outcome.errors.total();
            result.parsers_run.push(id);
            result.items_processed += outcome.items;
            result.findings_count += outcome.findings;
            result.errors.absorb(outcome.errors);
        }

        // Finalize analyzers once, after every parser, so a cross-parser analyzer can tell "not
        // seen" from "absent" -- the same contract as `ParallelPipeline`'s `AnalysisModule`.
        let mut tally = AnomalyTally::new();
        let mut dest = SinkDestination {
            sinks: &mut self.sinks,
        };
        let mut final_proc = RecordProcessor::new(
            &mut dest,
            &mut self.enrichers,
            &mut self.analyzers,
            &analyzer_artifacts,
            &mut self.context,
            &mut tally,
            &cancellation,
            self.error_action,
            false,
            "",
        );
        final_proc.finalize_analyzers();
        let final_outcome = final_proc.finish();
        result.findings_count += final_outcome.findings;
        result.errors.absorb(final_outcome.errors);

        // Finalize all sinks
        for sink in &mut self.sinks {
            if let Err(e) = sink.finalize() {
                result.errors.push(e);
            }
        }

        Ok(result)
    }
}

/// A panic inside a parser's run as that parser's error, with the panic message when it carried
/// one. "Processing its records" covers the enrichers, analyzers and sinks that handle them too.
fn panic_error(parser: &str, stage: &str, payload: Box<dyn Any + Send>) -> ForensicError {
    let message = payload
        .downcast_ref::<&str>()
        .map(|m| (*m).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string());
    ForensicError::other(
        "pipeline",
        format!("parser '{parser}' panicked while {stage}: {message}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::err::ForensicError;
    use crate::{
        artifact::{Artifact, RegistryArtifacts, WindowsArtifacts, WindowsEvents},
        core::fs::StdVirtualFS,
        data::ForensicData,
        field::{Field, Text},
        pipeline::finding::{Finding, FindingCategory, FindingSeverity},
        pipeline::sinks::{FindingCollector, TimelineSink},
        traits::forensic::ParserDescriptor,
        traits::vfs::FileSystemExt,
        utils::testing::{
            InMemoryVirtualFileSystem, TestParserFactoryBuilder, TestingRegistry,
            test_provenance_id,
        },
    };
    use compact_str::CompactString;

    fn mock_parser(
        items: Vec<ForensicResult<ForensicData>>,
        artifact: Artifact,
    ) -> TestParserFactoryBuilder {
        TestParserFactoryBuilder::new("mock_parser")
            .description("Mock parser for testing")
            .version("0.0.1")
            .with_artifact(artifact)
            .with_results(items)
    }

    fn unparseable_mock_parser() -> TestParserFactoryBuilder {
        TestParserFactoryBuilder::new("mock_parser")
            .description("Mock parser for testing")
            .version("0.0.1")
            .parseable(false)
    }

    // --- Mock Enricher ---

    struct TagEnricher {
        tag_key: &'static str,
        tag_value: &'static str,
    }

    impl Enricher for TagEnricher {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &str {
            "tag_enricher"
        }
        fn enrich(
            &mut self,
            data: &mut ForensicData,
            _context: &mut TriageContext,
        ) -> ForensicResult<()> {
            data.add_field(self.tag_key, Field::Text(Text::Borrowed(self.tag_value)));
            Ok(())
        }
    }

    // --- Mock Analyzer ---

    struct CountAnalyzer {
        count: u64,
        threshold: u64,
    }

    impl CountAnalyzer {
        fn new(threshold: u64) -> Self {
            Self {
                count: 0,
                threshold,
            }
        }
    }

    impl Analyzer for CountAnalyzer {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &str {
            "count_analyzer"
        }
        fn analyze(
            &mut self,
            _data: &ForensicData,
            _context: &TriageContext,
            _out: &mut Vec<Finding>,
        ) -> ForensicResult<()> {
            self.count += 1;
            Ok(())
        }
        fn finalize(
            &mut self,
            _context: &TriageContext,
            out: &mut Vec<Finding>,
        ) -> ForensicResult<()> {
            if self.count < self.threshold {
                out.push(Finding::new(
                    FindingSeverity::Medium,
                    FindingCategory::MissingData,
                    format!(
                        "Expected at least {} records, got {}",
                        self.threshold, self.count
                    ),
                ));
            }
            Ok(())
        }
    }

    fn test_sources() -> TriageSources {
        TriageSources::new(
            std::sync::Arc::new(StdVirtualFS::new()),
            std::sync::Arc::new(TestingRegistry::new()),
        )
    }

    #[test]
    fn should_build_pipeline() {
        let pipeline = TriagePipeline::builder()
            .context(TriageContext::new("HOST", "TENANT"))
            .on_parser_error(ErrorAction::Continue)
            .build();
        assert!(pipeline.is_ok());
    }

    #[test]
    fn should_run_empty_pipeline() {
        let mut pipeline = TriagePipeline::builder().build().unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 0);
        assert_eq!(result.findings_count, 0);
        assert!(result.parsers_run.is_empty());
    }

    #[test]
    fn should_process_records_through_pipeline() {
        let items = vec![
            Ok(ForensicData::new(
                "host1",
                RegistryArtifacts::ShellBags.into(),
                test_provenance_id(),
            )),
            Ok(ForensicData::new(
                "host1",
                RegistryArtifacts::ShellBags.into(),
                test_provenance_id(),
            )),
        ];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(
                mock_parser(items, RegistryArtifacts::ShellBags.into()).build(),
            ))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 2);
        assert_eq!(result.parsers_run.len(), 1);
        assert_eq!(result.parsers_run[0], "mock_parser");
    }

    /// Panics in the stage its `mode` names: `open`, the pull stream, or the push drive.
    struct PanickingParser {
        descriptor: crate::traits::forensic::ParserDescriptor,
        mode: &'static str,
    }

    impl PanickingParser {
        fn boxed(mode: &'static str) -> Arc<dyn crate::traits::forensic::ArtifactParserFactory> {
            Arc::new(Self {
                descriptor: crate::traits::forensic::ParserDescriptor::new(
                    format!("panics_in_{mode}"),
                    "Panicking parser",
                    "Panics, for the isolation test",
                    "0.0.1",
                ),
                mode,
            })
        }
    }

    impl crate::traits::forensic::ArtifactParserFactory for PanickingParser {
        fn descriptor(&self) -> &crate::traits::forensic::ParserDescriptor {
            &self.descriptor
        }
        fn open(&self, _ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
            let record = || {
                Ok(ForensicData::new(
                    "host1",
                    Artifact::UNKNOWN,
                    test_provenance_id(),
                ))
            };
            match self.mode {
                "open" => panic!("boom in open"),
                "pull" => {
                    let mut left = 2;
                    Ok(ParserRun::Pull(Box::new(std::iter::from_fn(move || {
                        left -= 1;
                        if left == 0 {
                            panic!("boom in the stream");
                        }
                        Some(record())
                    }))))
                }
                _ => Ok(ParserRun::Push(Box::new(move |out| {
                    out.emit(record());
                    panic!("boom in the drive")
                }))),
            }
        }
    }

    #[test]
    fn a_panicking_parser_fails_alone_and_the_run_goes_on() {
        let one_item = || {
            vec![Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            ))]
        };
        let mut pipeline = TriagePipeline::builder()
            .parser(PanickingParser::boxed("open"))
            .parser(PanickingParser::boxed("pull"))
            .parser(PanickingParser::boxed("push"))
            .parser(Arc::new(mock_parser(one_item(), Artifact::UNKNOWN).build()))
            .build()
            .unwrap();
        let result = pipeline.run(&test_sources()).unwrap();
        // The healthy parser still ran, and the records emitted before each panic were kept.
        assert!(
            result.parsers_run.iter().any(|p| p == "mock_parser"),
            "{:?}",
            result.parsers_run
        );
        assert_eq!(result.items_processed, 3);
        assert!(
            result.parsers_skipped.is_empty(),
            "{:?}",
            result.parsers_skipped
        );
        assert_eq!(result.parsers_failed, vec!["panics_in_open".to_string()]);
        // Every parser that ran or failed has its counts; the one that failed to start has its
        // error and no records.
        assert_eq!(result.parser_stats.len(), 4);
        assert_eq!(result.parser_stats["panics_in_open"].items_processed, 0);
        assert_eq!(result.parser_stats["panics_in_open"].errors_total, 1);
        assert_eq!(result.parser_stats["panics_in_pull"].items_processed, 1);
        assert_eq!(result.parser_stats["panics_in_pull"].errors_total, 1);
        assert_eq!(result.parser_stats["mock_parser"].items_processed, 1);
        assert_eq!(result.parser_stats["mock_parser"].errors_total, 0);
        let messages: Vec<String> = result.errors.iter().map(|e| e.to_string()).collect();
        for (parser, stage, message) in [
            ("panics_in_open", "starting", "boom in open"),
            (
                "panics_in_pull",
                "processing its records",
                "boom in the stream",
            ),
            (
                "panics_in_push",
                "processing its records",
                "boom in the drive",
            ),
        ] {
            let expected = format!("parser '{parser}' panicked while {stage}: {message}");
            assert!(
                messages.iter().any(|m| m.contains(&expected)),
                "{expected} not in {messages:?}"
            );
        }
    }

    #[test]
    fn parsers_registers_a_whole_batch_in_one_call() {
        let one_item = || {
            vec![Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            ))]
        };
        let batch: Vec<Arc<dyn crate::traits::forensic::ArtifactParserFactory>> = vec![
            Arc::new(mock_parser(one_item(), Artifact::UNKNOWN).build()),
            Arc::new(mock_parser(one_item(), Artifact::UNKNOWN).build()),
        ];
        let mut pipeline = TriagePipeline::builder().parsers(batch).build().unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 2);
        assert_eq!(result.parsers_run.len(), 2);
    }

    #[test]
    fn should_skip_unparseable_parser() {
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(unparseable_mock_parser().build()))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 0);
        assert_eq!(result.parsers_skipped.len(), 1);
        assert!(
            result.parser_stats.is_empty(),
            "a skipped parser did not run"
        );
    }

    #[test]
    fn a_parser_that_runs_and_emits_nothing_has_zero_counts() {
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(vec![], Artifact::UNKNOWN).build()))
            .build()
            .unwrap();
        let result = pipeline.run(&test_sources()).unwrap();
        assert_eq!(result.parsers_run, ["mock_parser"]);
        assert_eq!(result.parser_stats["mock_parser"], TaskStats::default());
    }

    #[test]
    fn should_enrich_data() {
        let items = vec![Ok(ForensicData::new(
            "host1",
            Artifact::UNKNOWN,
            test_provenance_id(),
        ))];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .enricher(Box::new(TagEnricher {
                tag_key: "enriched",
                tag_value: "yes",
            }))
            .sink(Box::new(FindingCollector::new()))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 1);
    }

    #[test]
    fn should_produce_findings_on_finalize() {
        let items = vec![Ok(ForensicData::new(
            "host1",
            Artifact::UNKNOWN,
            test_provenance_id(),
        ))];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .analyzer(Box::new(CountAnalyzer::new(5))) // threshold=5, only 1 record → finding
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 1);
        assert_eq!(result.findings_count, 1);
    }

    #[test]
    fn analyzers_are_finalized_once_after_every_parser() {
        let run = |threshold| {
            let one = || {
                vec![Ok(ForensicData::new(
                    "host1",
                    Artifact::UNKNOWN,
                    test_provenance_id(),
                ))]
            };
            let mut pipeline = TriagePipeline::builder()
                .parser(Arc::new(mock_parser(one(), Artifact::UNKNOWN).build()))
                .parser(Arc::new(mock_parser(one(), Artifact::UNKNOWN).build()))
                .analyzer(Box::new(CountAnalyzer::new(threshold)))
                .build()
                .unwrap();
            pipeline.run(&test_sources()).unwrap()
        };
        // Two records in total. Finalized per parser, a threshold of 2 would already fire after
        // the first parser (1 < 2), and a threshold of 3 would fire twice.
        let result = run(2);
        assert_eq!(result.items_processed, 2);
        assert_eq!(result.findings_count, 0);
        assert_eq!(run(3).findings_count, 1);
    }

    #[test]
    fn should_route_data_and_findings_to_sinks() {
        let items = vec![
            Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            )),
            Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            )),
        ];

        // FindingCollector is a stats-only sink — it counts findings by severity.
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .analyzer(Box::new(CountAnalyzer::new(10)))
            .sink(Box::new(FindingCollector::new()))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 2);
        assert_eq!(result.findings_count, 1); // finalize finding
    }

    #[test]
    fn should_continue_on_parser_item_error() {
        let items: Vec<ForensicResult<ForensicData>> = vec![
            Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            )),
            Err(ForensicError::missing_data(
                "test missing data",
                CompactString::const_new("pipeline test"),
            )),
            Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            )),
        ];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .on_parser_error(ErrorAction::Continue)
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 2); // 2 OK items
        assert_eq!(result.errors.len(), 1); // 1 error recorded
    }

    #[test]
    fn should_halt_on_parser_item_error() {
        let items: Vec<ForensicResult<ForensicData>> = vec![
            Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            )),
            Err(ForensicError::missing_data(
                "halt test",
                CompactString::const_new("pipeline test"),
            )),
            Ok(ForensicData::new(
                "host1",
                Artifact::UNKNOWN,
                test_provenance_id(),
            )),
        ];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .on_parser_error(ErrorAction::Halt)
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources);
        assert!(result.is_err());
    }

    #[test]
    fn should_use_timeline_sink() {
        let mut data1 = ForensicData::new("host1", Artifact::UNKNOWN, test_provenance_id());
        data1.add_field(
            "@timestamp",
            Field::Date(
                crate::utils::time::ForensicTimestamp::with_ymd_and_hms(2024, 6, 15, 10, 30, 0, 0)
                    .expect("valid date"),
            ),
        );
        let mut data2 = ForensicData::new("host1", Artifact::UNKNOWN, test_provenance_id());
        data2.add_field(
            "@timestamp",
            Field::Date(
                crate::utils::time::ForensicTimestamp::with_ymd_and_hms(2024, 6, 15, 8, 0, 0, 0)
                    .expect("valid date"),
            ),
        );

        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(
                mock_parser(vec![Ok(data1), Ok(data2)], Artifact::UNKNOWN).build(),
            ))
            .sink(Box::new(TimelineSink::new("@timestamp")))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 2);
    }

    #[test]
    fn should_scope_analyzer_to_artifact_type() {
        // Analyzer only interested in WinEvt artifacts
        struct WinEvtOnlyAnalyzer {
            seen: u64,
        }
        impl Analyzer for WinEvtOnlyAnalyzer {
            fn version(&self) -> &str {
                env!("CARGO_PKG_VERSION")
            }

            fn name(&self) -> &str {
                "winevt_only"
            }
            fn supported_artifacts(&self) -> Vec<Artifact> {
                vec![WindowsArtifacts::WinEvt(WindowsEvents::Security).into()]
            }
            fn analyze(
                &mut self,
                _data: &ForensicData,
                _context: &TriageContext,
                _out: &mut Vec<Finding>,
            ) -> ForensicResult<()> {
                self.seen += 1;
                Ok(())
            }
        }

        let items = vec![
            Ok(ForensicData::new(
                "h",
                RegistryArtifacts::ShellBags.into(),
                test_provenance_id(),
            )), // should NOT match
            Ok(ForensicData::new(
                "h",
                WindowsArtifacts::WinEvt(WindowsEvents::Security).into(),
                test_provenance_id(),
            )), // should match
        ];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .analyzer(Box::new(WinEvtOnlyAnalyzer { seen: 0 }))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();
        assert_eq!(result.items_processed, 2);
        // The analyzer only saw 1 record (the WinEvt one), but we can't inspect it directly.
        // At least verify no errors occurred.
        assert!(result.errors.is_empty());
    }

    #[test]
    fn parse_time_anomaly_reaches_report_with_no_analyzer_registered() {
        // Proves the value-carried diagnostics guarantee end-to-end: nobody
        // hand-writes a `Finding` here, yet a parse-time anomaly still shows
        // up in the report — via `set_parsed` folding it into the record and
        // the pipeline's per-parser `AnomalyTally` lowering it at exhaustion.
        use crate::provenance::{Anomalies, AnomalyFlags, Parsed};

        let mut data = ForensicData::new("host1", Artifact::UNKNOWN, test_provenance_id());
        let mut anomalies = Anomalies::empty();
        anomalies.add(AnomalyFlags::CHECKSUM_MISMATCH);
        let parsed = Parsed::with_anomalies(42u64, anomalies, test_provenance_id());
        data.set_parsed("checksum_field", parsed);

        let items = vec![Ok(data)];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .sink(Box::new(FindingCollector::new()))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();

        assert_eq!(result.items_processed, 1);
        assert_eq!(
            result.findings_count, 1,
            "the tallied anomaly should promote to exactly one finding"
        );
    }

    #[test]
    fn findings_pushed_before_a_hard_error_still_reach_the_sink() {
        // Proves the other half of the guarantee: an analyzer that pushes
        // findings and then bails out with `?` doesn't lose them — `out` is
        // an accumulator parameter, not a return value `?` can discard.
        struct PushThenFailAnalyzer;
        impl Analyzer for PushThenFailAnalyzer {
            fn version(&self) -> &str {
                env!("CARGO_PKG_VERSION")
            }

            fn name(&self) -> &str {
                "push_then_fail"
            }
            fn analyze(
                &mut self,
                _data: &ForensicData,
                _context: &TriageContext,
                out: &mut Vec<Finding>,
            ) -> ForensicResult<()> {
                out.push(Finding::new(
                    FindingSeverity::Low,
                    FindingCategory::Other("a".to_string()),
                    "a",
                ));
                out.push(Finding::new(
                    FindingSeverity::Low,
                    FindingCategory::Other("b".to_string()),
                    "b",
                ));
                Err(ForensicError::other(
                    "test",
                    "intentional failure after pushing findings".to_string(),
                ))
            }
        }

        let items = vec![Ok(ForensicData::new(
            "host1",
            Artifact::UNKNOWN,
            test_provenance_id(),
        ))];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .analyzer(Box::new(PushThenFailAnalyzer))
            .sink(Box::new(FindingCollector::new()))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();

        // 2 pushed findings + 1 ProcessingError finding for the analyzer's own failure.
        assert_eq!(result.findings_count, 3);
        assert_eq!(result.errors.len(), 1);
    }

    // --- Reference adopter: proves the real enforcement boundary works end-to-end ---
    //
    // Not a real artifact parser — just enough of one, implementing the real
    // `ArtifactParserFactory` trait and flowing through a real
    // `TriagePipeline`, to prove that a `ProvenanceId` minted at parse time
    // via `SourceHandle::mint` survives untouched through `Enricher` and
    // resolves correctly at `Analyzer` via the real `TriageContext`. Also
    // the showcase for `ParseContext::register_source`: unlike the old
    // `ArtifactParser`, this factory is never handed a `SourceHandle` at
    // construction — it registers its own `SourceKey` against whichever
    // store the pipeline that runs it actually owns, so there is no way to
    // mint against the wrong store.

    use crate::provenance::{Acquisition, Confidence, Recovery, SourceKey};

    struct ReferenceAdopterParser {
        descriptor: ParserDescriptor,
        remaining: u32,
    }

    impl ReferenceAdopterParser {
        fn new(remaining: u32) -> Self {
            Self {
                descriptor: ParserDescriptor::new(
                    "reference_adopter",
                    "reference_adopter",
                    "Proves the provenance enforcement boundary end-to-end",
                    "0.0.0",
                )
                .with_artifacts(vec![Artifact::UNKNOWN]),
                remaining,
            }
        }
    }

    impl ArtifactParserFactory for ReferenceAdopterParser {
        fn descriptor(&self) -> &ParserDescriptor {
            &self.descriptor
        }
        fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
            let source = ctx.register_source(SourceKey::Path("C:\\reference-adopter".to_string()));
            let remaining = self.remaining;
            Ok(ParserRun::pull((0..remaining).map(move |_| {
                let provenance = source.mint(Acquisition::ImageRead, Recovery::Allocated);
                Ok(ForensicData::new("host", Artifact::UNKNOWN, provenance))
            })))
        }
    }

    struct ConfidenceCheckingAnalyzer {
        checked: u64,
    }

    impl Analyzer for ConfidenceCheckingAnalyzer {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &str {
            "confidence_checking"
        }
        fn analyze(
            &mut self,
            data: &ForensicData,
            context: &TriageContext,
            _out: &mut Vec<Finding>,
        ) -> ForensicResult<()> {
            let confidence = data.confidence(&context.provenance_store());
            assert_eq!(
                confidence,
                Confidence::High,
                "an ImageRead+Allocated record with no anomalies must resolve to High confidence"
            );
            self.checked += 1;
            Ok(())
        }
    }

    #[test]
    fn should_flow_provenance_through_real_pipeline() {
        let mut pipeline = TriagePipeline::builder()
            .context(TriageContext::new("HOST", "TENANT"))
            .parser(Arc::new(ReferenceAdopterParser::new(5)))
            .analyzer(Box::new(ConfidenceCheckingAnalyzer { checked: 0 }))
            .build()
            .unwrap();
        let sources = test_sources();
        let result = pipeline.run(&sources).unwrap();

        assert_eq!(result.items_processed, 5);
        assert!(result.errors.is_empty());
    }

    // --- SourceView reaches analyzers ---

    struct NestedPathReadingAnalyzer {
        path: &'static str,
        expected: &'static [u8],
        reads: u64,
    }

    impl Analyzer for NestedPathReadingAnalyzer {
        fn version(&self) -> &str {
            env!("CARGO_PKG_VERSION")
        }

        fn name(&self) -> &str {
            "nested_path_reading"
        }
        fn analyze(
            &mut self,
            _data: &ForensicData,
            context: &TriageContext,
            _out: &mut Vec<Finding>,
        ) -> ForensicResult<()> {
            let vfs = context
                .sources()
                .vfs()
                .expect("pipeline run must install a SourceView with the configured vfs");
            let bytes = vfs.read_all(crate::core::path::FPath::new(self.path))?;
            assert_eq!(
                bytes, self.expected,
                "analyzer must read the exact bytes the parser saw"
            );
            self.reads += 1;
            Ok(())
        }
    }

    #[test]
    fn analyzer_reads_a_nested_path_through_the_context() {
        let vfs = Arc::new(InMemoryVirtualFileSystem::new().with_file(
            "report.doc/Macros/VBA/Module1",
            b"Sub Foo()\nEnd Sub\n".to_vec(),
        ));
        let sources = TriageSources::new(vfs, std::sync::Arc::new(TestingRegistry::new()));

        let items = vec![Ok(ForensicData::new(
            "host1",
            Artifact::UNKNOWN,
            test_provenance_id(),
        ))];
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(mock_parser(items, Artifact::UNKNOWN).build()))
            .analyzer(Box::new(NestedPathReadingAnalyzer {
                path: "report.doc/Macros/VBA/Module1",
                expected: b"Sub Foo()\nEnd Sub\n",
                reads: 0,
            }))
            .build()
            .unwrap();
        let result = pipeline.run(&sources).unwrap();

        assert_eq!(result.items_processed, 1);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn source_view_is_empty_before_a_pipeline_run_installs_it() {
        let ctx = TriageContext::new("HOST", "TENANT");
        assert!(ctx.sources().vfs().is_none());
        assert!(ctx.sources().registry().is_none());
    }

    #[test]
    fn analyzers_hear_when_each_parser_is_done_in_run_order() {
        use std::sync::{Arc as StdArc, Mutex};
        struct Recorder(StdArc<Mutex<Vec<String>>>);
        impl Analyzer for Recorder {
            fn name(&self) -> &str {
                "recorder"
            }
            fn version(&self) -> &str {
                env!("CARGO_PKG_VERSION")
            }
            fn analyze(
                &mut self,
                data: &ForensicData,
                _context: &TriageContext,
                _out: &mut Vec<Finding>,
            ) -> ForensicResult<()> {
                let tag = data.field_as_str("tag").unwrap_or("?").to_string();
                self.0.lock().unwrap().push(format!("record {tag}"));
                Ok(())
            }
            fn parser_finished(
                &mut self,
                parser: &ParserDescriptor,
                _context: &TriageContext,
                _out: &mut Vec<Finding>,
            ) -> ForensicResult<()> {
                self.0.lock().unwrap().push(format!("done {}", parser.id));
                Ok(())
            }
        }
        let record = |tag: &'static str| {
            let mut d = ForensicData::new(
                "H",
                Artifact::from(WindowsEvents::Security),
                test_provenance_id(),
            );
            d.add_field("tag", Field::Text(Text::Borrowed(tag)));
            Ok(d)
        };
        let seen = StdArc::new(Mutex::new(Vec::new()));
        let mut pipeline = TriagePipeline::builder()
            .parser(Arc::new(
                TestParserFactoryBuilder::new("first")
                    .version("1")
                    .with_results(vec![record("a1"), record("a2")])
                    .build(),
            ))
            .parser(Arc::new(
                TestParserFactoryBuilder::new("second")
                    .version("1")
                    .with_results(vec![record("b1")])
                    .build(),
            ))
            .analyzer(Box::new(Recorder(StdArc::clone(&seen))))
            .build()
            .unwrap();
        pipeline.run(&TriageSources::builder().build()).unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [
                "record a1",
                "record a2",
                "done first",
                "record b1",
                "done second"
            ]
        );
    }

    #[test]
    fn components_lists_every_registered_component_with_its_version() {
        use crate::component::{ComponentKind, ComponentRef};
        let pipeline = TriagePipeline::builder()
            .parser(Arc::new(
                mock_parser(Vec::new(), Artifact::from(WindowsEvents::Security)).build(),
            ))
            .enricher(Box::new(TagEnricher {
                tag_key: "k",
                tag_value: "v",
            }))
            .analyzer(Box::new(CountAnalyzer::new(1)))
            .sink(Box::new(FindingCollector::new()))
            .build()
            .unwrap();
        let version = env!("CARGO_PKG_VERSION");
        let expected: std::collections::BTreeSet<ComponentRef> = [
            ComponentRef::new(ComponentKind::Parser, "mock_parser", "0.0.1"),
            ComponentRef::new(ComponentKind::Enricher, "tag_enricher", version),
            ComponentRef::new(ComponentKind::Analyzer, "count_analyzer", version),
            ComponentRef::new(ComponentKind::Sink, "finding_collector", version),
        ]
        .into_iter()
        .collect();
        assert_eq!(pipeline.components(), expected);
    }
}
