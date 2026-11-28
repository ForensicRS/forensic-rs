//! Versioned identity of the components that shape a run's output.
//!
//! A parser decides which records exist, a format factory decides how
//! evidence is mounted, an enricher rewrites records, an analyzer creates
//! findings and a sink decides the bytes on disk. To reproduce a result, an
//! examiner has to know exactly which of them took part, and at which
//! version. A [`ComponentRef`] names one; an engine records the sorted set of
//! them in its run manifest (see `docs/adr/0004-versioned-component-identity.md`).
//!
//! Every component trait has a required `version()` with no default
//! ([`crate::pipeline::traits::Analyzer::version`],
//! [`crate::pipeline::traits::Enricher::version`],
//! [`crate::pipeline::traits::TriageSink::version`],
//! [`crate::traits::format::FormatFactory::version`]), and
//! [`crate::traits::forensic::ParserDescriptor::version`] and
//! [`crate::capabilities::ToolDescriptor::version`] are required fields. An
//! implementation normally returns the version of the crate that defines it:
//!
//! ```
//! # use forensic_rs::prelude::*;
//! # use forensic_rs::pipeline::{context::TriageContext, finding::Finding};
//! struct GapDetector;
//!
//! impl Analyzer for GapDetector {
//!     fn name(&self) -> &str {
//!         "gap_detector"
//!     }
//!     fn version(&self) -> &str {
//!         env!("CARGO_PKG_VERSION")
//!     }
//!     fn analyze(
//!         &mut self,
//!         _data: &ForensicData,
//!         _context: &TriageContext,
//!         _out: &mut Vec<Finding>,
//!     ) -> ForensicResult<()> {
//!         Ok(())
//!     }
//! }
//! ```

use std::fmt;

use crate::field::Text;

/// What role a component plays in a run.
///
/// The order of the variants is the order a sorted set of [`ComponentRef`]s
/// lists them in.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ComponentKind {
    /// An [`crate::traits::forensic::ArtifactParserFactory`].
    Parser,
    /// A [`crate::traits::format::FormatFactory`].
    Format,
    /// A [`crate::pipeline::traits::Enricher`].
    Enricher,
    /// A [`crate::pipeline::traits::Analyzer`].
    Analyzer,
    /// A [`crate::pipeline::traits::TriageSink`].
    Sink,
    /// A [`crate::capabilities::ForensicTool`].
    Tool,
}

impl ComponentKind {
    /// The lowercase name the serialized form uses.
    pub fn as_str(self) -> &'static str {
        match self {
            ComponentKind::Parser => "parser",
            ComponentKind::Format => "format",
            ComponentKind::Enricher => "enricher",
            ComponentKind::Analyzer => "analyzer",
            ComponentKind::Sink => "sink",
            ComponentKind::Tool => "tool",
        }
    }
}

impl fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One component that took part in a run: its role, its stable id and its
/// version.
///
/// Totally ordered (kind, then id, then version), so a `BTreeSet` of them
/// serializes the same way on every run.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComponentRef {
    pub kind: ComponentKind,
    /// The registration id: [`crate::traits::forensic::ParserDescriptor::id`],
    /// [`crate::capabilities::ToolDescriptor::id`], or the component's
    /// `name()`.
    pub id: Text,
    pub version: Text,
}

impl ComponentRef {
    pub fn new(kind: ComponentKind, id: impl Into<Text>, version: impl Into<Text>) -> Self {
        Self {
            kind,
            id: id.into(),
            version: version.into(),
        }
    }
}

impl ComponentRef {
    /// A parser, by its [`ParserDescriptor`](crate::traits::forensic::ParserDescriptor) id
    /// and version.
    pub fn of_parser(parser: &dyn crate::traits::forensic::ArtifactParserFactory) -> Self {
        let descriptor = parser.descriptor();
        Self::new(
            ComponentKind::Parser,
            descriptor.id.clone(),
            descriptor.version.clone(),
        )
    }

    /// A format factory, by its `name()` and `version()`.
    pub fn of_format(factory: &dyn crate::traits::format::FormatFactory) -> Self {
        Self::new(
            ComponentKind::Format,
            factory.name(),
            factory.version().to_string(),
        )
    }

    /// An enricher, by its `name()` and `version()`.
    pub fn of_enricher(enricher: &dyn crate::pipeline::traits::Enricher) -> Self {
        Self::new(
            ComponentKind::Enricher,
            enricher.name().to_string(),
            enricher.version().to_string(),
        )
    }

    /// An analyzer, by its `name()` and `version()`.
    pub fn of_analyzer(analyzer: &dyn crate::pipeline::traits::Analyzer) -> Self {
        Self::new(
            ComponentKind::Analyzer,
            analyzer.name().to_string(),
            analyzer.version().to_string(),
        )
    }

    /// A sink, by its `name()` and `version()`.
    pub fn of_sink(sink: &dyn crate::pipeline::traits::TriageSink) -> Self {
        Self::new(
            ComponentKind::Sink,
            sink.name().to_string(),
            sink.version().to_string(),
        )
    }

    /// A tool, by its [`ToolDescriptor`](crate::capabilities::ToolDescriptor) id and version.
    pub fn of_tool(descriptor: &crate::capabilities::ToolDescriptor) -> Self {
        Self::new(
            ComponentKind::Tool,
            descriptor.id.clone(),
            descriptor.version.clone(),
        )
    }
}

impl fmt::Display for ComponentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}@{}", self.kind, self.id, self.version)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn sorts_by_kind_then_id_then_version() {
        let set: BTreeSet<ComponentRef> = [
            ComponentRef::new(ComponentKind::Sink, "jsonl", "1.0.0"),
            ComponentRef::new(ComponentKind::Parser, "windows.evtx", "0.1.0"),
            ComponentRef::new(ComponentKind::Parser, "windows.amcache", "0.14.0"),
            ComponentRef::new(ComponentKind::Format, "ntfs", "0.1.0"),
        ]
        .into_iter()
        .collect();
        let listed: Vec<String> = set.iter().map(ToString::to_string).collect();
        assert_eq!(
            listed,
            [
                "parser:windows.amcache@0.14.0",
                "parser:windows.evtx@0.1.0",
                "format:ntfs@0.1.0",
                "sink:jsonl@1.0.0",
            ]
        );
    }

    #[cfg(feature = "serde")]
    #[test]
    fn serializes_as_a_flat_object() {
        let component = ComponentRef::new(ComponentKind::Analyzer, "gaps", "0.14.0");
        let json = serde_json::to_string(&component).unwrap();
        assert_eq!(
            json,
            r#"{"kind":"analyzer","id":"gaps","version":"0.14.0"}"#
        );
        let back: ComponentRef = serde_json::from_str(&json).unwrap();
        assert_eq!(back, component);
    }
}
