//! The identity of an analysis run: host, tenant and artifact metadata.
//!
//! This is plain data carried by
//! [`TriageContext`](crate::pipeline::context::TriageContext) and seen by
//! parsers through [`ParseContext`](crate::pipeline::context::ParseContext).
//! There is no thread-local or global copy: code that needs the host reads it
//! from the context it was handed (or from the record's `host` field), so a
//! worker thread can never silently see an empty one.

use std::collections::BTreeMap;

use crate::artifact::Artifact;
use crate::field::Text;

#[derive(Default, Debug, Clone)]
pub struct ForensicContext {
    pub host: String,
    pub artifact: Artifact,
    pub tenant: String,
    /// Extensible key-value metadata for custom analysis context.
    pub metadata: BTreeMap<Text, Text>,
}
