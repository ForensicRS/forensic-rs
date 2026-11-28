# ADR-0004: Every component that shapes output has a versioned identity

- **Status:** accepted
- **Date:** 2026-11-28

## Context
To reproduce a result, an examiner must know exactly which code produced it.
Today only `ParserDescriptor` has a `version`. The rest identify themselves
with a bare `name()` or an `id`, and nothing records which of them took part
in a run:
- `ToolDescriptor`;
- `Analyzer`, `Enricher`, `TriageSink`;
- `FormatFactory`.

A format factory decides how evidence is mounted, an enricher rewrites
records, an analyzer creates findings, and a sink decides the bytes on disk.
All of them change output.

## Decision
- Add `component::{ComponentKind, ComponentRef}`. A `ComponentRef` is
  `(kind, id, version)`, totally ordered, and serializable.
  - `kind` is one of Parser, Format, Analyzer, Enricher, Sink, Tool.
  - `id` is the existing `ParserDescriptor::id`, `ToolDescriptor::id` or
    `name()`.
- `version` is a required method with **no default** on `Analyzer`,
  `Enricher`, `TriageSink` and `FormatFactory`. It is also a required field of
  `ToolDescriptor`. A default would have to invent a version, which is exactly
  what this record forbids. Implementations normally return
  `env!("CARGO_PKG_VERSION")` of the crate that defines them.
- `TriagePipeline::components()` and `ParallelPipeline::components()` return
  the sorted set of every registered parser, analyzer, enricher and sink.
  `MountResolver::components()` returns the format factories. An engine
  records both in its run manifest.

## Consequences
- A breaking change to five traits. It is allowed because 0.14.0 is
  unreleased, and listed in AGENTS.md "v0.14.0 Breaking Changes". Every
  `frnsc-*` crate implementing one of these traits adds a one-line method.
- A crate version is coarse: two builds of the same version from different
  commits are indistinguishable. Plans that need more pin the dependency
  lockfile hash alongside (ADR-0006).
- Analyzers do not yet declare which parsers they consume. The intersection of
  artifacts that `AnalysisModule` computes is recorded through the component
  set, not as an explicit edge.
