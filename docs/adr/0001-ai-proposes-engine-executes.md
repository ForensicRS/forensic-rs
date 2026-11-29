# ADR-0001: The AI proposes plans, a deterministic engine executes them

- **Status:** accepted
- **Date:** 2026-11-28
- **Forensic mode built:** ADR-0010

## Context
forensic-rs already exposes its tools to an AI through the protocol-neutral
capability layer (`capabilities::CapabilityRegistry`, used by the MCP bridge
and by frnsc-memory's `fm-mcp`). Letting a model read evidence and correlate
it directly does not scale across many cases, its cost grows with the
evidence, and two runs give different findings. Forensic practice requires
that an analysis can be repeated and checked by someone who does not trust the
analyst, let alone a model.

## Decision
- **The core never depends on an AI.** No crate in the ecosystem needs a model
  to parse, analyze or verify. A model is one possible author of a plan, the
  same as an examiner writing one by hand.
- **Plans are data.** An investigation step is a declarative plan (which
  components, which versions, which parameters, which evidence) that a
  deterministic Rust engine executes. The model reads result summaries and
  proposes the next plan; an investigation is a chain of plans.
- **Two modes on the AI surface.**
  - *Exploratory*: direct tool calls through `ScopedCapabilityRegistry`, as
    today, with every result marked non-reproducible.
  - *Forensic*: the model only proposes plans. Results come from executing a
    sealed plan (ADR-0006, ADR-0007).
- **Verification needs no AI.** Re-running a plan against the same evidence
  with the same component versions must reproduce the results byte for byte
  (ADR-0005), and that check is a plain CLI command.

## Consequences
- Every component that can change output needs a stable, versioned identity
  (ADR-0004) and must be deterministic (ADR-0005).
- Tool parameters need one machine-readable schema that both the MCP surface
  and the plan validator use (ADR-0003).
- Exploratory MCP use stays available and unchanged, but cannot back a report.
- Prior art: Exterro ARMOUR for FTK also has the model plan and the engine
  execute, but it is closed and does not sign or lock its plans.
  Velociraptor's VQL artifacts are declarative and versioned, but not locked
  or sealed.
