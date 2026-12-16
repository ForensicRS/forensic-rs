# Architecture Decision Records

Short records of decisions that shape forensic-rs, why they were taken, and
what they cost. Each record uses the same headings: Context, Decision,
Consequences, and a Status line.

To add a record:
- copy the format of an existing one;
- number it sequentially;
- write it in the same commit as the change it decides, and reference it from
  the commit footer (`Refs: ADR-NNNN`).

Don't rewrite an accepted ADR to change the decision. Supersede it with a new
one and set the old one's status to `superseded by ADR-NNNN`. A `proposed`
record may still change; it becomes `accepted` in the commit that implements
it.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-ai-proposes-engine-executes.md) | The AI proposes plans, a deterministic engine executes them | accepted |
| [0002](0002-contracts-in-core-engine-outside.md) | Contracts in forensic-rs, engine and crypto outside it | accepted |
| [0003](0003-one-schema-model.md) | One parameter schema model: `ValueSchema` | accepted |
| [0004](0004-versioned-component-identity.md) | Every component that shapes output has a versioned identity | accepted |
| [0005](0005-determinism-contract.md) | Determinism contract: output is a function of the evidence | accepted |
| [0006](0006-plan-and-lock.md) | Plans with selectors, resolved into a lock | accepted |
| [0007](0007-sealing.md) | Sealing plans and results outside core | accepted |
| [0008](0008-bounded-memory.md) | Resident memory does not scale with the evidence | accepted |
| [0009](0009-approval.md) | Approving a lock before it runs | accepted |
| [0010](0010-mcp-forensic-mode.md) | MCP forensic mode | accepted |
| [0011](0011-plan-v2-questions.md) | Plan v2: the plan carries the question, and the seal covers the analysis | proposed |
