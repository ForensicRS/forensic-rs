# ADR-0011: Plan v2: the plan carries the question, and the seal covers the analysis

- **Status:** proposed
- **Date:** 2026-12-16, revised 2026-12-16 after review
- **Amends (if accepted):** ADR-0002 (the plan model lives in frnsc-plan, not forensic-rs),
  ADR-0006 (plan and lock gain fields; `plan_version` 2), ADR-0007 (what a seal covers; no format
  change), ADR-0009 (what the approver is shown)

## Context
A v1 plan has three fields: `plan_version`, `tasks`, `analyzers`. Parsers are meant to be
complete, so every sensible plan converges to "run everything" and carries nothing about the case.
What differs between cases is the question: the time window, the hosts in scope, the indicators,
the hypotheses, and the follow-up to an earlier finding. That work happens after parsing and
outside the seal: the model reads outputs over MCP (ADR-0010) and concludes. The seal proves
extraction, not investigation. ADR-0001 says correlation is deterministic engine code, but the only
such code is one compiled analyzer (`execution_correlator`, ADR-0008).

Facts found while designing this (checked in the code on 2026-12-16):
- **One host per lock.** `Lock.host` and `RunOptions.host` are one string stamped on every record
  of every source. A lock with two machines labels both the same.
- **Analyzers see one source.** Each source runs its own pipeline and provenance store, and an
  analyzer only sees records of its own task (`run.rs`). Nothing can join two sources.
- **A timeline line is JSON:** `{"record": {fields}, "provenance": n, "confidence": ..}`. The
  manifest hashes the file. That serialized form is the one thing the engine, the model (MCP
  `records`) and a verifier all hold.
- **No parser emits a file hash.** `file.hash.*` does not exist in the dictionary. The only hash in
  any record is Amcache's `amcache.application_file.hash`, the raw `FileId` value as stored. On
  Windows 10 that is believed to be a SHA-1 with a four-zero prefix; the slice must confirm it on a
  synthetic hive before an IOC kind is built on it.
- **`ValueSchema` cannot recurse** (no `$ref`), so a nested rule tree cannot be in the plan's
  JSON Schema.
- **`entity`, `fact_store`, `investigation` have no consumer** (two sibling crates only mention
  `FactStore::observe` in comments).
- **fm-query** (frnsc-memory) has a lexer, parser and AST that depend on nothing, and an evaluator
  welded to `fm_model::Value`. Its semantics are worth keeping; the crate is not reusable.

## Decision

### 1. A plan v2 holds the question as data
```json
{ "plan_version": 2,
  "scope":    { "time":  {"from":"2026-03-01T00:00:00Z","to":"2026-03-04T00:00:00Z"},
                "hosts": ["WS01","SRV02"] },
  "tasks":    [ ... as in v1 ... ],
  "iocs":     [ { "name":"c2", "kind":"ip", "values":["203.0.113.7","198.51.100.9"] } ],
  "analyzers":[ "execution_correlator" ],
  "analyses": [ { "id":"a1", "kind":"select", "artifacts":["windows.evtx"],
                  "where":[[ {"field":"destination.ip","op":"in_set","set":"c2"} ]] } ] }
```
Every field is required (empty allowed), so the plan's file and its parsed form have one canonical
digest. The values above are illustrative: a plan is checked against the fields parsers really
emit (§3).

| Field | Why it is in the plan |
|---|---|
| `scope.time` | The days the examiner authorizes analyses to report on. |
| `scope.hosts` | Authorization: a source whose host is not listed is refused at lock time. |
| `iocs` | The indicators are the question. Fixed in the plan so approval shows them. |
| `analyses` | The hypotheses and cross-artifact questions, as data the engine runs. |

Not in the plan: evidence, paths, the time of the run, the examiner, the model.

**What an IOC can match in the slice.** Only fields parsers already emit: names and paths
(`file.path`, `process.name`, `process.executable`, registry paths), IPs and domains
(`source.ip`, `destination.ip`, `dns.question.name`, `url.domain`), command lines
(`process.command_line`, with `glob`), and the Amcache hash. IOC kinds: `ip`, `domain`, `name`,
`path`, `amcache_id`. A set's kind fixes the normalizer applied to both sides (lowercase, path
separators, the Amcache prefix). **An IOC set does not find a file by its content hash anywhere on
the disk.** That is a different job (next paragraph) and the plan and the approval screen say so.

**A file-hash sweep is its own task type, not in the slice.** It hashes files, so its cost grows
with the bytes it reads, not with the records. It has to name its inputs in the lock (each file's
size and sha256, as the parsers' inputs are named) and be bounded (a file selection and a byte
budget the approver sees). It emits records with `file.hash.sha256`, which a later IOC kind
`sha256` matches. It is added as a plan version when built (§9).

**`scope.users` is not in v2.** A user filter would narrow only the files tied to a SID
(`NTUSER.DAT`, `UsrClass.dat`, per-user browser files). The event logs, Amcache, SRUM, the `$MFT`
and the system hives hold every user, so a screen saying `users: jdoe` would be read as "only
jdoe's data" and be false. When it is built (after the slice; Windows-only, and not needed for a
Linux demo) the approval screen must show: *"users narrows N per-user files; M system-wide files
(event logs, Amcache, SRUM, $MFT, system hives) are kept and contain every user"*, with both
counts from the lock. Until then there is no field to misread.

**Scope semantics.**
- **Hosts** are checked at lock time against each source's declared host (`--host label=NAME`,
  replacing the single `--host`; the single form stays as the default for one source). A source
  outside scope fails the lock; it is never silently dropped.
- **Time is not a read restriction and does not remove records.** The timeline keeps every record
  the parsers produced. The window applies to what an analysis **reports** and what the MCP
  surface serves the model (the `records` tool intersects any query with the window). A record is
  reportable when its `@timestamp` is inside it; a record with no timestamp (configuration state)
  is reportable and counted as undated. Rationale: joins and anti-joins must see the other side
  whole. With emission filtered, an Amcache entry would be reported "absent from the $MFT" because
  the MFT records dated before the window were never emitted. Every analysis kind therefore reads
  its *right* side (`join`, `anti_join`) unwindowed; only the *left* side, and `select`, are
  windowed. A join's `within_seconds` is measured on unwindowed records, so a hit just outside the
  window still counts as a match.

### 2. What the lock fixes
- **Scope:** the hosts per source (lock v2), and the window.
- **IOC sets:** each set's canonical digest and size.
- **Analyses:** each analysis's digest in normal form, each analyzer's component version, and the
  **limits** the run applies (§3).
- `lock_version` 2 adds a host per source. A v1 lock keeps its meaning.

### 3. Rules: JSON data, total by construction
- **The canonical form is JSON, not text.** It is what the plan holds, digests, seals and the
  schema describes. A text syntax may come later as an authoring tool that emits this JSON; it is
  not in the trust path.
- **Semantics are defined on the timeline's JSON,** the bytes the manifest hashes, not on Rust
  types. A third party can reimplement the evaluator from this ADR and the file.
- **A predicate is a disjunction of conjunctions** (`where: [[clause,...],...]`: any group whose
  clauses all hold). A clause is `{field, op, value | set, not?}`. Ops: `eq ne lt le gt ge in
  in_set glob exists`. No nested expression, so no recursion and no `$ref`.
- **The missing-field rule.** A field is *present* when the record has it and it is not JSON
  null. `exists` (and `not exists`) is the only op defined on an absent field. Every other op on an
  absent field, or on a value of the wrong type for the op, is false **whatever its `not`**, and
  counted in the analysis summary as excluded (absent or mistyped). So `not eq` does not match an
  absent field, and "field absent" is written `{"op":"exists","not":true}`.
- **Kinds:** `select`; `join` and `anti_join` (after the slice, §9) over keys passed through a
  closed list of normalizers (`lower`, `windows_path`, `basename`, `sid`, `ip`, `amcache_id`). A
  normalizer is engine code: adding one is a versioned engine change, not plan data.
- **Always terminates, bounded memory (ADR-0008).** No loops, recursion, user functions, regexes or
  arithmetic. Each analysis is two streaming passes over the timeline files: build the small side,
  then stream the other. Globs use a linear matcher with a pattern-length cap.
- **Limits are bytes, not rows,** and are recorded in the lock: `max_plan_bytes` (4 MiB),
  `max_set_values` (10,000) and `max_value_bytes` (512) per IOC value, `max_key_bytes` (256) for a
  join key, `max_line_bytes` (1 MiB) for a timeline line read, `max_build_bytes` (256 MiB, counting
  keys plus the cited-record references held) for a build side, `max_findings` per analysis,
  `max_matches_per_key` for a join's fan-out, and clause, group and analysis counts. The numbers
  are proposals to be measured in the slice. A key, line or value over its cap is skipped and
  counted; **any skip, and any exceeded budget, marks the analysis `incomplete`** in the summary
  and in a finding. An analysis never truncates and presents the rest as the answer (the lesson of
  `mft_too_early`).
- **Trade-off, accepted:** no thresholds, sequences or aggregation ("5 failed logons then a
  success"). Those stay compiled analyzers until there is a reason for a second rule kind.

### 4. Where analyses run: a case stage over the timelines
Analyses are not `Analyzer`s in the per-source pipelines. They run after every source is parsed,
in lock order, reading each source's `timeline.jsonl`. That gives the join across sources, two
passes with no producer ordering, and the same bytes the model and a verifier hold. Output:
`analysis/<id>/findings.jsonl` and `analysis/summary.json` (per analysis: lines read, matches,
excluded as absent or mistyped, skipped, incomplete), both listed in the manifest. These findings
are their own record type (§5), written by the case stage; the pipeline's `Finding` is unchanged.
Compiled analyzers stay as they are.

### 5. Cross-source correlation
- **A case-stage finding** is `{analysis, severity, title, evidence: [{source, line, provenance}],
  matched: {clause | key}, incomplete}`. `line` is the 1-based line of that source's timeline
  and `provenance` the sidecar index on it. It holds no copy of the record.
- **Entity resolution is declared, never guessed** (after the slice): names normalize through the
  closed list; equivalences the engine cannot derive are a plan field (`scope.aliases`) the
  approver sees as "treat these as one". Equivalences derived from evidence are resolved into the
  lock with their source. Disagreement is reported, not resolved.
- **Entity keys are canonical strings** (kind plus normalized parts), not 64-bit hashes.
- **Time (after the slice):** records are UTC instants already. A source's zone (local-time
  artifacts) and a host's clock skew are declared per source in the plan and shown at approval.
  Skew applies only inside a join's `within_seconds` test and the finding says so; records are
  never rewritten.
- **Checking a finding without the evidence (after the slice).** A verifier holding the sealed
  outputs opens each cited line and evaluates the analysis's predicate on it. This needs the
  **predicate evaluator**, which lives in frnsc-plan (§9): it depends on JSON only, so the
  standalone verifier uses it without the engine or any parser. It does not check absence
  (`anti_join`), which needs a re-run.

### 6. The approval screen
`plan approve` renders from the parsed structure, never from text the proposer wrote:
```
SCOPE      reports on  2026-03-01 00:00Z .. 2026-03-04 00:00Z
                       (the timeline keeps every record; undated records are reportable)
           hosts       WS01, SRV02   (lock refuses any other source)
INDICATORS c2   ip   2 values  203.0.113.7 198.51.100.9      sha256:...
           these match fields parsers emit; none finds a file by content hash
ANALYSES   a1  select  windows.evtx, any source:
                       report every record whose destination.ip is in "c2"
                       absent or mistyped fields never match
LIMITS     build 256 MiB, key 256 B, line 1 MiB; an analysis over a limit is marked incomplete
CHANGES    vs the plan this follows (after: sha256:...): +1 host, window widened by 2 days
```
Strings from the plan or from evidence are escaped and length-capped (control characters, bidi
marks): a set value copied from a hostile record must not rewrite the screen. When
`scope.users` exists, the screen carries the warning in §1.

### 7. Follow-ups through `after` (after the slice)
`after` stays in the approval and the seal. A plan's literals may carry an **origin**: `literal`,
or `finding` naming a seal digest, a finding id and a field. At lock time the engine opens that
earlier run, checks the finding and that the value equals the plan's, and records the result in the
lock. The approver sees "3 values from finding f-12 of seal X, 1 supplied by the proposer". A model
can still write any value; origin makes it visible, and approval stays the control.

### 8. What the seal covers afterwards, and what it does not
Covered, with **no change to the seal statement** (`seal_version` stays 2): the plan digest
includes scope, indicators and analyses; the lock digest their resolution and limits; the manifest
the `analysis/*` outputs. A re-run (`REPRODUCED`) re-executes the case stage.

Not covered:
- the model's narrative about the findings;
- that the question was right or complete. "No hits" means no record matched among what these
  parsers extracted, and the run's parser coverage limits that sentence;
- that a declared host, alias, zone or skew is true: the approver accepted it;
- that records outside the window would not have mattered: they are in the run directory, but the
  analyses did not report them and the MCP surface did not serve them;
- when it happened, who the human was, the declared model and prompt (ADR-0007).

### 9. Where it lives, and compatibility
- **The plan model moves into frnsc-plan now, not forensic-rs.** Reasons: the standalone verifier
  must read plans and use the evaluator without the engine; frnsc-pipeline already depends on
  frnsc-plan; frnsc-plan already owns canonical JSON and the digest; the types are pure data plus
  serde, and forensic-rs stays dependency-light (ADR-0002). Building them in frnsc-pipeline first
  would mean moving them under a schema we want frozen. This amends ADR-0002 and ADR-0006, which
  said "forensic-rs once stable". frnsc-plan gains `plan::{v1, v2}` (data, strict parse, digest,
  bounds), `rules` (AST, JSON evaluator, normalizers) and `analysis` (the case stage over
  timelines). frnsc-pipeline keeps what needs the catalog: `init`, `validate`, the `ValueSchema`
  schema, locking and the wiring. Nothing in frnsc-plan depends on forensic-rs.
- **A version bump.** The reader dispatches on `plan_version`: 1 and 2 are separate types. A v1
  plan parses, digests (the same canonical JSON), locks and runs as today. v2 fields in a v1 plan
  are refused (`deny_unknown_fields`).
- **v1 seals, locks and manifests keep verifying** (integrity needs no engine). They keep failing to
  *re-run* on another build, as after any engine change (ADR-0006). A committed synthetic v1 plan,
  lock, manifest and seal must verify in CI.
- **`plan upgrade`** writes a v2 plan from a v1 plan with empty scope, IOCs and analyses: a new
  plan, a new digest, locked and sealed anew.
- **Later additions bump the version.** `scope.users`, the sweep task, `analyzer` parameters and
  `scope.aliases` add required fields, so each is `plan_version` 3 or later, with `plan upgrade`
  carrying the previous one. That is cheap while no sealed v2 artifact exists outside this
  workspace. After 1.0 a new field is optional and omitted when empty, and a file that spells an
  empty one is refused, so the file and its parsed form keep one digest.
- **What breaks:** `--host` becomes per source; a lock v2 reader in `verify`; the plan types'
  path (`frnsc_pipeline::plan::model` re-exports them for one release). Nothing is published, so
  no published API breaks.
- **The schema frozen for 1.0** is `schema/plan-v2.schema.json` in frnsc-plan, with v1's beside it.
  frnsc-pipeline's test generates the schema from `ValueSchema` and compares it with the committed
  file. Op, kind and normalizer names are enums in it: adding one is additive; changing one bumps
  the version.

## What to do with the unused modules
- **`entity`: keep the vocabulary, change the identity.** `EntityId` is a 64-bit FNV hash, not a
  security hash: two attacker-chosen names can collide and merge two entities in a sealed join.
  Entities become a kind plus a canonical string. The constructors' choices stay.
- **`fact_store`: not the base.** It keeps every distinct fact in memory (ADR-0008) and answers
  "do sources agree about a fact", not "which records match". Its principle is kept for divergence
  findings later. It stays unexported.
- **`investigation`: not the start of this.** Its `opened_at` and examiner conflict with a seal
  that carries no time and names its signer by key. Remove before 1.0 unless a consumer appears
  (review P2).

## Alternatives rejected
- **A general query language** (SQL, Datalog, VQL, Sigma conditions, Lua, WASM): not total, or too
  big to review. Sigma may be *translated* into this JSON at authoring time.
- **A text rule language as the canonical form:** two forms of one rule, a parser in the trust path,
  and a recursive schema `ValueSchema` cannot express.
- **A nested `and/or/not` tree:** the same schema problem; an approver reads a list more easily.
- **fm-query as a dependency:** welded to the memory model, in a repo this work does not change.
  Its semantics are ported.
- **Analyses as in-pipeline `Analyzer`s:** they cannot see two sources.
- **`FactStore` as the join engine:** memory grows with distinct entities and facts.
- **A separate question file next to the plan:** two things to approve, digest and chain.
- **Model-run correlation in exploratory mode, logged:** not reproducible (ADR-0001).
- **New fields in v1:** changes what sealed v1 digests mean and leaves no honest answer to "which
  engine reads this plan".
- **Reserved placeholder fields** (`users`, `sweeps`) in v2: a field that must be empty is a
  promise the format cannot yet keep; a version bump before 1.0 costs less.
- **Filtering records by time at emission:** false "absent" findings for every anti-join (above).
- **Adding the analyses to the seal statement:** they are reachable through three digests already.

## Staging
- **Slice (by mid-February 2027):** frnsc-plan gains the plan model (v1 moved, v2 added), strict
  bounded parsing, schema, fuzz targets; `plan upgrade`; lock v2 with a host per source;
  `scope.hosts` and `scope.time`; IOC sets; the rule evaluator and `select` with `in_set` over
  several sources in the case stage; case-stage findings with cited lines; the approval screen;
  MCP `records` clamped to the window and the `findings` tool reading analysis findings.
- **Next (post-slice, in this order):** the cited-record check in `verify` (small, the evaluator
  exists); `anti_join` and `join` with the normalizers, with `execution_correlator` restated as
  an `anti_join` to prove it; analyzer parameters; the file-hash sweep and a `sha256` IOC kind;
  `scope.users`; aliases, zones, skew; origins on literals; text authoring syntax; Sigma.
- `Finding` (`#[non_exhaustive]`, review A1) is **not** a dependency of the slice. A cross-record
  `evidence` field on the pipeline's `Finding` (for compiled analyzers) goes in with A1, so that
  type breaks once.

## Consequences
- The plan says whose machines, which days, which indicators and which questions, and the approver
  signs that.
- The seal's claim grows from "this extraction" to "this extraction and these derivations".
- More engine code is code the examiner must trust. The mitigation is size: a closed op list, no
  recursion, byte budgets, and (soon) a check that cites records and needs no engine.
- Every analysis kind and normalizer needs a fuzz target and a golden test.

Limits (new):
- "Complete" rests on parser coverage, which the review lists as incomplete.
- A time window limits reporting and the model's view, not reading or the run directory.
- Declared hosts, aliases, zones and skew are the approver's responsibility.
