# ADR-0010: MCP forensic mode

- **Status:** accepted
- **Date:** 2026-11-29

## Context
ADR-0001 says an AI only ever proposes plans, and a deterministic engine runs
them. Plans and locks (ADR-0006), seals (ADR-0007) and approvals (ADR-0009)
existed, but no AI surface used them. The only MCP servers were frnsc-memory's
`fm-mcp` and forensic-rs's example, each with its own copy of the JSON-RPC
transport.

The design questions:
- where the transport lives;
- who approves and seals;
- what the model may read;
- how "the model" and "the prompt" in a seal are known.

## Decision
- **The transport is a crate of its own, frnsc-mcp.** It carries a
  `CapabilityRegistry` over newline-delimited JSON-RPC 2.0 on stdio, with no
  SDK and no async runtime. It is not in forensic-rs, because a transport is not
  a contract (ADR-0002). fm-mcp and frnsc-pipeline both use it, and fm-mcp's
  tests pass unchanged on it.
- **The server is `frnsc-pipeline mcp`, over one case.** It is started with
  one evidence path and a case directory (never inside the evidence), the host,
  the model id and the approvers' public keys. Everything it writes goes into
  the case directory:
  - `proposals/NNN/{plan,prompt,lock}`;
  - `runs/NNN/`;
  - `audit.jsonl`, with every access decision and tool call, numbered and with
    no time.
- **The tools:**
  - `catalog`: the plannable parsers with their definitions, and the analyzers;
  - `propose_plan`: validates, and locks a valid plan. Problems are a normal
    answer, so the model can fix the plan and retry;
  - `proposal_status`;
  - `run_plan`;
  - `run_summary`, `findings` and `records`.

  Nothing else is discoverable. A denied tool looks like an unknown one.
- **The model never approves or seals.** The server holds no key.
  - `propose_plan` answers with the exact `plan approve` command. The examiner
    reads the lock and runs it in a terminal with their own key.
  - `run_plan` refuses until an approval, signed by a key passed with `--trust`,
    approves exactly that lock (ADR-0009).
  - `run_plan` answers with the `plan seal` and `plan verify` commands.
  - A new proposal can name the sealed run it follows from (`after_run`), and
    its approval then chains to that seal.
- **The model reads run outputs, never the evidence:**
  - counts, digests, severities and the engine's ids are plain;
  - evidence-derived text (labels, paths, record fields, finding text) is
    wrapped as `{"untrusted": true, "data": ...}`;
  - `records` streams the run's timeline with a filter (artifact, UTC-seconds
    window, case-insensitive text) and a cursor, with at most 200 items and
    256 KiB per answer, and long strings cut (ADR-0008);
  - a raw-line prefilter skips parsing lines that cannot match. It never skips
    a line that would match: a needle with a character JSON escapes is not
    prefiltered.
- **The model id is declared by the examiner** (`--ai-model`). MCP's
  `clientInfo` names the client application, not the model.
- **"The prompt" is the task text the model submits** with each plan. It is
  stored as `prompt.txt`, and its sha256 is what the approval and the seal hold.
  It is self-declared: the examiner can compare it with their own transcript.
- **Exploratory mode** (ADR-0001: direct tool calls, marked non-reproducible)
  is deferred to its own decision.

## Consequences
- The talk's loop runs end to end. On the Unizar W10-PC5 triage:
  - the model's plan (the 28-task `plan init` plan) was proposed over MCP. It
    locked to the same sources, tasks, inputs and components as the CLI lock
    (only the engine digest differed, from the new dependency);
  - `run_plan` was refused before the approval, and ran after it;
  - the run's outputs are byte-identical to the CLI locked run's, and a CLI run
    of the same lock and approval is byte-identical to it, manifest included;
  - the seal verifies with the approval and the re-run.
- `records` over the 450 MB, 144k-record timeline:
  - the peak stays at about 12 MB for every query;
  - a first page takes about 0.1 to 0.4 s;
  - a full scan with no match took 10.3 s before the prefilter and 1.5 s after,
    with the same matches. Paging two text queries to the end gave exactly the
    counts an independent scan gives, with no duplicates.
- The run timings were taken while another process held about six cores. A
  gated run took 27 to 35 s there, against 16 s on an idle machine earlier the
  same day.
- Any frnsc-mcp change is a change to both servers.
- A dependency added to frnsc-pipeline changes the engine identity (the sha256
  of its `Cargo.lock`), so earlier locks no longer run on the new build. That is
  intended.

Limits:
- **`run_plan` cannot be cancelled once started** (`run_lock` takes no token).
- **Each `records` read streams the timeline from the start.** It has no index,
  so deep pages cost a scan to their cursor.
- **One case per server**, and **one run per proposal** (a re-run gives the same
  bytes).
- **The prompt and the model id are declarations**, not proofs.
