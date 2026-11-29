# ADR-0009: Approving a lock before it runs

- **Status:** accepted
- **Date:** 2026-11-29

## Context
A seal (ADR-0007) vouches for a finished run: what was read, by which engine,
proposed by whom, and what came out. It says nothing about whether anyone
agreed to the run before it happened. In forensic mode (ADR-0001) the model
proposes a plan. An examiner who wants to say "a person approved the model's
plan before any evidence was parsed" had no way to show it.

Two facts shape the answer:
- Making a lock reads the evidence only to list it and hash the selected files.
  It parses nothing (ADR-0006). The lock is therefore the earliest artifact that
  shows exactly which files a plan will touch on this evidence.
- The seal format is frozen by its canonical form. A statement type that changes
  meaning breaks every existing seal.

## Decision
- **An approval is a second DSSE payload type,**
  `application/vnd.forensic-rs.approval+json`. It uses ADR-0007's envelope, keys,
  canonical JSON and digests. It lives in frnsc-plan (`approval` module) and
  frnsc-pipeline wires it in.
- **What is approved: a lock, not a plan.** The approval statement holds:
  - `approval_version`;
  - the plan digest;
  - the lock's sha256;
  - the engine;
  - `proposer`, as in a seal: `human`, or `ai` with the model and the prompt's
    sha256;
  - `after`: optional, the seal whose findings the plan was proposed from.

  It has no manifest and no time. The reviewer approves the list of files the run
  will read, not only the plan's intent.
- **The seal statement does not change.** `seal_version` stays 1, and every
  existing seal still verifies.
- **Type confusion is refused both ways.** The payload type is signed (DSSE PAE)
  and checked on both sides: an approval never verifies as a seal, and a seal
  never passes as an approval.
- **The gate.** `plan run --approval <file> --trust <pub>…` refuses before
  reading anything unless all of these hold:
  - the file is an approval;
  - a trusted key's signature on it verifies;
  - it approves exactly this lock (by sha256), the plan the lock names, and the
    lock's engine.

  The run's existing checks still compare the lock with the build and the
  evidence.
- **The binding.**
  - A gated run's manifest names the approval's sha256 (`approval`). Ungated runs
    omit the field and keep their bytes.
  - Sealing a gated run sets the seal's `after` to the approval, and refuses any
    other `after`.
  - The chain is approval → lock → plan, then manifest → seal, with the seal
    pointing back to the approval.
- **Verification.** `plan verify --approval <file>` adds a named check,
  `approval`. It passes when:
  - a trusted key signed the approval;
  - its sha256 equals the manifest's `approval` and the seal's `after`;
  - it names the plan, lock, engine and proposer the seal names.

  A gated run verified without its approval fails the check: the run claims a
  gate the verifier did not see. With `--evidence`, the re-run goes through the
  same gate.

## Consequences
- An AI-proposed plan can be shown to have been approved by a named key before
  it ran, with the proposer recorded in the approval and not only in the final
  seal. A mismatch between the approved and the sealed proposer fails `approval`.
- Over the Unizar W10-PC5 triage (the 28-task lock, 244 inputs):
  - approving takes under 0.01 s at 7 MB;
  - the gated run takes 16.3 s at 25 MB, its outputs are byte-identical to the
    ungated run's, and its manifest differs only by the `approval` line;
  - verifying with the approval takes 2.5 s at 7 MB; with the re-run, 17.8 s at
    25 MB.
- The refusals were checked on the same data: an untrusted approver, the approval
  of a lock changed in one byte, a flipped byte in the approval file (only
  `approval` fails), a conflicting `--after`, and an approval presented as a
  seal. A plain run and an ungated locked run stay byte-identical to the earlier
  baselines, and the earlier seal still verifies.

Limits:
- **No time.** As with seals, an approval shows who approved what, not when. The
  order is shown only by the binding (the manifest names the approval, the seal
  follows it). RFC 3161 timestamps remain deferred (ADR-0007).
- **No separation of duties.** One `--trust` list covers approvers and sealers,
  and nothing stops the same key approving and sealing. That is the examiner's
  organisation's policy.
- **One approver per approval.** Co-signing an approval (two approvers) is
  deferred. The envelope already allows several signatures.

Amends ADR-0007: a seal of a gated run has `after` set to its approval.
