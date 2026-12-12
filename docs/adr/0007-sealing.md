# ADR-0007: Sealing plans and results outside core

- **Status:** accepted
- **Date:** 2026-11-28, revised and accepted 2026-11-29
- **Amended by:** ADR-0009 (a seal of a run gated on an approval follows that approval);
  2026-12-12 (a signature follows a re-run; duplicate members are refused)

## Context
A reproducible result is only useful as evidence if nobody can change the
plan, the lock or the results afterwards without it showing, and if anyone
can check that without the AI that proposed the plan. forensic-rs has no
signature or hash implementation and no canonical serialization, and keeps it
that way (ADR-0002).

By the time of this decision a locked run (ADR-0006) already reproduces byte
for byte. Its manifest names the plan digest, the lock's sha256 and the sha256
of every output.

## Decision
Sealing lives in a new crate, **frnsc-plan**, the start of the engine crate
ADR-0002 planned. It depends on no forensic parser or format: checking a seal
does not need the engine that produced it. frnsc-pipeline wires it in as
`plan keygen | seal | cosign | verify`. forensic-rs holds no crypto.

- **Canonical form: a strict subset of RFC 8785 (JCS).**
  - No whitespace.
  - Members are sorted by UTF-16 code units.
  - Strings use JCS escaping.
  - Numbers are **integers only**, up to `2^53 - 1` in magnitude. Floats and
    larger integers are refused, so no verifier needs ECMAScript number
    formatting. Within the subset the bytes are exactly JCS's.
- **Digests are sha256, written `sha256:<hex>`.**
  - A plan's digest is computed over its canonical JSON, so any program can
    recompute it from the plan file alone. This amends ADR-0006, which used
    serde's compact output; `analyzers` became a required plan field so the
    file and its parsed form never differ.
  - Locks and manifests are digested as the files they are.
- **What is sealed: a statement.** It holds:
  - `seal_version`;
  - the plan digest;
  - the lock's sha256;
  - the run manifest's sha256 (which holds every output's sha256);
  - the engine (tool, version, sha256 of its `Cargo.lock`);
  - `proposer`: `human`, or `ai` with the model id and the **sha256 of the
    prompt**. The prompt may hold case data; whoever keeps it can show it
    matches;
  - `after`: optional, the sha256 of an earlier seal. The iterative AI loop
    becomes a chain of seals.

  The statement carries **no time**: the same run, proposer and key give the
  same seal bytes.
- **Envelope: DSSE v1** (in-toto / sigstore), payload type
  `application/vnd.forensic-rs.seal+json`.
  - Each signature is Ed25519 over the pre-authentication encoding, so the
    payload type is signed too.
  - Several signatures are allowed (an examiner, then a reviewer's co-signature),
    kept sorted by key id.
  - The envelope is written as canonical JSON.
- **Keys: Ed25519 (ed25519-dalek, pure Rust).**
  - Each key is two files: the 32-byte seed as hex (mode 0600 on Unix, never
    overwritten) and the public key as hex.
  - A key id is the sha256 of the public key.
  - A verifier names the keys it trusts (`--trust`).
- **Sealing refuses a run that does not hold together:**
  - the plan file's digest must equal the lock's;
  - the manifest must name that plan and that lock, and say it is reproducible;
  - every output must hash as the manifest says, with no extra file.

  Co-signing checks the same, plus that the seal names exactly these files.
- **Verification needs no AI and no network.** It reports each check by name:
  1. `envelope`;
  2. `signatures`: every signature by a trusted key verifies, and at least one
     does;
  3. `digests`: the files and the engine are the sealed ones;
  4. `chain`;
  5. `outputs`;
  6. with the evidence, `rerun`: frnsc-pipeline re-runs the lock and requires
     the sealed manifest byte for byte. That also re-checks the inventory and
     every input hash against the lock.

## Consequences
- Over the Unizar W10-PC5 triage (a 28-task lock, 244 inputs):
  - verifying the files takes 2.6 s at 7 MB peak;
  - verifying with the re-run takes 16.7 s at 25 MB;
  - one flipped byte in an output fails only `outputs`.
- The canonical form freezes the serialization of the plan, the statement and
  the envelope. Changing it changes every digest and signature, and needs a new
  ADR. Locks and manifests are hashed as files, so their pretty-printed form
  stays free to change, as long as runs reproduce.
- The seal is a standard DSSE envelope, so supply-chain tooling can read it.
  The statement is our own type, not an in-toto Statement.

Limits:
- **No timestamp.** A seal proves who signed what, not when. RFC 3161
  timestamping of the envelope is deferred.
- **No trust policy, rotation or revocation.** Which keys to trust is the
  examiner's organisation's decision. Key files get no Windows ACL.
- **The prompt is sealed only by hash.**
- **Untrusted signatures cannot be checked.** A signature by a key the verifier
  was not given is reported as not trusted here.

Deferred:
- timestamps;
- moving the plan/lock model and executor from frnsc-pipeline into frnsc-plan
  (ADR-0002);
- `frnsc-plan` gaining its own CLI.

## Amendment (2026-12-12): a signature follows a re-run

The 0.14 review showed a seal that verified every check over outputs that were
not the engine's: a finding appended to `findings.jsonl`, the manifest hash
updated, the run sealed with a fresh key. `seal` checked only that the files on
disk held together, and the engine identity it signs is copied from the lock,
so nothing the engine itself produced was ever compared. Verifying "without AI
or network" proved that a key holder signed these bytes; only the optional
re-run proved they follow from the evidence. The review also showed a plan file
with a member named twice (a decoy `tasks` above the real one) digesting to the
sealed plan, because the parser kept the last.

Decision:
- **A seal or co-signature is signed only after a re-run.** `plan seal` and
  `plan cosign` take the evidence and re-run the lock over it (through the same
  approval gate, for a gated run). frnsc-plan cannot run the engine, so the
  engine hands it a `Reproduction`, the sha256 of the new `manifest.json`, and
  `seal` and `cosign` refuse to sign unless it is the run's own manifest. The
  cost is one run; on the Unizar W10-PC5 triage, about 17 s.
- **`seal_version` 2 means "signed after a re-run".** Every new seal is
  version 2; version 1 seals are still read and verified, and reported as
  signed without a re-run (`Statement::reproduced_at_seal`). No field was
  added: the version is the claim.
- **Two verdicts.** `plan verify` without `--evidence` reports INTEGRITY
  VERIFIED: the files are the ones a trusted key sealed, and the analysis was
  not reproduced there. With `--evidence` and the re-run passing, it reports
  REPRODUCED. The talk and the docs say "anyone can reproduce" only of the
  second.
- **Duplicate members are refused.** The canonical parser rejects an object
  that names a member twice, at any depth, so a plan, approval or statement
  with one has no digest.

What a seal proves, now:
- the holder of a trusted key signed this plan, lock and manifest, and every
  output on disk is the one the manifest names;
- before signing, that key holder re-ran the lock over the evidence and got the
  same manifest (version 2). That is their statement: a verifier who does not
  take it re-runs the lock with `--evidence`;
- it does not prove when (no timestamp), that a person rather than whoever held
  the key signed it, the model or prompt the proposer declared, or any
  conclusion drawn from the records;
- "reproduced" means the same bytes from the same engine build (`engine`
  check), serially, over evidence that did not change between lock and run
  (ADR-0006, amended 2026-12-12).

