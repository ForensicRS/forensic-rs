# ADR-0006: Plans with selectors, resolved into a lock

- **Status:** proposed
- **Date:** 2026-11-28

## Context
A case is hundreds of files across triage collections and disk images. A plan
that names host paths is neither portable nor reviewable, and a plan that says
only "parse the event logs" is not reproducible on its own.

What already exists:
- `ParseContext::locate_artifact_files` resolves ForensicArtifacts definitions
  (frnsc-artifacts, 736 definitions pinned to `KB_COMMIT`) against a VFS,
  sorted.
- It expands `%%users.*%%` per user and records the SID (`LocatedFile.sid`).
- `MountResolver` descends images into volumes.

What does not exist:
- an inventory of every file with its hash;
- a selector type;
- a lock.

## Decision (proposed)
- **Inventory first.** A deterministic inventory step mounts every evidence
  item through `MountResolver`/`ContainerFs`, then records each file's
  relative path, size, content hash, provenance and probed format. The
  inventory is itself a hashed output.
- **Plans use selectors, not paths.**
  - A selector is a ForensicArtifacts definition or group name
    (`WindowsXMLEventLogSecurity`, `BrowserHistory`), a format
    (`MountKind::EventLog`), or an explicit VFS path for unusual locations.
  - Fan-out is per located file, and per user for `%%users.*%%` definitions.
- **The plan is the intent, the lock is the resolution.** Like
  `Cargo.toml`/`Cargo.lock`, the lock lists:
  - every task, its component refs and parameters;
  - every input by content hash;
  - the KB commit;
  - the engine's dependency lockfile hash.

  The same plan over the same evidence gives the same lock.
- **Plan nodes are analyzers and parsers with parameters.** Format factories
  and backends are not nodes; they appear in the lock as mount components.

## Consequences
- Selector resolution reuses the catalog that parsers already use, so "all
  EVTX files" and "Chrome history per user" are named the same way an analyst
  and the parsers already name them.
- The EVTX parser today reads only the six `WindowsXMLEventLog*` definitions.
  A format selector needs the inventory to find other `.evtx` files.
- Open: where the plan and lock types live (forensic-rs per ADR-0002, once
  they are stable), and the canonical encoding (see ADR-0007).
