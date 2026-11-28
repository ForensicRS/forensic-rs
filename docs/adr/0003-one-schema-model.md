# ADR-0003: One parameter schema model: `ValueSchema`

- **Status:** accepted
- **Date:** 2026-11-28

## Context
A plan validator and the MCP surface both need to know, without running a
tool, which parameters it takes. forensic-rs already has its own schema model,
`capabilities::schema::{ValueSchema, ObjectSchema, ValueType}`.
`ToolDescriptor::input_schema` uses it, and `ScopedCapabilityRegistry`
validates untrusted input against it with path-located errors (`$.threshold
is required`).

It cannot say:
- that a value is one of a fixed set;
- that a number has a range;
- what a parameter defaults to;
- what it means.

The JSON Schema an MCP client needs is built only inside
`examples/mcp_stdio_server.rs`.

The alternative, `schemars`, derives JSON Schema from Rust types. It would
add a dependency and a second schema model, and the input `CapabilityValue`
would still need validating against the native one.

## Decision
- Extend `ValueSchema`, without new dependencies, with:
  - a per-schema `description`;
  - a `default` value;
  - an `enum` of allowed values;
  - numeric `minimum`/`maximum`.
- `validate()` enforces enum membership and ranges with the same path-located
  errors as today.
- Move the JSON Schema conversion out of the example into the library
  (`capabilities::schema::to_json_schema`, behind the `serde` feature), so
  every MCP server and the plan validator share it.
- No `schemars`.

## Consequences
- One schema, written once per tool, serves MCP discovery, input validation
  and plan validation.
- Schemas are written by hand rather than derived. That is the existing
  practice, and it keeps the schema an explicit, reviewable contract.
- Features beyond this set (patterns, `oneOf`) are added only when a real tool
  needs them.
