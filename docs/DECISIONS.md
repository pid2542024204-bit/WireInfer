# Architecture decision log

Last updated: 2026-08-20

This file records decisions that affect multiple modules or the public contract. “Accepted” means the project is implementing the decision; it does not imply that every dependent milestone is complete.

## D-001 — Python 3.11+, src layout, and setuptools

Status: Accepted  
Date: 2026-08-20

**Context.** WireInfer needs standard wheel/sdist installation, an import layout that does not accidentally import the repository root, and a small packaging surface.

**Decision.** Use Python 3.11 or newer, put importable code under `src/wireinfer`, configure builds through `pyproject.toml`, and use setuptools as the build backend.

**Consequences.** Contributors install with `python -m pip install -e ".[dev]"`. CI must build both wheel and sdist. Supporting Python 3.10 or older is not a `v0.1.0` requirement.

## D-002 — Standard-library-first runtime and argparse CLI

Status: Accepted  
Date: 2026-08-20

**Context.** The tool must work offline and should not fail because an optional data-science or terminal dependency is unavailable.

**Decision.** Prefer the Python standard library for the runtime and use `argparse` for the six-command CLI. Keep pytest, pytest-cov, Hypothesis, Ruff, mypy, and build in the development extra. Do not add a large ML framework or require an LLM.

**Consequences.** Algorithms and display code may require more local implementation. Any future runtime dependency needs a documented benefit, license/security review, and a clear failure story.

## D-003 — Structured evidence is the unit of inference

Status: Accepted  
Date: 2026-08-20

**Context.** Natural-language-only inference cannot be validated, regenerated, or honestly compared.

**Decision.** Detectors return structured findings with score components, support, contradictions, alternatives, coverage, and warnings. Confidence is an explainable heuristic score, not a probability.

**Consequences.** Reports are views of structured results. Low evidence cannot be upgraded by presentation wording. Tests assert evidence and failure behavior, not only non-empty output.

## D-004 — Preserve complete byte coverage

Status: Accepted  
Date: 2026-08-20

**Context.** A tidy schema that drops unexplained bytes is unsafe for interoperability and parser generation.

**Decision.** Every fixed/layout-known message byte belongs to exactly one ordered, non-overlapping field. Unresolved ranges use the `unknown` role and generated Python parsers return their raw bytes.

**Consequences.** Layout validation fails gaps and overlaps. Reports may visually de-emphasize unknown data but cannot omit it.

## D-005 — Version ProtocolSpec as a public data contract

Status: Accepted  
Date: 2026-08-20

**Context.** Validation, reports, and three generators must exchange inference results without importing detector internals.

**Decision.** Serialize a Draft 2020-12, schema-versioned JSON `ProtocolSpec`; accept only exact version `1.0`; reject duplicate/unknown members; validate it before use; use explicit byte order, declarative offsets/sizes/validations, evidence references, generator compatibility, and limitations. Parse a small AST whitelist and interpret it explicitly—never evaluate code from a spec.

**Consequences.** Schema changes require compatibility review, tests, documentation, and changelog entries. Unsupported versions or expressions fail explicitly rather than being silently reinterpreted.

## D-006 — Bounded deterministic search

Status: Accepted  
Date: 2026-08-20

**Context.** Framing, alignment, clustering, and checksum searches can grow quadratically or combinatorially.

**Decision.** Central configuration places finite limits on input, candidate counts, pair comparisons, alignment cells, sample/representative counts, and checksum parameter/range combinations. Sampling and tie-breaking are seeded and deterministic.

**Consequences.** Large inputs may yield explicit limit errors, sampled analyses, or warnings instead of exhaustive results. Result metadata records limits and seed.

## D-007 — Conservative offline PCAP handling

Status: Accepted  
Date: 2026-08-20

**Context.** PCAP can contain gaps, retransmissions, out-of-order TCP segments, fragments, unsupported link types, and truncated packets.

**Decision.** Read classic Ethernet/IPv4 PCAP offline. Treat non-empty UDP payloads as messages. Reconstruct each TCP direction conservatively, reorder by sequence, deduplicate only identical overlaps, and split contiguous runs at gaps/conflicts/wrap ambiguity. Do not live-capture, reassemble IP fragments, or invent missing bytes. Reject PCAPNG explicitly in `0.1.0`.

**Consequences.** Reconstruction is intentionally not a full TCP stack or application state machine. Each TCP run is tagged unresolved and independently passed to the framing engine while retaining flow, direction, offsets, and transport. Streams can select different framing parameters; that disagreement is reported because one shared ProtocolSpec cannot encode per-flow variants. Some captures remain partial and carry warnings.

## D-008 — Capability-gated passive generators

Status: Accepted  
Date: 2026-08-20

**Context.** Python, Kaitai Struct, and Wireshark Lua express different subsets of dynamic formats.

**Decision.** Every generator declares supported ProtocolSpec features and validates capability before output. The Python target uses only the standard library and explicit bounds/validation. Generated artifacts parse and validate; they do not mutate, transmit, attack, or execute untrusted expressions.

**Consequences.** Generation can fail for a valid but unsupported spec. Such failure is preferable to plausible-looking incorrect source and must explain which feature is unsupported.

## D-009 — Output is non-destructive by default

Status: Accepted  
Date: 2026-08-20

**Context.** Inference and demo commands create multiple files and can otherwise overwrite user work.

**Decision.** Existing output destinations cause an actionable error unless the user explicitly passes `--overwrite`. Inputs are opened read-only; output rendering escapes untrusted values.

**Consequences.** Scripts that intentionally refresh artifacts must opt in. Tests cover path conflicts and partial-failure behavior.

## D-010 — Synthetic randomized truth is the primary algorithm gate

Status: Accepted  
Date: 2026-08-20

**Context.** A few static captures encourage fixture-specific behavior and do not provide field/framing truth.

**Decision.** Evaluate core algorithms on seeded randomized `FixedTelemetry`, `VariableSensorFrame`, and `MixedMessageProtocol` families, alongside focused fixtures and negative tests. Metrics are computed from predictions and ground truth.

**Consequences.** Failing seeds are reproducible regressions. Tests vary magic, offsets, widths, endian, lengths, ordering, checksums, and noise. Acceptance thresholds are not reduced to hide failures.

## D-011 — Apache License 2.0

Status: Accepted  
Date: 2026-08-20

**Context.** A public project needs a clear permissive license with an express patent grant.

**Decision.** License WireInfer under Apache License 2.0.

**Consequences.** Contributions must be compatible with that license, retain required notices, and document third-party code or data provenance.

## D-012 — Preserve unresolved numeric byte order as raw representation

Status: Accepted  
Date: 2026-08-20

**Context.** Inference can support a numeric semantic role without enough evidence to choose big or little endian. Guessing an order would silently change bytes into a possibly false value, while rejecting the entire honest specification would discard useful structure.

**Decision.** Keep the field/protocol order as `unknown` and choose an explicit raw `data_type` for unresolved numeric hypotheses. Static validation records a warning. Sample validation preserves exact bytes for raw numeric roles, but refuses to decode an explicit multi-byte numeric type or stored checksum whose effective endian remains unknown.

**Consequences.** ProtocolSpec remains serializable and byte-preserving under uncertainty. Users or downstream generators must supply evidence and change the representation/order before requesting numeric behavior.

## D-013 — Separate structural spec validation from sample validation

Status: Accepted  
Date: 2026-08-20

**Context.** JSON shape, cross-references, and safe expression syntax can be checked without traffic, but a dynamic layout's resolved ranges and checksum behavior depend on actual bytes.

**Decision.** `wireinfer.spec` owns schema access, strict load/dump, and deterministic static diagnostics. `wireinfer.validation` owns bounded conservative parsing and structured per-sample/aggregate reports. Static layouts must prove exact coverage; dynamic layouts prove coverage per parsed sample.

**Consequences.** Passing static validation does not assert sample compatibility. CLI generation can reject unsupported-but-valid constructs independently, and `wireinfer validate` reports length/magic/checksum/field/rule failures without changing the spec.
