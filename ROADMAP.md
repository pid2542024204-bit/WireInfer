# WireInfer roadmap

WireInfer `0.1.0` contains the M0–M8 implementation described below. Exact integrated commands, measured metrics, coverage, artifact checks, and CI-matrix configuration evidence are recorded in [docs/PROGRESS.md](docs/PROGRESS.md).

## M0 — Project initialization — implemented

- Python 3.11+ `src` package with setuptools wheel/sdist metadata
- installed six-command `argparse` CLI
- pytest, coverage, Hypothesis, Ruff, mypy, and build tooling
- Apache-2.0 license, contributor/security policy, architecture decisions, and CI workflow

Release evidence: help, tests, lint, format, type checking, and package build are part of the final gate.

## M1 — Inputs and data models — implemented

- immutable `Sample`, structured `Finding`/`InferenceResult`, and ProtocolSpec models
- bounded hex-lines, JSONL, raw-binary, and classic-PCAP readers
- UDP payload extraction and conservative per-direction TCP reconstruction
- actionable syntax, truncation, unsupported-format, and resource-limit errors
- descriptive `wireinfer inspect`

Scope boundary: PCAP is classic Ethernet/IPv4 UDP/TCP only; gaps and conflicting overlaps split TCP runs rather than inventing bytes.

## M2 — Framing — implemented

- bounded fixed-length, repeated 1–4-byte sync-word, and 1/2/4-byte length-field candidates
- big/little endian and total-length/value-plus-constant interpretations
- decomposed scores, deterministic ranking, multiple candidates, and unexplained spans
- randomized clean/noisy evaluation fixtures

Release evidence: measured clean precision/recall and noisy valid-frame recall remain final-gate data, not roadmap claims.

## M3 — Clustering and alignment — implemented

- explainable bounded features and distance
- deterministic representative/leader clustering with explicit outliers
- global pairwise and center-star progressive alignment
- comparison, sample, sequence, matrix-cell, and output-size protections

Release evidence: mixed-message purity is measured by the truth-derived benchmark.

## M4 — Fields and semantics — implemented

- entropy/stability and complete interval layout construction
- constant/magic, enum/message type, length, counter, integer/endian
- string, timestamp candidate, padding, payload/unknown, and bounded checksum detection
- structured evidence, contradictions, alternatives, coverage, and named confidence components
- raw preservation for unresolved regions

## M5 — ProtocolSpec and validation — implemented

- Draft 2020-12 ProtocolSpec 1.0 JSON Schema
- deterministic UTF-8 JSON serialization and strict deserialization
- duplicate-key, unknown-member, invalid-byte-marker, non-finite-number, and unknown-version rejection
- structural, reference, static coverage, checksum, and restricted-expression validation
- conservative sample re-parsing with structured coverage/failure/outlier reports
- `wireinfer validate`

Compatibility rule: only explicitly supported schema versions are accepted; no key or expression is silently reinterpreted.

## M6 — Code generation — implemented

- self-contained standard-library Python parser with dispatch, bounds, constant, length, and checksum checks
- Kaitai Struct YAML and Wireshark Lua for declared supported subsets
- per-target capability checks before output
- generated-Python execution and negative-path tests
- `wireinfer generate`

Unsupported target constructs fail explicitly instead of producing plausible but incorrect source.

## M7 — Reports, demo, and benchmark — implemented

- concise terminal and GitHub-ready Markdown reports
- escaped, summarized, self-contained HTML report
- staged/non-destructive `wireinfer infer`
- seeded `wireinfer demo` covering sample generation through generated-parser validation
- truth-derived `wireinfer benchmark` for FixedTelemetry, VariableSensorFrame, and MixedMessageProtocol

Benchmark metrics are calculated from predictions and ground truth. No numeric result belongs in this roadmap; see the final command log.

## M8 — Hardening and release — complete

Implementation present:

- randomized, corruption, negative, resource-limit, compatibility, and generator tests
- exact four-cell CI matrix: Ubuntu/Python 3.11, Ubuntu/Python 3.12, Windows/Python 3.12, macOS/Python 3.12
- local-only/path/output/spec-expression/report-escaping/generated-bounds security controls
- version `0.1.0`, changelog, README quick start, and wheel/sdist configuration

Completed local implementation/release evidence includes the full test and coverage runs, Ruff, formatting, mypy, wheel/sdist build, clean wheel-only installation, six-command help surface, demo, specification/generated-parser validation, truth-derived benchmark, documentation checks, and exact four-cell CI workflow. The M8 implementation milestone is complete; the local ledger does not claim a hosted run that was not observed.

## Beyond v0.1.0

Future candidates include PCAPNG, IPv6/additional link types, richer explicitly bounded checksum catalogs, bit-field assistance, schema migration utilities, human-supplied semantic hints, and streaming-scale summaries. Live capture, active probing, exploitation, authentication bypass, key recovery, credential extraction, and cloud accounts remain outside the project direction.
