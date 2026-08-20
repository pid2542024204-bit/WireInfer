# Changelog

All notable changes to WireInfer are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the serialized/public interfaces follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-08-20

Initial release of the offline WireInfer protocol-inference and parser-generation workflow. Exact command and metric evidence is maintained in `docs/PROGRESS.md`; measurements are not duplicated in this changelog.

### Added

- Python 3.11+ installable `src`-layout package and six-command `wireinfer` CLI.
- Bounded local readers for hex-lines, JSONL, raw binary streams, and classic Ethernet/IPv4 PCAP UDP/TCP traffic.
- Conservative TCP per-direction reconstruction that reorders sequence-numbered segments, deduplicates identical overlaps, splits at missing/conflicting ranges, and reports warnings.
- Deterministic fixed-length, sync-word, and conventional length-field framing candidates with decomposed evidence and unexplained spans.
- Explainable clustering, outlier detection, global/progressive alignment, field-boundary construction, and semantic detectors for constants/magic, enums/types, lengths, counters, integers, timestamp candidates, strings, padding, payload/unknown, and named 8/16-bit checksums.
- Structured findings with observed/derived evidence, contradictions, alternatives, coverage, warnings, and non-probabilistic confidence components.
- Versioned ProtocolSpec 1.0 dataclasses and Draft 2020-12 JSON Schema.
- Canonical JSON dump/load with strict unknown-version/member, duplicate-key, non-finite-number, malformed-byte-marker, and resource-limit rejection.
- Safe declarative position/range/validation expression grammar with no `eval`, plus reference, checksum, field-layout, and sample validation.
- Structured `ValidationReport` with parse success, consumed/unconsumed bytes, categorized length/magic/checksum failures, per-field coverage, sample failures, and outliers.
- Capability-gated standard-library Python parser, Kaitai Struct, and Wireshark Lua generators.
- Terminal, GitHub-ready Markdown, and escaped self-contained HTML reports.
- Seeded randomized FixedTelemetry, VariableSensorFrame, and MixedMessageProtocol truth generators, deterministic byte-budget corruption helpers, end-to-end demo, and prediction-derived benchmark with its realized noise-byte ratio.
- Randomized/property, regression, negative, malformed-input, resource-bound, generated-parser, CLI, report, and compatibility tests.
- Least-privilege four-cell GitHub Actions matrix, Apache License 2.0, contributor/security guidance, architecture/method/schema/limitation documentation, and factual progress ledger.

### Security

- Inputs are local and read-only; no live capture, device connection, packet transmission, authentication bypass, credential/key recovery, exploit generation, or input code execution is provided.
- Multi-file outputs are staged and existing destinations are preserved unless explicit overwrite is requested.
- HTML and generated-source contexts escape untrusted values; generated parsers perform bounds checks.
- File, record, sample, total-byte, PCAP, TCP-flow, clustering, alignment, checksum, report, spec, and validation work is bounded.

### Compatibility

- ProtocolSpec `schema_version` is `1.0`. Readers reject every version and object member they do not explicitly support; no migration is implied.
- Multi-byte numeric fields with unresolved byte order are not guessed. Explicit raw representations preserve bytes; explicit numeric decoding requires a known field or protocol order.
- Generator capability is checked against the current specification each time; serialized compatibility flags do not bypass a target check.

### Known boundaries

- PCAPNG, IPv6, non-Ethernet link types, IP-fragment reassembly, complete TCP/application state machines, encryption/decryption, arbitrary compression, and deep recursive TLV inference are outside `0.1.0`.
- Inference remains heuristic and requires human review and preferably held-out validation.
