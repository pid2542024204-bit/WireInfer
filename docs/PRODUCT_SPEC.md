# WireInfer product specification

Status: `0.1.0` product and release contract  
Last updated: 2026-08-20

## Product statement

WireInfer is a local, deterministic binary-protocol inference and parser-generation tool. Given legally obtained message samples or byte streams, it produces ranked and explainable hypotheses, a machine-readable protocol specification, validation results, human-readable reports, and passive parser source.

Its value chain is:

```text
raw binary samples
  -> framing and message clustering
  -> field and semantic inference
  -> evidence-backed ProtocolSpec
  -> validation
  -> Python / Kaitai Struct / Wireshark Lua generation
```

The product optimizes for honest uncertainty and reproducibility, not a visually complete but unsupported protocol description.

## Users and jobs

Primary users are interoperability engineers, device owners, protocol implementers, researchers, and maintainers of legacy systems who are authorized to inspect the data. They need to:

1. normalize traffic from several common offline formats;
2. discover plausible message boundaries and message families;
3. understand which byte ranges are stable, variable, related, or unknown;
4. inspect evidence and alternatives behind a proposed semantic role;
5. validate a candidate specification on separate samples;
6. bootstrap a safe parser that can be reviewed and edited.

## Product principles

1. **Evidence before labels.** A semantic label is a hypothesis backed by measurable signals.
2. **Unknown is valid.** Every byte is covered, even when its meaning is unresolved.
3. **Reproducible by default.** The same inputs, configuration, version, and seed produce the same ordered results.
4. **Bounded work.** Input, alignment, pairwise comparison, and checksum searches have explicit limits.
5. **Passive and local.** No live capture, device connection, transmission, cloud service, or code execution from input.
6. **Generated output is reviewable.** Parsers contain bounds checks, provenance, and explicit unsupported-feature failures.

## Functional requirements

### FR-1: ingest and normalize

WireInfer must accept:

- hex-lines with whitespace/colon separators, case-insensitive hex, blank lines, and `#` comments;
- JSONL records with `data` and optional `timestamp`, `direction`, and `flow`;
- raw binary streams;
- classic Ethernet/IPv4 PCAP with UDP messages and conservative per-direction TCP stream reconstruction.

Errors identify the input, the invalid condition, and a corrective action. Configurable limits cover file size, record count, record size, total bytes, JSON line size, packets, flows, segments, and reconstructed bytes. TCP gaps/conflicts split contiguous runs; truncation and unsupported link/network forms become warnings or explicit errors rather than invented bytes. PCAPNG, IPv6, non-Ethernet link types, and IP-fragment reassembly are outside `0.1.0`.

### FR-2: inspect

`wireinfer inspect INPUT` reports input format, message and byte counts, length distribution, directions, flows, timestamp presence, printable-text ratio, basic entropy, and warnings without claiming a protocol structure.

### FR-3: frame raw streams

The framing engine ranks multiple bounded candidates covering:

- fixed frame lengths;
- 1–4 byte sync words;
- length fields in the first 0–8 bytes, of width 1, 2, or 4, in either endian;
- total-frame-length and stored-value-plus-bounded-constant interpretations; payload/remaining semantics are represented by that explicit header/trailer adjustment.

Scores expose coverage, valid-frame ratio, leftovers, frame count, length and magic consistency, false-boundary evidence, accepted length range, and corruption behavior.

### FR-4: cluster and align

The engine deterministically clusters messages using length, prefix, positional stability, variable-position patterns, bounded edit distance, and candidate message-type evidence. Results include representatives, length distribution, common prefix, separation evidence, and outliers.

Byte-level global alignment supports configurable match/mismatch/gap scores, bounded lengths, representative-based progressive alignment, sample caps, and mapping of unsampled messages. The end-to-end field selector aligns each message group under one aggregate cell budget and incorporates aligned entropy/gap transitions into boundary evidence; budget skips are explicit.

### FR-5: propose complete field layouts

Boundary hypotheses combine projected alignment entropy/gap transitions, fixed-offset entropy and change rate, coverage discontinuities, adjacent-byte covariance, stable/variable transitions, printable transitions, and endpoints supplied by supported semantic candidates. Field selection then ranks compatible semantic intervals and fills every remaining range. Each message layout is ordered, non-overlapping, and covers all bytes.

### FR-6: infer semantic roles

The supported roles are `constant`, `magic`, `message_type`, `enum`, `flags`, `length`, `counter`, `integer`, `timestamp`, `string`, `padding`, `payload`, `checksum`, and `unknown`. Searches cover the widths, byte orders, wrap behavior, string encodings, padding values, and checksum families specified in `docs/INFERENCE_METHODS.md`.

### FR-7: represent evidence

Every `Finding` includes its kind and range/expression, proposed value or type, confidence, named score components, supporting and contradicting evidence, alternatives, sample coverage, and warnings. Confidence must never be presented as statistically calibrated unless a future version supplies and documents calibration data.

### FR-8: serialize and validate ProtocolSpec

`ProtocolSpec` 1.0 has a Draft 2020-12 schema, deterministic strict round trips, exact-version/unknown-member rejection, safe declarative expressions, and covers framing, match rules, message types, all byte ranges, semantic roles, validations, checksums, confidence/evidence references, generator compatibility, and limitations. Unknown regions cannot be dropped.

`wireinfer validate SPEC INPUT` reports parse success, unconsumed bytes, magic/length/checksum failures, field coverage, and outliers.

### FR-9: generate parsers

`wireinfer generate` supports:

- a self-contained standard-library Python parser with bounds, length, magic, and optional checksum validation;
- a Kaitai Struct `.ksy` for the declared supported subset;
- a passive Wireshark Lua dissector with field/buffer checks and basic TCP reassembly hints when expressible.

Each generator performs a capability check and reports unsupported dynamic constructs.

### FR-10: report

Inference writes structured JSON plus GitHub-issue-friendly Markdown and a self-contained local HTML report. Reports show summaries rather than embedding unbounded raw data and escape all untrusted values.

### FR-11: demo and benchmark

`wireinfer demo` creates a seeded randomized VariableSensorFrame protocol and samples, performs inference, writes all output types, executes the generated Python parser, and reports the result directory.

`wireinfer benchmark` derives metrics from inferred results and ground truth for randomized `FixedTelemetry`, `VariableSensorFrame`, and `MixedMessageProtocol` families. Metrics may not be constants or fixture-name shortcuts.

## Command-line contract

The top-level commands are:

```text
wireinfer inspect INPUT
wireinfer infer INPUT
wireinfer validate SPEC INPUT
wireinfer generate SPEC
wireinfer demo
wireinfer benchmark
```

`infer` supports format, output, maximum samples, seed, direction, flow, framing hint, byte-order hint, checksum-search level, and explicit overwrite controls. Existing output is preserved unless `--overwrite` is supplied.

Exit status `0` means the requested operation completed. Validation/benchmark acceptance failure is `1`, argument parsing is `2`, operational/input/configuration failure is `3`, unsafe output conflict is `4`, unexpected internal failure is `70`, and keyboard interruption is `130`.

## Non-functional requirements

- Python 3.11+ using a `src` layout and an installable wheel/sdist.
- Standard-library-first runtime; no large ML framework or LLM dependency.
- Public API: `wireinfer.infer(samples, config)`.
- Typed public functions and core models; deterministic fixed-seed behavior.
- Bounded memory and runtime, with configurable caps and clear limit errors.
- No `eval`, execution of input, or unsafe pickle interchange.
- Local, self-contained HTML and generated source.
- Tests on Ubuntu/Python 3.11 and Ubuntu, Windows, and macOS/Python 3.12.

## Quantitative release gates

These are acceptance targets, **not current measured claims**. Actual commands, seeds, and results belong in `docs/PROGRESS.md`:

- clean supported raw streams: framing precision and recall at least `0.98`;
- roughly 1% noise/truncation/corruption: valid-frame recall at least `0.90`, without crashing and with unexplained data reported;
- mixed message sets: cluster purity at least `0.90`, with outliers and without collapsing everything into one cluster;
- core inference-code coverage at least `80%`;
- all valid generated-Python regression samples parse; truncated and checksum-invalid frames are rejected appropriately;
- all fixed seeds produce deterministic results.

## Out of scope for v0.1.0

- encryption breaking, key recovery, authentication bypass, or credential extraction;
- live sniffing, active discovery, packet transmission, mutation, injection, or exploit generation;
- arbitrary compression discovery;
- complete TCP application state machines;
- automatic deep recursive TLV recovery;
- GUI, hosted service, accounts, or database;
- LLM-dependent core inference;
- PCAPNG as a release requirement.

## Release acceptance

The local `v0.1.0` implementation is release-ready only when every M0–M8 item and the final review in `docs/PROGRESS.md` is complete, quantitative gates are measured from real runs, all supported commands work from an installed artifact, the required four-cell CI workflow is configured, and documentation describes shipped behavior without unverified examples. A hosted publication should additionally require that workflow to pass; an unobserved hosted run is never recorded as measured evidence.
