# WireInfer

> Infer binary protocols from raw traffic and generate executable parsers.

WireInfer is a Python 3.11+ offline binary-protocol inference tool. It reads local traffic that you own or are authorized to analyze, ranks evidence-backed framing and field hypotheses, preserves unexplained bytes, writes a versioned `ProtocolSpec`, and generates passive parsers for Python, Kaitai Struct, and Wireshark Lua.

WireInfer does not claim to recover every protocol automatically. Its confidence values are deterministic heuristic scores, not calibrated probabilities. Conflicting evidence and alternative hypotheses remain visible, and unresolved regions remain `unknown` or opaque `payload` bytes.

The `0.1.0` implementation and local release gates are complete. Exact commands, measured benchmark values, coverage, demo validation, and the known above-scope noise counterexample are recorded in [docs/PROGRESS.md](docs/PROGRESS.md); this README does not duplicate volatile measurements or substitute targets for results.

## Quick start

Create an isolated environment and install the package with development tools:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
wireinfer --version
wireinfer --help
```

On Windows, activate with `.venv\Scripts\activate`.

Run the complete seeded demonstration without supplying traffic:

```bash
wireinfer demo --output .artifacts/demo
```

The command creates synthetic samples, infers a specification, writes both reports and all three generator targets, validates the inferred specification, imports the generated Python parser, parses every valid generated sample, and checks rejection of a truncated and checksum-corrupted frame. It refuses to replace an existing output directory unless `--overwrite` is explicit.

The demo directory has this shape; Kaitai and Lua basenames are derived from `protocol_name`:

```text
.artifacts/demo/
├── samples.hex
├── spec.json
├── result.json
├── validation.json
├── report.md
├── report.html
└── generated/
    ├── python/
    │   └── parser.py
    ├── kaitai/
    │   └── inferred_protocol.ksy
    └── wireshark/
        └── inferred_protocol.lua
```

Open `report.html` directly in a browser; it is a local, self-contained file with no CDN or server dependency. `report.md` is suitable for attaching to a GitHub issue. `result.json` contains the structured findings and `spec.json` is the strict ProtocolSpec 1.0 interchange document.

## Analyze a hex-lines file

Create `samples.hex`. Each non-empty data line is one message; spaces and colons are allowed, hexadecimal is case-insensitive, and `#` starts a comment.

```text
# Locally obtained, authorized samples
aa 55 08 01 00 10 41 42
AA:55:08:01:00:11:43:44
aa55080200124546
```

Inspect only observed input properties:

```bash
wireinfer inspect samples.hex --format hex-lines
```

Run inference with a reproducible seed:

```bash
wireinfer infer samples.hex \
  --format hex-lines \
  --output out/demo \
  --seed 0
```

An inference output contains:

```text
out/demo/
├── spec.json
├── result.json
├── report.md
├── report.html
└── generated/
    ├── python/parser.py
    ├── kaitai/<protocol_name>.ksy
    └── wireshark/<protocol_name>.lua
```

Small or homogeneous data can establish observations but may not distinguish counters, enums, length fields, strings, or checksums. Review warnings, alternatives, and field coverage before treating a hypothesis as a protocol rule.

## Supported local inputs

The CLI accepts `--format auto`, `hex-lines`, `jsonl`, `binary`, or `pcap`. Automatic detection uses an unambiguous PCAP magic or a conventional filename suffix; otherwise pass the format explicitly.

| Format | CLI value | Boundary behavior |
| --- | --- | --- |
| Hex-lines | `hex-lines` | One non-empty data line is one message. Blank lines and comments are ignored. |
| JSON Lines | `jsonl` | One JSON object with a required hex `data` value is one message; `timestamp`, `direction`, and `flow` are optional. |
| Raw stream | `binary` | The bounded file is retained as one unresolved stream, then fixed-length, repeated-sync, and conventional 1/2/4-byte length candidates are ranked. |
| Classic PCAP | `pcap` | Ethernet/IPv4 UDP payloads become messages. TCP is reconstructed independently per direction into contiguous runs, then each unresolved run is framed independently; gaps or conflicting overlaps split runs and produce warnings. |

Example JSONL:

```json
{"data":"aa55080100104142","timestamp":1720000000.125,"direction":"tx","flow":"device-1"}
{"data":"aa55080100114344","direction":"rx","flow":"device-1"}
```

```bash
wireinfer infer records.jsonl --format jsonl --output out/jsonl
wireinfer infer capture.bin --format binary --output out/raw
wireinfer infer capture.pcap --format pcap --output out/pcap
```

PCAP support is deliberately narrow: classic PCAP, Ethernet (`DLT_EN10MB`), IPv4, UDP, and TCP. PCAPNG, IPv6, non-Ethernet link types, IP-fragment reassembly, live capture, and a complete TCP/application state machine are not supported. Missing TCP bytes are never fabricated. See [limitations](docs/LIMITATIONS.md) for the full boundary.

## Six CLI workflows

```bash
wireinfer inspect INPUT
wireinfer infer INPUT
wireinfer validate SPEC INPUT
wireinfer generate SPEC
wireinfer demo
wireinfer benchmark
```

- `inspect` reports format, counts, lengths, directions, flows, timestamp availability, printable-text ratio, entropy, and ingest warnings without inferring a protocol.
- `infer` accepts `--format`, `--output`, `--max-samples`, `--seed`, `--direction`, `--flow`, `--framing-hint`, `--byte-order-hint`, `--checksum-search`, and `--overwrite`.
- `validate` strictly loads a current-version spec, re-parses samples, and reports success rate, unconsumed bytes, length/magic/checksum failures, field coverage, and outliers. `--json-output` writes the structured report.
- `generate` accepts `--target python`, `kaitai`, `wireshark`, or `all`. Every target runs a capability check before writing source.
- `demo` accepts `--seed`, `--sample-count`, `--output`, and `--overwrite`.
- `benchmark` derives framing, clustering, field, role, checksum, generated-parser, runtime, and sample-scale metrics from seeded synthetic truth. Run it directly; measured values are not hard-coded in this document.

```bash
wireinfer benchmark --seed 20260820 --sample-count 48
```

Use `--verbose` for bounded detail and `--debug` to include exception types in unexpected-error messages. Argument errors use exit code `2`; operational failures use `3`; unsafe output conflicts use `4`; validation or benchmark acceptance failures use `1`; unexpected internal failures use `70`.

## Validate and regenerate

Validate a specification against independent samples:

```bash
wireinfer validate out/demo/spec.json samples.hex --format hex-lines --verbose
```

Generate all targets into a new directory:

```bash
wireinfer generate out/demo/spec.json --target all --output generated
```

Generators reject valid ProtocolSpec features that their target cannot express; they do not silently flatten unsupported dynamic structure. The generated Python parser is self-contained and uses only the standard library. Generated source is reviewable parser code, not an active client, fuzzer, or security guarantee.

## Python API

The stable top-level entry point accepts normalized `Sample` values or bytes-like messages:

```python
import wireinfer

samples = [
    bytes.fromhex("aa55080100104142"),
    bytes.fromhex("aa55080100114344"),
    bytes.fromhex("aa55080200124546"),
]
config = wireinfer.InferenceConfig(seed=0)
result = wireinfer.infer(samples, config)

assert result.protocol_spec is not None
```

Documented supporting APIs live in:

- `wireinfer.ingest` for bounded local input readers;
- `wireinfer.models` for `Sample`, `Finding`, `ProtocolSpec`, and related dataclasses;
- `wireinfer.spec` for schema access, strict deterministic load/dump, and static spec validation;
- `wireinfer.validation` for structured sample validation reports;
- `wireinfer.codegen` for capability checks and parser generation;
- `wireinfer.report` for terminal, Markdown, and self-contained HTML rendering.

ProtocolSpec is a public serialized contract. Unknown versions and unknown members are rejected. Dynamic expressions use a small checked grammar; input text is never evaluated as Python. See [docs/PROTOCOL_SPEC.md](docs/PROTOCOL_SPEC.md).

## Interpreting results

Every finding distinguishes observed facts, derived measurements, hypotheses, and unsupported guesses. It records named score components, support and contradiction evidence, alternatives, sample coverage, and warnings. A `0.9` confidence means “ranked strongly by the documented heuristic,” not “90% probability of correctness.”

For multi-byte fields, WireInfer does not guess an unresolved byte order. An explicitly raw representation (`bytes`, `raw`, or `bytearray`) remains raw bytes even if its semantic role is numeric; an explicitly numeric representation with unknown byte order produces a validation/generation diagnostic. Unknown bytes are not discarded.

Read [inference methods](docs/INFERENCE_METHODS.md), [ProtocolSpec 1.0](docs/PROTOCOL_SPEC.md), and [limitations](docs/LIMITATIONS.md) before deploying a generated parser.

## Safety boundary

Use WireInfer only with data you own or have explicit authorization to analyze. It reads local files and generates passive parsing/validation source. It does not capture live traffic, connect to devices, transmit or mutate packets, recover keys or credentials, bypass authentication, or generate exploitation logic. Reports and generated artifacts may contain traffic-derived values; protect them like the input capture.

See [SECURITY.md](SECURITY.md) for private vulnerability reporting and operational guidance.

## Develop and test

```bash
wireinfer --help
pytest
ruff check .
ruff format --check .
mypy src
python -m build
```

Before release or orchestration changes, also run the demo and validate its generated samples. Randomized algorithm changes must retain reproducible failing seeds and must not weaken acceptance thresholds. See [CONTRIBUTING.md](CONTRIBUTING.md), [AGENTS.md](AGENTS.md), and the factual [progress ledger](docs/PROGRESS.md).

## License

WireInfer is licensed under the [Apache License 2.0](LICENSE).
