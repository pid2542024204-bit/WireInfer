# Contributing to WireInfer

Contributions are welcome when they keep WireInfer deterministic, evidence-backed, bounded, passive, and compatible with Apache License 2.0.

## Before you start

Read [AGENTS.md](AGENTS.md), [the product specification](docs/PRODUCT_SPEC.md), [architecture](docs/ARCHITECTURE.md), [inference methods](docs/INFERENCE_METHODS.md), [ProtocolSpec 1.0](docs/PROTOCOL_SPEC.md), and [limitations](docs/LIMITATIONS.md). Check [the progress ledger](docs/PROGRESS.md) for current verification evidence rather than assuming a roadmap item or test name proves an acceptance gate.

For a public API, schema, algorithm, dependency, or security-boundary change, explain the problem, evidence, compatibility impact, and bounded approach in the issue or pull request. Do not include traffic, device identifiers, credentials, proprietary specifications, or captures unless you own them, have permission to publish them, and document provenance. Seeded synthetic data is preferred.

## Development setup

WireInfer requires Python 3.11 or newer:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
wireinfer --help
```

On Windows, activate with `.venv\Scripts\activate`. The development extra provides pytest, pytest-cov, Hypothesis, Ruff, mypy, and build.

## Work in focused changes

1. Inspect the current files and preserve unrelated/uncommitted work.
2. Add or update a meaningful test that demonstrates the behavior or regression.
3. Implement a coherent bounded change without fixture-name, seed, magic-value, or expected-offset special cases.
4. Run focused tests while iterating, then every relevant full gate.
5. Update user, method, schema, decision, limitation, progress, and changelog documents when the behavior changes.
6. Keep private captures, transient artifacts, generated caches, and failure experiments out of the repository.

Do not weaken an acceptance threshold, silently sample, collapse all messages into one cluster, drop unexplained bytes, or turn a low-confidence hypothesis into a fact to make a test pass. Preserve failing seeds and fix the implementation.

## Required checks

From the repository root:

```bash
wireinfer --help
pytest
ruff check .
ruff format --check .
mypy src
python -m build
```

Before a release or a change to CLI orchestration, reports, validation, generation, or synthetic data, also run from a fresh output path:

```bash
wireinfer demo --output .artifacts/demo
wireinfer validate .artifacts/demo/spec.json .artifacts/demo/samples.hex
wireinfer benchmark --seed 20260820 --sample-count 48
```

Do not copy target thresholds into the progress ledger as results. Record the actual command, version/configuration, seed, output, and failures. A benchmark returning exit code `1` is a measured acceptance failure and must remain visible until fixed and rerun.

## Testing expectations

### All changes

- Exercise success and relevant malformed, truncated, boundary, and resource-limit paths.
- Assert semantics, evidence, errors, and invariants—not merely that output is non-empty.
- Keep fixed-seed behavior platform-independent and independent of hash/filesystem order and wall-clock time.
- Use authorized, redistributable fixtures with documented provenance.
- Avoid network services, hardware, root privileges, and environment-specific paths.

### Inference algorithms

Add focused unit tests and randomized/property tests. Vary applicable magic bytes, offsets, widths, byte order, message lengths, counter start/wrap, payload values, ordering, checksum algorithm, corruption, and noise placement. Record a reproducible failing seed.

Every finding must retain named score components, support, contradictions, alternatives, coverage, and warnings. Layouts remain ordered and non-overlapping, and every unresolved byte remains an explicit `unknown`/opaque region.

### Inputs and PCAP

Test empty, malformed, invalid-UTF-8, odd hex, duplicate/unknown JSON members where applicable, oversized, truncated, and limit-boundary inputs. PCAP work must distinguish UDP datagrams from per-direction TCP stream runs and cover out-of-order segments, identical retransmissions, gaps, conflicting overlaps, snap-length truncation, unsupported link types, and PCAPNG rejection. Never fabricate missing TCP bytes.

### ProtocolSpec and validation

Treat serialized ProtocolSpec 1.0 as a public interface. Tests must cover deterministic round trips, duplicate JSON keys, exact version rejection, unknown members, malformed tagged bytes, non-finite numbers, safe expression grammar, reference/coverage/checksum errors, and structured sample failures.

Do not use `eval`, `exec`, pickle, or a general Python interpreter for a spec expression. Explicit raw numeric hypotheses must remain bytes when endian is unresolved; explicit multi-byte numeric decoding must not guess byte order.

### Parsers and generators

Execute generated Python code against valid, truncated, magic-invalid, length-invalid, and checksum-invalid samples. Assert exact raw preservation and no out-of-bounds reads. Parse/snapshot Kaitai and Lua output as appropriate, and test explicit rejection of unsupported target features. Capability checks precede file creation.

### Reports and CLI

Reports must escape untrusted strings and summarize bounded previews rather than embedding unlimited sample data. Test staged output, overwrite refusal, unsafe broad/symlink targets, exit codes, and cleanup on partial failure. Documentation examples must come from current behavior and must not invent metrics, screenshots, or transcripts.

## Style and public interfaces

- Public functions and core models require type annotations.
- Core algorithms remain independent of CLI and report presentation.
- Thresholds and limits belong in immutable configuration, with clear failure messages.
- Prefer explicit dataclasses and JSON-safe public structures.
- Error messages explain what failed, where, and how to correct it.

The stable top-level API is:

```python
result = wireinfer.infer(samples, config)
```

Documented module APIs include `wireinfer.ingest`, `wireinfer.models`, `wireinfer.spec`, `wireinfer.validation`, `wireinfer.codegen`, and `wireinfer.report`. Changes to exported names or semantics require compatibility review, tests, documentation, and a changelog entry.

## Changing ProtocolSpec

A serialized specification is a public artifact. Any change requires:

- a schema-version decision and explicit accept/reject/migration behavior;
- schema, deterministic round-trip, and invalid-document tests;
- static/sample validation and expression-safety review;
- Python, Kaitai, and Wireshark capability review;
- updates to `docs/PROTOCOL_SPEC.md`, `docs/DECISIONS.md` when architectural, and `CHANGELOG.md`.

Never silently reinterpret an existing key, byte range, byte order, size expression, checksum definition, validation rule, or field role. Unknown members and unsupported versions remain errors unless a documented new schema version changes that policy.

## Pull request checklist

- [ ] The change stays within passive, authorized offline analysis.
- [ ] Tests cover meaningful success, error, corruption, and limit paths.
- [ ] Algorithm tests vary structure and retain reproducible seeds.
- [ ] Findings retain evidence/alternatives and layouts retain unknown bytes.
- [ ] API/schema/generator compatibility was reviewed.
- [ ] Relevant checks pass and actual results are reported honestly.
- [ ] Documentation and changelog match the current source.
- [ ] New data/code is redistributable and its provenance is clear.

## Security issues

Do not disclose exploit details or sensitive captures in a public issue. Follow [SECURITY.md](SECURITY.md) to request a private reporting channel.
