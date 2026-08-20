# WireInfer contributor instructions

## Project goal

WireInfer is an offline binary-protocol inference and parser-generation tool. It must produce reproducible, explainable hypotheses from user-supplied traffic and preserve bytes that it cannot explain. It is not an exploitation, active-probing, credential-recovery, or decryption tool.

## Repository responsibilities

- `src/wireinfer/`: installable library, CLI, inference pipeline, generators, and reports.
- `tests/`: unit, integration, property, and regression tests. Test code must not leak into production behavior.
- `examples/`: small, redistributable sample inputs and their documented provenance.
- `docs/`: product, architecture, method, schema, decision, limitation, and progress records.
- `.github/workflows/`: portable, least-privilege CI.

Keep CLI/report presentation separate from core algorithms. Keep thresholds and resource limits in configuration rather than scattering constants through algorithms.

## Development commands

Use Python 3.11 or newer from the repository root:

```bash
python -m pip install -e ".[dev]"
wireinfer --help
pytest
ruff check .
ruff format --check .
mypy src
python -m build
```

Before completing a change, run all checks relevant to the touched code. Before a release, run every command above plus the demo and validation acceptance path documented in `docs/PROGRESS.md`.

## Inference rules

- Every inference must distinguish observed facts, derived measurements, hypotheses, and unsupported guesses.
- Findings must include supporting evidence, contradictions, alternatives, sample coverage, warnings, score components, and an explainable confidence score. Confidence is not a calibrated probability.
- Field layouts must be non-overlapping and cover every byte. Use `unknown` for unresolved regions.
- Never special-case a fixture name, fixed magic value, field offset, or expected test seed.
- New or materially changed algorithms require randomized/property tests with varied magic, offsets, widths, byte order, lengths, ordering, and corruption where applicable.
- Searches and pairwise work must have explicit bounds. Preserve deterministic results for a fixed seed.
- Do not lower, remove, or weaken acceptance metrics to hide a regression. Record failing seeds and improve the implementation.

## ProtocolSpec compatibility

Treat serialized `ProtocolSpec` files as a public interface. Changes require schema-version and generator-compatibility review, migration or explicit rejection behavior, round-trip tests, validation tests, and updates to `docs/PROTOCOL_SPEC.md` and `CHANGELOG.md`. Never silently reinterpret an existing field.

## Safety and documentation

Only read local inputs supplied by the user. Do not add live capture, active connections, packet transmission, authentication bypass, exploit generation, or unbounded parsing. Escape untrusted values in generated reports and generated source. Keep `docs/PROGRESS.md` factual: include commands actually run, their results, and unresolved gaps; never invent benchmark or coverage numbers.
