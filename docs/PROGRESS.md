# WireInfer progress ledger

Snapshot date: 2026-08-20  
Overall state: **WireInfer `0.1.0` implementation and local release gates complete**

This ledger records actual commands and measured results. Target values were never copied into result cells. A hosted GitHub Actions execution is not claimed; the required least-privilege matrix and commands were parsed and inspected locally.

## Milestone summary

| Milestone | Status | Implemented result and release decision |
| --- | --- | --- |
| M0 — initialization | Complete | Python 3.11+ `src`/setuptools package, installed six-command argparse CLI, Apache-2.0, governance/docs, development gates, and CI workflow. Runtime is standard-library-first. |
| M1 — inputs/models | Complete | Structured immutable models; bounded hex-lines, JSONL, raw binary, and classic Ethernet/IPv4 PCAP UDP/TCP; actionable errors and `inspect`. TCP gaps/conflicts split runs; unresolved runs enter framing independently. |
| M2 — framing | Complete | Deterministic bounded fixed, repeated 1–4-byte sync, and 1/2/4-byte length candidates, decomposed scores, multiple ranked candidates, and unexplained ranges. Clean/noisy gates passed. |
| M3 — clustering/alignment | Complete | Explainable deterministic clustering/outliers plus end-to-end progressive alignment under aggregate comparison/cell/output limits; aligned entropy/gap transitions contribute boundary evidence. Purity gate passed. |
| M4 — fields/semantics | Complete | Column/boundary statistics; constant/magic, enum/type, length, counter, integer, timestamp, string, padding, checksum; complete raw-preserving layouts and structured findings. Measured boundary/role/checksum results recorded below. |
| M5 — spec/validation | Complete | ProtocolSpec 1.0 Draft 2020-12 schema, canonical strict JSON, exact-version/unknown-key rejection, safe expression interpreter, references/checksums/coverage validation, structured sample reports, and CLI validate. |
| M6 — generators | Complete | Capability-gated Python, Kaitai, and Wireshark output; generated Python executes on all valid demo samples and rejects truncation/checksum corruption. |
| M7 — reports/demo/benchmark | Complete | Terminal/Markdown/self-contained HTML, staged infer, seeded end-to-end demo, and truth-derived benchmark over all three protocol families. |
| M8 — hardening/release | Complete | Randomized/negative/resource/security tests, 85.76% package and 89% core-inference-subset coverage, full static/build gates, clean wheel-only smoke test, exact CI matrix, version/changelog/README, and final review. |

## M0–M8 implementation decisions

### M0 — package and command boundary

- Python `>=3.11`, setuptools, `src/wireinfer`, and the installed `wireinfer` entry point are the package contract.
- Runtime code uses the standard library; pytest, pytest-cov, Hypothesis, Ruff, mypy, and build are development-only dependencies.
- CLI uses six `argparse` subcommands, stable exit categories, and staged/non-destructive multi-file output.
- CI uses read-only repository permission and no hardware, live capture, root access, private input, or service dependency.

### M1 — normalized local input

- `Sample` retains bytes, source/index, optional timestamp/direction/flow, stream offset, and metadata.
- Hex-lines and JSONL are message-oriented. Raw binary is an unresolved stream and triggers framing.
- Classic-PCAP support is Ethernet/IPv4 UDP/TCP. UDP payloads are messages. TCP is reconstructed per direction; identical overlaps are deduplicated, gaps/conflicts split unresolved runs, and every run is framed independently with offsets/flow/direction retained. PCAPNG and IP-fragment reassembly remain unsupported.
- File, line, JSON, sample, total-byte, packet, flow, TCP segment, and reconstructed-stream limits fail before unsafe growth.

### M2 — deterministic framing search

- Fixed candidates start at offset zero and require at least three complete frames.
- Sync search uses repeated non-overlapping 1–4-byte words and preserves unexplained spans.
- Length search covers offsets 0–8, widths 1/2/4, both endians, finite non-negative adjustments/sync contexts, and a candidate cap.
- Scores, selected frame ranges, contradictions, and unconsumed stream bytes remain structured and deterministic.

### M3 — bounded grouping and alignment

- Clustering uses explicit length/prefix/positional/edit contributions, deterministic ordering/ties, a cluster cap, pair-comparison budget, and outliers.
- Pairwise/global and center-star progressive alignment use deterministic traceback/representatives and explicit sequence/cell/output limits; a gap is `None`, never byte zero.
- The inference pipeline aligns every message group under one aggregate `max_alignment_cells` budget, projects aligned entropy/gap transitions to representative offsets, records cells/gap columns/strong boundaries, and warns with a reason if a group must skip alignment.

### M4 — evidence-backed field selection

- Detectors emit hypotheses with confidence components, supporting/contradicting evidence, alternatives, coverage, and warnings.
- The pipeline order is `normalize -> frame -> cluster -> statistics -> semantic_candidates -> align -> boundaries -> field_selection -> spec`.
- Selected intervals are ordered/non-overlapping. Remaining static bytes become raw `unknown`/`payload`; variable tails use restricted `message_length` expressions.
- Unknown byte order is never guessed. Explicit raw numeric hypotheses remain bytes.

### M5 — strict ProtocolSpec and validation

- `schema_version` is exactly `1.0`; Draft 2020-12 schema data is installed without network lookup.
- Strict loading rejects duplicate/unknown members, unsupported versions, invalid UTF-8/JSON/hex/tagged bytes, non-finite numbers, unsafe expressions, and broken references/checksum/static coverage.
- Position/range/rule expressions use an AST whitelist with text/node/integer limits and explicit interpretation—never `eval` or `exec`.
- Dynamic coverage, dispatch, fields, constants/rules, lengths/sync, and named checksums are validated per sample. Reports retain raw parsed fields, failure categories, consumed bytes, coverage, and outliers.

### M6 — capability-gated passive generation

- Every target revalidates its complete subset before output.
- Python output is standalone standard-library code with dispatch, bounds, exact length, constant/magic, checksum, and raw-frame preservation.
- Kaitai and Wireshark emit only representable subsets. Unsupported constructs fail explicitly.
- Generated artifacts parse and validate; they never capture, transmit, mutate, probe, exploit, or recover credentials.

### M7 — presentation and executable acceptance

- Inference writes canonical spec/result JSON, escaped/summarized Markdown and single-file HTML, and all generator targets under a staged output directory.
- Demo generates seeded VariableSensorFrame samples, re-ingests hex, infers, reports, generates all targets, validates the spec, imports the Python parser, parses valid samples, and checks truncated/checksum-corrupt rejection.
- Benchmark generates FixedTelemetry, VariableSensorFrame, and MixedMessageProtocol and derives every metric from predictions and ground truth.

### M8 — release controls

- Randomized/property, corruption, malformed-input, resource, serialization, expression, generated-parser, report-escaping, output-path, determinism, and integration tests are present.
- The workflow matrix is exactly Ubuntu/Python 3.11, Ubuntu/Python 3.12, Windows/Python 3.12, and macOS/Python 3.12, using `actions/checkout@v7` and `actions/setup-python@v7`.
- Wheel and sdist build cleanly; a fresh `/tmp` environment with only the built wheel installed completes help, the 48-sample demo, and validation.

## Actual command log

Commands were run from the repository root on 2026-08-20 unless noted.

| Command/check | Result | Evidence |
| --- | --- | --- |
| Read the supplied 1,238-line goal objective in bounded ranges | Pass | All product, milestone, metric, safety, documentation, and completion requirements were used for implementation/review. |
| `.venv/bin/wireinfer --help` and every one of the six `<command> --help` paths | Pass | The documented command/flag surface was copied from the current parser. |
| `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 .venv/bin/python -m pytest -q` | Pass | `278 passed in 12.24s`. |
| Coverage run with `-p pytest_cov --cov=wireinfer` | Pass | `278 passed in 104.54s`; total coverage `85.76%`; required `80.0%` reached. |
| `.venv/bin/coverage report --include='src/wireinfer/framing/*,src/wireinfer/clustering/*,src/wireinfer/alignment/*,src/wireinfer/inference/*,src/wireinfer/api.py'` | Pass | The same full-suite coverage data reports `2360` statements, `192` missed, branch-aware aggregate `89%` for the core inference subset. |
| `.venv/bin/ruff format --check . && .venv/bin/ruff check .` | Pass | `102 files already formatted`; `All checks passed!`. |
| `.venv/bin/mypy src` | Pass | `68 source files`, zero issues. |
| `.venv/bin/python -m build` from a clean build output | Pass | Isolated wheel and source-distribution build completed successfully from the stable source tree. |
| Fresh `/tmp` virtual environment; install only built wheel; run import/version/help, demo, validate, benchmark, and protected-path check | Pass | Import resolved from `site-packages`; 48-sample demo and `48/48` validation passed; benchmark passed; attempted overwrite of a protected input directory exited `4` and its input hash did not change. |
| `.venv/bin/wireinfer demo --output .artifacts/demo --overwrite` | Pass | Regenerated full sample/spec/result/validation/report and Python/Kaitai/Wireshark artifact tree. |
| `.venv/bin/wireinfer validate .artifacts/demo/spec.json .artifacts/demo/samples.hex` | Pass | `48/48`; parse success `1.0`; unconsumed, length, magic, and checksum failures all `0`; field coverage `1.0`. |
| Generated demo Python parser acceptance | Pass | Valid-sample rate `1.0`; truncated and checksum-corrupted frames rejected. |
| `.venv/bin/wireinfer benchmark --seed 20260820 --sample-count 48` | Pass | Exact metrics in the next table; emitted noise ratio `0.0092`; runtime `1.5483s` for this stable-source run. |
| Parse `.github/workflows/ci.yml` and assert required tuples | Pass | Exact four-cell OS/Python matrix; local structure check, not a claimed hosted execution. |
| Strictly load the JSON example in `docs/PROTOCOL_SPEC.md` | Pass | Returned `example_protocol`, schema `1.0`, with three fields. |
| Check repository-local links and fenced-code balance in all required Markdown | Pass | 12 Markdown files checked; no missing local target or unbalanced fence. |

## Quantitative acceptance results

Default benchmark: seed `20260820`, `48` samples per family.

| Metric | Release target | Measured result | Status |
| --- | ---: | ---: | --- |
| Clean-stream framing precision | `>= 0.98` | `1.0000` | Pass |
| Clean-stream framing recall | `>= 0.98` | `1.0000` | Pass |
| Valid-frame recall near 1% noise/corruption | `>= 0.90` | `1.0000` at `20/2179 = 0.9179%` inserted noise bytes (reported as `0.0092`) | Pass |
| Mixed-message cluster purity | `>= 0.90` | `1.0000` | Pass |
| Field-boundary precision | Report actual | `0.8310` | Recorded |
| Field-boundary recall | Report actual | `0.8310` | Recorded |
| Field-boundary F1 | Report actual; seed-`7001` regression asserts `>= 0.90` | `0.8310` in the default CLI aggregate | Recorded |
| Semantic-role accuracy | Report actual; seed-`7001` regression asserts `>= 0.80` | `0.8310` in the default CLI aggregate | Recorded |
| Checksum detection rate | supported families detected | `1.0000` | Pass |
| Generated Python valid-sample success | `100%` | `1.0000` | Pass |
| Core inference subset coverage | `>= 80%` | `89%` across API/framing/clustering/alignment/inference | Pass |
| Tested-package coverage | Configured CI gate `>= 80%` | `85.76%` across `wireinfer` | Pass |
| Benchmark runtime | Record actual | `1.5483s` | Recorded |
| Peak sample count | Record actual | `48` | Recorded |

The CLI benchmark's acceptance policy gates framing precision/recall, a positive noise-byte ratio no greater than `1.1%`, noisy recall, purity, checksum detection, and generated-parser success; all passed. Noise insertion uses a deterministic byte budget derived from clean-stream length and reports the realized byte ratio. This replaced a per-frame probability that could realize only about `0.14%` stream noise and therefore did not exercise the stated roughly-1% envelope. The product objective requires field-boundary and semantic metrics to be reported but does not assign them numeric release thresholds. The integration regression uses seed `7001` with `24` samples per family and independently asserts field F1 `>= 0.90` and semantic accuracy `>= 0.80`; the passing full suite verifies that configuration. The default seed-`20260820`, 48-sample aggregate is a different measured run, and its field F1 `0.8310` remains disclosed rather than hidden or relabeled.

### Known above-scope noise counterexample

The noisy acceptance run inserted `20` bytes into `2179` clean bytes (`0.9179%`) and achieved recall `1.0000`. A retained stress case, `MixedMessageProtocol` seed `6`, realized approximately `1.799%` noise/corruption and valid-frame recall fell to `0.7667`. That rate is above the approximately 1% acceptance envelope; it does not invalidate the measured gate, but it documents degradation and remains a reproducible improvement target. The threshold was not lowered and the counterexample was not removed.

## Final review ledger

- [x] All six CLI commands and installed-wheel behavior verified.
- [x] Demo closes generation → inference → reports → all generators → spec/parser validation from a fresh path.
- [x] Required framing/clustering/checksum/parser metrics meet unchanged targets; non-gated field metrics and the above-scope counterexample are disclosed.
- [x] Unknown bytes and unresolved-endian behavior remain conservative across spec validation and generation.
- [x] Malformed, truncated, corrupt, duplicate, noisy, and resource-limit inputs fail safely in the suite.
- [x] Randomized tests and source review found no fixture/seed/magic/offset special case or unbounded core search.
- [x] Full tests, coverage, Ruff, format, mypy, build, and clean wheel installation pass.
- [x] Required least-privilege four-cell CI workflow is structurally valid; no unobserved hosted run is claimed.
- [x] README commands/output tree, architecture, methods, ProtocolSpec, limitations, changelog, contribution, and security docs match current source.
- [x] Output staging/path safety, HTML/source escaping, restricted expressions, generated bounds, and sensitive-data boundary reviewed.
- [x] Progressive alignment and independently framed PCAP TCP flows are integrated and covered by focused tests.

WireInfer `0.1.0` meets the documented local completion conditions. Future algorithm work must retain the seed-6 stress case, add stronger above-1% recovery where possible, and never weaken the existing acceptance thresholds to hide regressions.
