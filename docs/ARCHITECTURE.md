# WireInfer architecture

Status: implemented `0.1.0` architecture; final verification ledger in `PROGRESS.md`  
Last updated: 2026-08-20

## Overview

WireInfer is organized as a deterministic, bounded pipeline with structured data between stages. Core algorithms do not print, read CLI state, or emit reports directly. Presentation and code generation consume validated models.

```mermaid
flowchart LR
    A["Local input files"] --> B["Ingest and normalize"]
    B --> C["Frame raw streams"]
    C --> D["Cluster messages"]
    D --> E["Statistics and semantic candidates"]
    E --> F["Progressively align each message group"]
    F --> G["Boundary evidence"]
    G --> H["Field selection and Findings"]
    H --> I["ProtocolSpec builder"]
    I --> J["Spec validation against samples"]
    J --> K["JSON / terminal / Markdown / HTML"]
    J --> L["Python / Kaitai / Wireshark generators"]
```

Every arrow carries explicit Python values rather than implicit global state. A fixed configuration and seed determine sampling and tie-breaking.

The implemented inference metadata records this order:

```text
normalize -> frame -> cluster -> statistics -> semantic_candidates
          -> align -> boundaries -> field_selection -> spec
```

## Layers and dependency direction

The intended `src/wireinfer` layout is:

| Area | Responsibility | May depend on |
| --- | --- | --- |
| `models/` | Samples, findings, framing candidates, protocol/spec/result structures | standard library |
| `ingest/` | Hex-lines, JSONL, raw bytes, PCAP normalization and limits | models, errors/config |
| `framing/` | Fixed, sync-word, and length-field candidates plus scoring | models, config |
| `clustering/` | Bounded features, distance, deterministic clustering, outliers | models, config, alignment primitives when needed |
| `alignment/` | Pairwise global and progressive byte alignment | models/config only |
| `inference/` | Statistics, boundaries, role/checksum hypotheses and ranking | models, config, alignment output |
| `spec/` | Versioned schema, strict serialization, compatibility, expressions, references, and structural validation | models and the named checksum catalog |
| `validation.py` | Conservative sample parsing and structured validation reports | models, spec validation, checksum implementations |
| `codegen/` | Capability checks and Python/Kaitai/Lua source generation | validated spec |
| `report/` | Terminal, Markdown, and escaped self-contained HTML | models and validated spec/result |
| `synthetic/` | Seeded randomized protocol families, samples, corruption, ground truth | models/checksum primitives |
| `api.py` | Stable normalized-sample inference entry point | inference engine, not CLI presentation |
| `cli.py` | `argparse` command surface, path policy, exit mapping | public API, ingest/spec/generation/report entry points |

Dependencies point inward toward models and pure algorithms. Ingest does not call inference; inference does not import CLI or reports; generators do not infer missing semantics. The CLI composes ingest, inference, validation, reports, and generation. Cross-layer cycles are defects.

The runtime is standard-library-first. `setuptools` builds the package. Development-only tools include pytest, pytest-cov, Hypothesis, Ruff, mypy, and build.

## Core values

### Sample

A normalized sample owns immutable message bytes plus provenance: source, input index, optional timestamp/direction/flow, optional stream offset, and metadata/warnings. Ingest retains source ordering but algorithms must state when ordering is semantically used (for example, counter inference).

### Finding

A finding is a ranked hypothesis, not free-form report text. It contains a byte range or expression, role/type/value hypothesis, confidence and named score components, evidence for and against, alternatives, coverage, and warnings. Evidence references stable sample or measurement identifiers rather than embedding every raw input repeatedly.

### FramingCandidate and Cluster

A framing candidate specifies its strategy and parameters, extracted frame ranges, unexplained ranges, warnings, and decomposed score. A cluster specifies membership, representatives, common prefix, length distribution, separation evidence, and outliers. Ranked candidates are retained instead of silently discarding every result except the top one.

### ProtocolSpec

The serialized specification is a versioned public contract. It describes framing, match rules, ordered message types and fields, dynamic-size expressions, validation/checksum rules, evidence/confidence references, generator compatibility, and limitations. The builder must insert `unknown` fields so each supported message layout covers every byte without overlap.

## Pipeline behavior

### 1. Ingest and normalize

Format-specific readers validate syntax and configured limits before producing `Sample` objects. Hex-lines and JSONL are message-oriented. UDP datagrams are message-oriented. A raw-binary file is tagged as one unresolved stream so the inference engine invokes framing. PCAP TCP data is reconstructed independently per direction into one or more contiguous stream runs, tagged unresolved, and independently passed through the same bounded framing engine while retaining TCP provenance.

PCAP parsing is classic-PCAP, Ethernet, IPv4, UDP/TCP only. TCP reconstruction reorders sequence-numbered segments, deduplicates byte-identical overlaps, and splits at gaps, conflicting overlaps, or wrap ambiguity. It does not reassemble IP fragments or fabricate absent bytes.

### 2. Frame

Candidate producers enumerate only a configured finite search space. Scoring is a pure comparison of measured features. The engine returns multiple candidates in a deterministic order using explicit tie-break keys. Unconsumed spans remain attached to results.

### 3. Cluster and align

Feature extraction is bounded per sample. Canonical byte ordering and leader clustering make assignments deterministic. A pair-comparison budget triggers a disclosed bounded proxy rather than an unlimited all-pairs matrix; singleton or distant records become outliers. Pairwise alignment uses byte-level global alignment with fixed diagonal/up/left tie-breaking and matrix-size limits. Center-star progressive alignment uses a deterministic evenly spaced representative subset when capped, maps remaining samples back to the profile, and tracks gaps as `None` rather than as byte values.

The end-to-end pipeline progressively aligns every message group within one aggregate `max_alignment_cells` budget. If the remaining budget cannot safely align a group, the group falls back to absolute-offset signals with an explicit warning and recorded reason. Aligned-column entropy and gap-ratio transitions are projected onto representative message offsets and combined with semantic/statistical boundary evidence.

### 4. Infer fields

Aligned-column measurements lead to boundary proposals. Semantic detectors return independent findings; a ranker resolves conflicts without erasing alternatives. Layout construction uses a deterministic interval policy and fills gaps with `unknown`.

### 5. Build and validate a spec

The builder converts accepted hypotheses into a versioned `ProtocolSpec`. `wireinfer.spec` supplies a Draft 2020-12 schema, canonical dump/load, exact-version and unknown-member rejection, a checked expression grammar, and structural/reference/checksum/static-coverage diagnostics. No input expression is passed to `eval` or `exec`.

`wireinfer.validation` then parses samples conservatively and records per-sample fields, categorized failures, consumed/unconsumed bytes, aggregate coverage, and outliers. Explicit raw data types preserve bytes even for a tentative numeric role. Explicit multi-byte numeric types require a known field/protocol byte order; validation does not guess one.

### 6. Generate and report

Generators first compare spec features with their declared capability set. They either emit safe, reviewable source or return a precise incompatibility; they never pretend to support a construct. Reports render escaped and summarized model data. The single-file HTML contains no CDN or server dependency.

## Determinism

All potentially randomized operations receive an explicit seed from configuration. Stable input order, stable identifiers, sorted candidate enumeration, defined tie-breakers, and canonical JSON serialization prevent hash iteration or platform order from changing results. Benchmarks record seed and configuration alongside metrics.

## Resource controls

Limits are checked as early as practical and carried in a central configuration. The model includes at least:

- input file bytes, JSONL line bytes, sample count, sample bytes, and total normalized bytes;
- raw-stream candidate count and minimum/maximum frame length;
- alignment sequence length, alignment cells, aligned samples, and progressive representatives;
- maximum pair comparisons and clustering representatives;
- checksum algorithms, ranges, parameter combinations, and candidate count;
- report sample previews and embedded-byte budget.

Limit failures identify the observed value, configured bound, and the relevant option. Sampling is disclosed in warnings and results.

## Error model

Library code raises typed WireInfer errors for invalid input, limits, invalid specifications, unsupported generator features, unsafe output conflicts, and internal invariant failures. CLI code maps them to concise messages and stable non-zero statuses. It never swallows an internal error as an empty successful result.

Warnings represent recoverable uncertainty: TCP gaps, partial PCAP support, truncated candidates, sampling, outliers, low evidence, or generator feature loss that the user explicitly permits.

## Filesystem and output safety

- Inputs are opened read-only.
- Output paths are resolved by CLI policy and are not overwritten without `--overwrite`.
- Multi-file output is staged so a failure does not leave a misleading complete-looking result where practical.
- Input strings and bytes are escaped before HTML, Markdown, Python, YAML, or Lua rendering.
- Specs are parsed as strict current-version data; dynamic positions/ranges/rules use an AST-checked whitelist and explicit evaluator, never `eval` or `exec`.

## Extension points

New ingest formats implement the normalized-sample contract and limits. New inference detectors emit ordinary findings and register bounded configuration. New checksum families declare parameters and search cost. New generators declare a supported spec-feature set. Each extension requires deterministic unit tests, randomized tests when algorithmic, negative/limit tests, and documentation updates.

## Verification boundary

This document describes the current source architecture. It does not by itself prove release metrics, cross-platform execution, or hosted CI. `docs/PROGRESS.md` records exact commands and results. If source and this architecture diverge, update the decision log and this document in the same change rather than describing planned code as shipped code.
