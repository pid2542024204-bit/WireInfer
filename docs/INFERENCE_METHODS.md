# Inference methods

Status: implemented `0.1.0` methods; measured release evidence is tracked in `PROGRESS.md`  
Last updated: 2026-08-20

## Interpretation of results

WireInfer uses deterministic heuristics and validation, not a trained probabilistic model. Results use four epistemic categories:

1. **Observed fact** — directly present in normalized input, such as sample length or byte value.
2. **Derived measurement** — reproducibly computed, such as entropy, covariance, or match ratio.
3. **Hypothesis** — an interpretation supported by measurements, such as a length field.
4. **Unsupported guess** — a label without sufficient evidence; it must not enter a `ProtocolSpec` as if established.

A finding's `confidence` is a bounded ranking score assembled from named score components. It is not a calibrated probability. Reports show evidence, contradictions, alternatives, coverage, warnings, configuration, and seed so a reviewer can reproduce and challenge the conclusion.

## Normalization and sample groups

All readers produce normalized `Sample` values. Hex-lines, JSONL, and UDP payloads are message-oriented. A raw-binary file is marked as one unresolved stream and is passed through framing before clustering. Classic-PCAP TCP segments are reconstructed independently per direction into contiguous runs, split at gaps/conflicts, marked unresolved, and independently passed through framing while retaining stream offsets, flow, direction, and warnings.

Direction and flow are retained. CLI filters can select one label before inference. Counter evidence follows the remaining sample order, so callers should filter unrelated flows/directions when ordering matters.

Before inference, WireInfer records sample counts, total bytes, length distribution, printable-byte ratio, and warnings. Optional filtering by direction or flow happens explicitly and is included in configuration/result metadata.

Empty sets, inputs beyond `max_samples`, oversized samples, and excessive total bytes are errors rather than silent omissions. Internal representative selection used by bounded clustering/alignment is deterministic and is surfaced through result evidence or warnings.

## Framing inference

Framing inference enumerates a finite, configured candidate space and retains multiple ranked candidates.

### Fixed-length candidates

Candidate frame sizes are tested from 2 bytes through a bounded maximum (and only while at least three complete frames exist), starting at stream offset zero. The engine measures complete-frame coverage, trailing residual bytes, frame count, positional prefix consistency, common-prefix width, and fundamental-period fit. Leading noise is handled by sync-word candidates, not by silently shifting every fixed-size candidate.

### Sync-word candidates

Repeated byte sequences of length 1–4 with at least three non-overlapping occurrences are proposed within the bounded stream. Candidates measure support, word specificity, interval/length consistency, relative support, prefix-boundary completeness, whether the first boundary starts at zero, and unexplained data. Longer specific words outrank common single bytes; strict prefixes that identify identical boundaries are suppressed.

### Length-field candidates

The search covers field offsets 0–8, widths 1, 2, or 4, big and little endian, adjustment values 0–24, and at most a bounded set of sync contexts. Implemented interpretations are:

- stored value is total frame length;
- stored value plus a small non-negative constant yields total frame length.

The parser walks from offset zero or accepted sync positions and rejects impossible, below-header, above-maximum, out-of-bounds, or non-progressing lengths. A viable candidate needs at least three frames and varying stored values. Measurements include valid-frame ratio, byte coverage, leftovers, length consistency/variation, magic context, recovery contradictions, field position, adjustment simplicity, and relative frame support. Search loops and retained candidates are finite.

### Ranking and output

Named normalized components include:

```text
coverage
valid frame ratio
leftover penalty
frame-count support
length consistency
magic consistency
false-boundary penalty
length-range validity
corruption-tolerance evidence
```

The configuration records component weights. Deterministic tie-breaks use simpler interpretation, fewer unexplained bytes, and a canonical parameter ordering. The result retains extracted frame offsets and unexplained spans for each leading candidate; it never turns discarded bytes into frames merely to improve recall.

## Message features and clustering

Feature extraction is explainable and bounded. Implemented features include:

- exact and bucketed message length;
- bounded prefix bytes and common-prefix length;
- per-position stability and variable-position masks;
- normalized byte histogram or entropy summaries;
- exact normalized Levenshtein distance, subject to comparison limits.

Distance is a weighted combination of normalized message-length difference, bounded prefix mismatch, variable-position-pattern difference, and exact normalized Levenshtein distance. No large clustering framework or opaque embedding is used. The baseline orders samples canonically and performs deterministic leader clustering. It respects `max_clusters`, records assignment/separation evidence, and marks distant assignments as outliers.

For large data sets, a configured pair-comparison budget replaces an unbounded all-pairs matrix. When that budget is exhausted, the implementation records the condition and switches to a bounded proxy distance rather than silently performing unlimited exact comparisons. A cluster result records membership/count, representatives, common prefix, length distribution, feature contributions that separate it, assignment evidence, separation evidence, and outliers. Purity in synthetic benchmarks is computed from ground truth and cannot be optimized by collapsing all records into one cluster.

## Byte alignment

Pairwise alignment uses Needleman–Wunsch or an equivalent byte-level global alignment. For sequences `a` and `b`, the dynamic program uses configured match, mismatch, and gap scores:

```text
D[i,j] = max(
  D[i-1,j-1] + byte_score(a[i-1], b[j-1]),
  D[i-1,j]   + gap_score,
  D[i,j-1]   + gap_score
)
```

Traceback tie-breaking prefers diagonal, then up, then left, so identical inputs and configuration produce identical alignments. Scores use two rows while traceback uses a byte matrix; a gap is represented by `None`, never a byte value. Sequence length, length-ratio, pair-cell, total-cell, and output-cell limits are checked before unsafe allocation or expansion.

Progressive multiple alignment uses a representative-based center-star strategy and maintains a distinct gap marker that cannot be confused with byte `0x00`. When `sample_size` is exceeded, a deterministic evenly spaced subset builds the profile and the remaining samples are mapped back to it. Mapping or resource failures become explicit warnings/errors rather than unbounded work.

The end-to-end selector calls progressive alignment for every message group within one aggregate `max_alignment_cells` budget. A completed alignment records column/gap counts and evaluated dynamic-programming cells. A group that exceeds the remaining budget is analyzed without alignment and carries an explicit skip reason and warning rather than triggering unbounded work.

## Column statistics and boundary proposals

The entropy/boundary components compute, for each present fixed-offset column:

- value frequencies and Shannon entropy;
- stability and change rate;
- gap ratio;
- printable ASCII/valid UTF-8 evidence;
- normalized adjacent-column covariance;
- printable and NUL ratios.

Boundary candidates combine stable/variable transitions, entropy and coverage discontinuities, printable transitions, weak adjacent covariance, supplied semantic-candidate endpoints, aligned-column entropy jumps, and alignment gap-ratio transitions. Alignment signals are projected into representative-message offsets. The end-to-end builder records supported boundaries/evidence, selects non-overlapping semantic candidates by interval/role priority, and fills all remaining ranges.

The end-to-end interval selector ranks compatible candidates by role priority and confidence, retains candidate-level alternatives in findings, and emits an ordered, non-overlapping layout. Any uncovered interval becomes raw `unknown` or opaque `payload`; variable tails use a checked `message_length` expression and never disappear.

## Semantic detectors

Each detector returns `SemanticCandidate` records with a finite search space. The orchestration currently invokes constant/magic, length, counter, string, padding, timestamp, enum/message-type, and optional checksum detectors. Standalone integer and boundary APIs are implemented, while the builder uses conservative natural-width integer placeholders only in supported contextual gaps.

### Constant and magic

A constant has one value across all or a configured high fraction of applicable samples. A magic candidate gains support from placement at a message start, multiple bytes, distinction from common padding, and periodic repetition at raw-stream boundaries. Corrupted/outlier records are reported, not silently discarded.

### Enum and message type

Low cardinality is necessary but not sufficient. Evidence includes per-value counts, association with clusters, stable differences in length/layout, and separation from counter-like order. A message-type finding records every observed value and support. Physical names are not invented.

### Length

Fields of width 1, 2, or 4 in both endians are decoded and compared exactly with total frame length, remaining bytes, proposed payload length, and those quantities plus/minus bounded constants. The finding reports the expression, matched and failed samples, coverage, range, and alternatives. High numeric correlation without exact/near-exact structural matches is weak evidence.

### Counter

Unsigned 8-, 16-, and 32-bit interpretations are evaluated in supplied sample order. Evidence includes dominant step support, duplicates, natural modular wrap, and forward jumps bounded to 32 step multiples. The detector warns that filtering/grouping by direction and flow can strengthen the conclusion. A varying integer is not automatically a counter.

### Integer and byte order

The standalone integer detector accepts proposed ranges of width 1, 2, 4, or 8 and reports signed/unsigned big/little interpretations, range/median, variation, and alternatives. The end-to-end builder does not promote an arbitrary integer merely because bytes vary; it uses contextual natural-width placeholders and leaves byte order `unknown` when evidence ties. Explicit raw representation then preserves bytes rather than guessing numeric order.

### Timestamp candidate

Unsigned 4- and 8-byte Unix seconds, milliseconds, and microseconds interpretations are tested in both endians. Calendar plausibility between years 2000 and 2100, non-decreasing observation order, variation, and natural width contribute evidence. Capture timestamps are not used as ground truth. Without strong agreement, the role remains a timestamp candidate rather than a confirmed epoch/unit.

### String

Evidence includes per-column printable ratio, strict UTF-8 decodability, sample coverage, contiguous width, and a measured NUL-after-run ratio. A few printable bytes inside random payload are insufficient. Examples are bounded, and the payload alternative remains visible.

### Padding

Adjacent columns dominated by the same byte in at least 98% of present samples are proposed as padding. Suffix placement and conventional `0x00`/`0xFF` values strengthen the score; repeated constant data remains an alternative.

### Payload and unknown

Unclassified variable regions become `payload` only when their structural placement is supported; otherwise they remain `unknown`. Both preserve exact raw bytes in parsing and generation.

## Checksum inference

The bounded checksum catalog for `v0.1.0` includes:

```text
sum8
xor8
twos_complement_sum8
crc8
crc8_maxim
crc8_sae_j1850
crc8_autosar
fletcher16
crc16_ccitt_false
crc16_ibm
crc16_modbus
```

Candidates consider one- or two-byte checksum suffixes, stored big/little endian for two-byte algorithms, and covered starts 0–4 through immediately before the checksum. At least three samples are required, match ratio must meet the configured threshold, and retained results are capped. CRC parameters come only from the named catalog; there is no polynomial/init/xorout brute force.

A result includes algorithm, complete parameters, covered byte-range expression, stored endian, matched/failed sample identifiers or counts, coverage, confidence components, and alternative algorithms that tie or nearly tie. One matching sample cannot establish a checksum. Detection tests include corrupted negative samples to reduce accidental matches.

## Conflict handling and confidence

Detectors may overlap or disagree. Ranking does not delete this information. For an accepted field, the strongest compatible role becomes primary while close or structurally important competitors remain alternatives. Contradicting samples reduce evidence and appear in warnings/outliers.

Confidence is computed from documented normalized components such as coverage, exact match fraction, sample support, stability, specificity, separation, corruption discrimination, and contradiction penalties. Configuration and result data expose weights and component values. Reports may map scores to words such as low/medium/high for readability, but must also show the score and must not use words such as “certain” solely from a threshold.

## Specification validation

ProtocolSpec validation is implemented in layers. Strict JSON loading rejects duplicate keys, unknown members, malformed tagged bytes/hex, non-finite numbers, oversized documents, and every schema version except `1.0`. Static inspection checks model invariants, byte order, match rules, ordered static coverage, expression dependency order, checksum algorithms/parameters/ranges, checksum and evidence references, and validation-rule references.

Sample validation evaluates the AST-checked declarative grammar with explicit operators and resource limits, never user code. It reports parsed fields, parse successes, consumed/unconsumed bytes, magic/length/checksum/rule/field failures, aggregate field coverage, and outliers. A raw numeric hypothesis remains bytes; an explicit multi-byte numeric type without a known endian fails conservatively. Validation on inference samples is consistency evidence, not independent confirmation.

## Synthetic evaluation

The benchmark generates ground-truth protocols from a seed for three families:

- `FixedTelemetry`: randomized magic, type, 8/16-bit counter, byte order, fixed payload, and CRC-8 or XOR8;
- `VariableSensorFrame`: randomized magic, 1/2-byte length, type, counter, variable payload, ASCII, and CRC-16;
- `MixedMessageProtocol`: at least three message types with shared magic, distinct layouts, and controlled noise/corruption/loss/duplicates.

Each run varies offsets, widths, values, ordering, checksum, and noise placement. Framing precision/recall, cluster purity, boundary precision/recall/F1, semantic-role accuracy, checksum detection rate, generated-parser success, runtime, and sample scale are computed from actual predictions and ground truth. A benchmark result records version, configuration, seed, and failures; no metric is hard-coded.

The noisy framing run derives a deterministic insertion-byte budget from the clean stream length, places bounded runs from the seed, and reports the realized noise-byte ratio alongside recall. It does not use a per-frame Bernoulli choice that could accidentally exercise far less than the intended roughly-1% stream-noise envelope.

## Known methodological limits

Ambiguous observational data can support multiple equally valid formats. Correlated fields can look causal, random bytes can accidentally match small checksums, ordered captures can make integers resemble counters, and text-like payload can resemble strings. WireInfer reduces overclaiming through alternatives, held-out validation, negative/corruption tests, and unknown fields, but human review and additional diverse samples remain essential.
