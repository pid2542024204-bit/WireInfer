"""Field-boundary proposal and complete non-overlapping coverage."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import pairwise

from wireinfer.alignment import ProgressiveAlignmentResult
from wireinfer.inference.common import SemanticCandidate, normalize_samples
from wireinfer.inference.entropy import adjacent_covariance, column_profiles, shannon_entropy


@dataclass(frozen=True, slots=True)
class BoundaryEvidence:
    offset: int
    score: float
    signals: tuple[str, ...]


def propose_boundaries(
    samples: object,
    semantic_candidates: Iterable[SemanticCandidate] = (),
    *,
    alignment: ProgressiveAlignmentResult | None = None,
) -> tuple[BoundaryEvidence, ...]:
    """Combine aligned-column, regime, covariance, and semantic evidence.

    When a multiple alignment is supplied, aligned-column entropy and gap
    transitions are projected back onto offsets in the representative sample.
    This keeps the returned boundaries in message coordinates while retaining
    insertion/deletion evidence that an absolute-offset profile cannot expose.
    """

    messages = normalize_samples(samples)
    if alignment is not None and alignment.sample_count != len(messages):
        raise ValueError("alignment must contain one row for every sample")
    profiles = column_profiles(messages)
    maximum = max(map(len, messages))
    evidence: dict[int, list[tuple[float, str]]] = {
        0: [(1.0, "message start")],
        maximum: [(1.0, "message end")],
    }
    for candidate in semantic_candidates:
        evidence.setdefault(candidate.start, []).append(
            (candidate.confidence, f"start of {candidate.role} hypothesis")
        )
        evidence.setdefault(candidate.end, []).append(
            (candidate.confidence, f"end of {candidate.role} hypothesis")
        )
    for offset in range(1, len(profiles)):
        left = profiles[offset - 1]
        right = profiles[offset]
        signals: list[tuple[float, str]] = []
        stable_left = left.majority_ratio >= 0.95
        stable_right = right.majority_ratio >= 0.95
        if stable_left != stable_right:
            signals.append((0.8, "fixed/variable regime transition"))
        entropy_jump = abs(left.normalized_entropy - right.normalized_entropy)
        if entropy_jump >= 0.15:
            signals.append((min(entropy_jump * 2.0, 1.0), "column entropy discontinuity"))
        coverage_jump = abs(left.coverage - right.coverage)
        if coverage_jump >= 0.1:
            signals.append((min(coverage_jump * 2.0, 1.0), "variable-length coverage change"))
        printable_transition = (left.printable_ratio >= 0.8) != (right.printable_ratio >= 0.8)
        if printable_transition:
            signals.append((0.7, "printable/non-printable transition"))
        covariance = adjacent_covariance(messages, offset - 1)
        if covariance <= 0.1 and max(left.normalized_entropy, right.normalized_entropy) >= 0.2:
            signals.append((0.35, "weak adjacent-byte covariance"))
        if signals:
            evidence.setdefault(offset, []).extend(signals)
    if alignment is not None and alignment.rows:
        representative_index = alignment.representative_index
        if representative_index is None:  # pragma: no cover - alignment invariant
            raise ValueError("non-empty alignment has no representative")
        representative = alignment.rows[representative_index]
        gap_fractions = alignment.gap_fractions
        aligned_entropies: list[float] = []
        for column in range(alignment.column_count):
            values = tuple(value for row in alignment.rows if (value := row[column]) is not None)
            aligned_entropies.append(shannon_entropy(values) / 8.0)

        representative_offset = 0
        for column in range(1, alignment.column_count):
            if representative[column - 1] is not None:
                representative_offset += 1
            if not 0 < representative_offset < maximum:
                continue
            signals = []
            entropy_jump = abs(aligned_entropies[column - 1] - aligned_entropies[column])
            if entropy_jump >= 0.15:
                signals.append(
                    (min(entropy_jump * 2.0, 1.0), "aligned-column entropy discontinuity")
                )
            gap_jump = abs(gap_fractions[column - 1] - gap_fractions[column])
            if gap_jump >= 0.1:
                signals.append((min(gap_jump * 2.0, 1.0), "alignment gap-ratio transition"))
            if signals:
                evidence.setdefault(representative_offset, []).extend(signals)
    output = []
    for offset, signals in sorted(evidence.items()):
        combined = 1.0
        for score, _ in signals:
            combined *= 1.0 - score
        output.append(
            BoundaryEvidence(
                offset=offset,
                score=round(1.0 - combined, 6),
                signals=tuple(dict.fromkeys(description for _, description in signals)),
            )
        )
    return tuple(output)


def complete_field_ranges(
    message_size: int,
    boundaries: Iterable[BoundaryEvidence | int],
    *,
    minimum_score: float = 0.45,
) -> tuple[tuple[int, int], ...]:
    """Convert candidate boundaries into full, gap-free, non-overlapping ranges."""

    if message_size <= 0:
        raise ValueError("message_size must be greater than zero")
    offsets = {0, message_size}
    for boundary in boundaries:
        if isinstance(boundary, int):
            offset = boundary
            score = 1.0
        else:
            offset = boundary.offset
            score = boundary.score
        if score >= minimum_score and 0 <= offset <= message_size:
            offsets.add(offset)
    ordered = sorted(offsets)
    return tuple(pairwise(ordered))
