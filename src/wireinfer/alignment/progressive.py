"""Representative-guided progressive alignment for byte sequences."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from typing import TypeAlias

from .pairwise import (
    AlignedSequence,
    AlignmentLimitError,
    AlignmentResult,
    AlignmentScoring,
    _as_bytes,
    needleman_wunsch,
)

ProfileRow: TypeAlias = AlignedSequence


@dataclass(frozen=True, slots=True)
class ProgressiveAlignmentResult:
    """A common-width multiple alignment in original sample order."""

    rows: tuple[ProfileRow, ...]
    representative_index: int | None
    sampled_indices: tuple[int, ...]
    mapped_indices: tuple[int, ...]
    consensus: ProfileRow
    scores: tuple[float, ...]
    cells_evaluated: int
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        widths = {len(row) for row in self.rows}
        if len(widths) > 1:
            raise ValueError("all progressive alignment rows must have equal width")
        if self.rows and len(self.consensus) != len(self.rows[0]):
            raise ValueError("consensus width must equal row width")
        if len(self.scores) != len(self.rows):
            raise ValueError("one score is required for every input row")

    @property
    def aligned(self) -> tuple[ProfileRow, ...]:
        """Alias used by consumers that describe the result as aligned rows."""

        return self.rows

    @property
    def column_count(self) -> int:
        return len(self.consensus)

    @property
    def sample_count(self) -> int:
        return len(self.rows)

    @property
    def was_sampled(self) -> bool:
        return bool(self.mapped_indices)

    @property
    def gap_fractions(self) -> tuple[float, ...]:
        if not self.rows:
            return ()
        count = len(self.rows)
        return tuple(
            sum(row[column] is None for row in self.rows) / count
            for column in range(self.column_count)
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "rows": [list(row) for row in self.rows],
            "representative_index": self.representative_index,
            "sampled_indices": list(self.sampled_indices),
            "mapped_indices": list(self.mapped_indices),
            "consensus": list(self.consensus),
            "scores": list(self.scores),
            "cells_evaluated": self.cells_evaluated,
            "warnings": list(self.warnings),
        }


MultipleAlignment = ProgressiveAlignmentResult


@dataclass(frozen=True, slots=True)
class _AnchoredRow:
    insertions: tuple[tuple[int, ...], ...]
    bases: tuple[int | None, ...]


def _representative_index(sequences: tuple[bytes, ...]) -> int:
    """Choose a deterministic central-length sample without pairwise work."""

    ordered_lengths = sorted(len(sequence) for sequence in sequences)
    median_length = ordered_lengths[(len(ordered_lengths) - 1) // 2]
    return min(
        range(len(sequences)),
        key=lambda index: (
            abs(len(sequences[index]) - median_length),
            sequences[index],
            index,
        ),
    )


def _sample_indices(count: int, limit: int, required: int) -> tuple[int, ...]:
    if limit >= count:
        return tuple(range(count))
    if limit == 1:
        return (required,)
    selected = [index * (count - 1) // (limit - 1) for index in range(limit)]
    if required not in selected:
        # Replace the selected point nearest to the required one.  Endpoints
        # remain preferred on exact ties, which makes the rule deterministic.
        replace_at = min(
            range(len(selected)),
            key=lambda position: (abs(selected[position] - required), -position),
        )
        selected[replace_at] = required
    return tuple(sorted(set(selected)))


def _anchor_alignment(result: AlignmentResult, reference_length: int) -> _AnchoredRow:
    insertions: list[list[int]] = [[] for _ in range(reference_length + 1)]
    bases: list[int | None] = [None] * reference_length
    reference_position = 0
    for reference_byte, sample_byte in zip(result.aligned_a, result.aligned_b, strict=True):
        if reference_byte is None:
            if sample_byte is None:  # impossible for a valid pairwise alignment
                raise RuntimeError("alignment column contains two gaps")
            insertions[reference_position].append(sample_byte)
            continue
        if reference_position >= reference_length:
            raise RuntimeError("alignment consumes more bytes than the representative")
        bases[reference_position] = sample_byte
        reference_position += 1
    if reference_position != reference_length:
        raise RuntimeError("alignment did not consume the representative")
    return _AnchoredRow(
        insertions=tuple(tuple(slot) for slot in insertions),
        bases=tuple(bases),
    )


def _materialize(row: _AnchoredRow, slot_widths: tuple[int, ...]) -> ProfileRow:
    materialized: list[int | None] = []
    for position, width in enumerate(slot_widths):
        inserted = row.insertions[position]
        materialized.extend(inserted)
        materialized.extend([None] * (width - len(inserted)))
        if position < len(row.bases):
            materialized.append(row.bases[position])
    return tuple(materialized)


def _consensus(rows: tuple[ProfileRow, ...]) -> ProfileRow:
    if not rows:
        return ()
    consensus: list[int | None] = []
    for column in range(len(rows[0])):
        values: Counter[int] = Counter()
        for row in rows:
            value = row[column]
            if value is not None:
                values[value] += 1
        if not values:
            consensus.append(None)
            continue
        highest = max(values.values())
        consensus.append(min(value for value, count in values.items() if count == highest))
    return tuple(consensus)


def progressive_align(
    samples: object,
    *,
    representative_index: int | None = None,
    scoring: AlignmentScoring | None = None,
    match_score: float | None = None,
    mismatch_score: float | None = None,
    gap_score: float | None = None,
    sample_size: int = 64,
    max_sequences: int | None = None,
    max_pair_cells: int = 4_000_000,
    max_total_cells: int = 32_000_000,
    max_sequence_length: int = 16_384,
    max_length_ratio: float | None = 32.0,
    max_output_cells: int = 16_000_000,
) -> ProgressiveAlignmentResult:
    """Align samples using a deterministic representative (center-star MSA).

    At most ``sample_size`` samples form the initial profile.  Remaining
    samples are then mapped to the same representative and merged into that
    profile, preserving a row for every input sample.  The pair, aggregate DP,
    sequence-length, length-ratio, and output-size guards are independent so a
    caller can set operational limits explicitly.
    """

    try:
        sequence_values: tuple[object, ...] = tuple(samples)  # type: ignore[arg-type]
    except TypeError as exc:
        raise TypeError("samples must be an iterable of byte sequences") from exc
    sequences = tuple(_as_bytes(sample) for sample in sequence_values)
    count = len(sequences)

    if max_sequences is not None:
        if sample_size != 64 and sample_size != max_sequences:
            raise ValueError("sample_size and max_sequences specify conflicting limits")
        sample_size = max_sequences
    for name, value in (
        ("sample_size", sample_size),
        ("max_pair_cells", max_pair_cells),
        ("max_total_cells", max_total_cells),
        ("max_sequence_length", max_sequence_length),
        ("max_output_cells", max_output_cells),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    if max_length_ratio is not None:
        ratio_value: object = max_length_ratio
        if isinstance(ratio_value, bool) or not isinstance(ratio_value, (int, float)):
            raise TypeError("max_length_ratio must be a real number or None")
        if not math.isfinite(ratio_value) or ratio_value < 1.0:
            raise ValueError("max_length_ratio must be finite and at least 1.0 or None")

    if not sequences:
        if representative_index is not None:
            raise IndexError("representative_index is invalid for an empty input")
        return ProgressiveAlignmentResult((), None, (), (), (), (), 0)

    if representative_index is None:
        representative_index = _representative_index(sequences)
    if not isinstance(representative_index, int) or isinstance(representative_index, bool):
        raise TypeError("representative_index must be an integer")
    if not 0 <= representative_index < count:
        raise IndexError("representative_index is outside the sample range")

    longest = max(len(sequence) for sequence in sequences)
    shortest = min(len(sequence) for sequence in sequences)
    if longest > max_sequence_length:
        raise AlignmentLimitError(
            f"sequence length {longest:,} exceeds max_sequence_length={max_sequence_length:,}"
        )
    if max_length_ratio is not None and (longest + 1) / (shortest + 1) > max_length_ratio:
        raise AlignmentLimitError(
            f"sequence length ratio exceeds max_length_ratio={max_length_ratio:g}"
        )

    selected = _sample_indices(count, min(sample_size, count), representative_index)
    selected_set = set(selected)
    mapped = tuple(index for index in range(count) if index not in selected_set)
    # Build the bounded profile first; mapping is explicitly a second phase.
    processing_order = (
        representative_index,
        *(index for index in selected if index != representative_index),
        *mapped,
    )

    reference = sequences[representative_index]
    resolved_scoring = scoring or AlignmentScoring()
    anchored: list[_AnchoredRow | None] = [None] * count
    scores: list[float] = [0.0] * count
    total_cells = 0
    for index in processing_order:
        required_cells = (len(reference) + 1) * (len(sequences[index]) + 1)
        if required_cells > max_pair_cells:
            raise AlignmentLimitError(
                f"sample {index} requires {required_cells:,} cells, exceeding "
                f"max_pair_cells={max_pair_cells:,}"
            )
        if total_cells + required_cells > max_total_cells:
            raise AlignmentLimitError(
                f"progressive alignment exceeds max_total_cells={max_total_cells:,} "
                f"while mapping sample {index}"
            )
        pair = needleman_wunsch(
            reference,
            sequences[index],
            scoring=resolved_scoring,
            match_score=match_score,
            mismatch_score=mismatch_score,
            gap_score=gap_score,
            max_cells=max_pair_cells,
        )
        total_cells += pair.cells_evaluated
        anchored[index] = _anchor_alignment(pair, len(reference))
        scores[index] = pair.score

    complete_rows = tuple(row for row in anchored if row is not None)
    if len(complete_rows) != count:  # pragma: no cover - internal invariant
        raise RuntimeError("not every sample was mapped to the profile")
    slot_widths = tuple(
        max(len(row.insertions[position]) for row in complete_rows)
        for position in range(len(reference) + 1)
    )
    alignment_width = len(reference) + sum(slot_widths)
    output_cells = alignment_width * count
    if output_cells > max_output_cells:
        raise AlignmentLimitError(
            f"alignment output requires {output_cells:,} cells, exceeding "
            f"max_output_cells={max_output_cells:,}"
        )
    rows = tuple(_materialize(row, slot_widths) for row in complete_rows)
    warnings: tuple[str, ...] = ()
    if mapped:
        warnings = (
            f"profile learned from {len(selected)} of {count} samples; "
            f"mapped {len(mapped)} remaining samples",
        )
    return ProgressiveAlignmentResult(
        rows=rows,
        representative_index=representative_index,
        sampled_indices=selected,
        mapped_indices=mapped,
        consensus=_consensus(rows),
        scores=tuple(scores),
        cells_evaluated=total_cells,
        warnings=warnings,
    )


def align_multiple(samples: object, **kwargs: object) -> ProgressiveAlignmentResult:
    """Alias for :func:`progressive_align`."""

    return progressive_align(samples, **kwargs)  # type: ignore[arg-type]
