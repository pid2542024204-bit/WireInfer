"""Deterministic byte-oriented global sequence alignment.

The implementation deliberately uses a compact traceback matrix and two score
rows.  This keeps memory bounded while retaining an exact Needleman--Wunsch
traceback.  A cell budget is enforced before allocation.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Final, TypeAlias

AlignedByte: TypeAlias = int | None
AlignedSequence: TypeAlias = tuple[AlignedByte, ...]

_DIAGONAL: Final = 1
_UP: Final = 2
_LEFT: Final = 3


class AlignmentLimitError(ValueError):
    """Raised when an alignment would exceed a configured safety limit."""


@dataclass(frozen=True, slots=True)
class AlignmentScoring:
    """Scores used by Needleman--Wunsch global alignment."""

    match: float = 2.0
    mismatch: float = -1.0
    gap: float = -2.0

    def __post_init__(self) -> None:
        for name in ("match", "mismatch", "gap"):
            value: object = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{name} score must be a real number")
            if not math.isfinite(value):
                raise ValueError(f"{name} score must be finite")


@dataclass(frozen=True, slots=True)
class AlignmentResult:
    """Structured result of a pairwise byte alignment.

    ``None`` is the gap sentinel.  Integers therefore retain the full byte
    range, including ``0x00``.
    """

    aligned_a: AlignedSequence
    aligned_b: AlignedSequence
    score: float
    operations: tuple[str, ...]
    matches: int
    mismatches: int
    gaps: int
    cells_evaluated: int

    def __post_init__(self) -> None:
        if len(self.aligned_a) != len(self.aligned_b):
            raise ValueError("aligned sequences must have equal width")
        if len(self.operations) != len(self.aligned_a):
            raise ValueError("one operation is required for every alignment column")

    @property
    def aligned_length(self) -> int:
        return len(self.aligned_a)

    @property
    def identity(self) -> float:
        compared = self.matches + self.mismatches
        return self.matches / compared if compared else 1.0

    @property
    def normalized_distance(self) -> float:
        """Mismatch-and-gap distance normalized to the alignment width."""

        if not self.operations:
            return 0.0
        return (self.mismatches + self.gaps) / len(self.operations)

    @property
    def first(self) -> AlignedSequence:
        """Readable alias for :attr:`aligned_a`."""

        return self.aligned_a

    @property
    def second(self) -> AlignedSequence:
        """Readable alias for :attr:`aligned_b`."""

        return self.aligned_b

    def to_dict(self) -> dict[str, object]:
        return {
            "aligned_a": list(self.aligned_a),
            "aligned_b": list(self.aligned_b),
            "score": self.score,
            "operations": list(self.operations),
            "matches": self.matches,
            "mismatches": self.mismatches,
            "gaps": self.gaps,
            "identity": self.identity,
            "normalized_distance": self.normalized_distance,
            "cells_evaluated": self.cells_evaluated,
        }


# A descriptive alias retained for callers that prefer the more specific name.
PairwiseAlignment = AlignmentResult


def _as_bytes(value: object) -> bytes:
    """Return bytes from a byte-like object or a Sample-like ``raw`` field."""

    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raw = getattr(value, "raw", None)
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, (bytearray, memoryview)):
        return bytes(raw)
    raise TypeError("sequence must be bytes-like or expose a bytes-like 'raw' attribute")


def needleman_wunsch(
    first: object,
    second: object,
    *,
    scoring: AlignmentScoring | None = None,
    match_score: float | None = None,
    mismatch_score: float | None = None,
    gap_score: float | None = None,
    max_cells: int = 4_000_000,
) -> AlignmentResult:
    """Globally align two byte strings with deterministic tie breaking.

    Ties prefer diagonal, then a byte from ``first`` against a gap, then a gap
    against a byte from ``second``.  This order is stable across Python
    versions and platforms.  ``max_cells`` includes the initialized boundary
    row and column and is checked before any dynamic-programming allocation.
    """

    a = _as_bytes(first)
    b = _as_bytes(second)
    if not isinstance(max_cells, int) or isinstance(max_cells, bool) or max_cells < 1:
        raise ValueError("max_cells must be a positive integer")

    base = scoring or AlignmentScoring()
    resolved = AlignmentScoring(
        match=base.match if match_score is None else match_score,
        mismatch=base.mismatch if mismatch_score is None else mismatch_score,
        gap=base.gap if gap_score is None else gap_score,
    )

    rows = len(a) + 1
    columns = len(b) + 1
    cells = rows * columns
    if cells > max_cells:
        raise AlignmentLimitError(
            f"alignment requires {cells:,} cells, exceeding max_cells={max_cells:,}"
        )

    # Only the traceback directions are retained for all cells.  Scores need
    # two rows, reducing the dominant allocation from Python integers to bytes.
    trace = [bytearray(columns) for _ in range(rows)]
    previous = [j * resolved.gap for j in range(columns)]
    for j in range(1, columns):
        trace[0][j] = _LEFT

    for i in range(1, rows):
        current = [i * resolved.gap] + [0.0] * (columns - 1)
        trace[i][0] = _UP
        byte_a = a[i - 1]
        for j in range(1, columns):
            diagonal = previous[j - 1] + (
                resolved.match if byte_a == b[j - 1] else resolved.mismatch
            )
            up = previous[j] + resolved.gap
            left = current[j - 1] + resolved.gap

            best = diagonal
            direction = _DIAGONAL
            if up > best:
                best = up
                direction = _UP
            if left > best:
                best = left
                direction = _LEFT
            current[j] = best
            trace[i][j] = direction
        previous = current

    i = len(a)
    j = len(b)
    aligned_a: list[AlignedByte] = []
    aligned_b: list[AlignedByte] = []
    operations: list[str] = []
    matches = 0
    mismatches = 0
    gaps = 0
    while i or j:
        direction = trace[i][j]
        if direction == _DIAGONAL:
            value_a = a[i - 1]
            value_b = b[j - 1]
            aligned_a.append(value_a)
            aligned_b.append(value_b)
            if value_a == value_b:
                matches += 1
                operations.append("=")
            else:
                mismatches += 1
                operations.append("X")
            i -= 1
            j -= 1
        elif direction == _UP:
            aligned_a.append(a[i - 1])
            aligned_b.append(None)
            operations.append("D")
            gaps += 1
            i -= 1
        elif direction == _LEFT:
            aligned_a.append(None)
            aligned_b.append(b[j - 1])
            operations.append("I")
            gaps += 1
            j -= 1
        else:  # pragma: no cover - defensive guard against internal corruption
            raise RuntimeError(f"invalid traceback direction {direction} at ({i}, {j})")

    aligned_a.reverse()
    aligned_b.reverse()
    operations.reverse()
    score = previous[len(b)]
    return AlignmentResult(
        aligned_a=tuple(aligned_a),
        aligned_b=tuple(aligned_b),
        score=float(score),
        operations=tuple(operations),
        matches=matches,
        mismatches=mismatches,
        gaps=gaps,
        cells_evaluated=cells,
    )


def pairwise_align(first: object, second: object, **kwargs: object) -> AlignmentResult:
    """Alias for :func:`needleman_wunsch` with the same keyword options."""

    return needleman_wunsch(first, second, **kwargs)  # type: ignore[arg-type]
