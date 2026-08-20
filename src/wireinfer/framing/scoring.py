"""Shared structures and transparent framing scores."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal, TypeAlias

JsonScalar: TypeAlias = str | int | float | bool | None
FramingKind = Literal["fixed", "sync", "length"]


@dataclass(frozen=True, slots=True, order=True)
class FrameRange:
    """A half-open frame range in the original stream."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise ValueError(f"invalid frame range [{self.start}, {self.end})")

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(frozen=True, slots=True)
class FramingCandidate:
    """One reproducible framing hypothesis and the evidence behind its score."""

    kind: FramingKind
    frames: tuple[FrameRange, ...]
    score: float
    score_components: dict[str, float]
    parameters: dict[str, JsonScalar]
    unexplained: tuple[FrameRange, ...] = ()
    warnings: tuple[str, ...] = ()

    def extract(self, stream: bytes) -> tuple[bytes, ...]:
        return tuple(stream[item.start : item.end] for item in self.frames)

    @property
    def covered_bytes(self) -> int:
        return sum(item.size for item in self.frames)


def prefix_consistency(frames: tuple[bytes, ...], max_width: int = 4) -> tuple[int, float]:
    """Return common-prefix width and a soft positional consistency measurement."""

    if not frames:
        return 0, 0.0
    width = min(min(map(len, frames)), max_width)
    if width == 0:
        return 0, 0.0
    common = 0
    ratios: list[float] = []
    for offset in range(width):
        counts: dict[int, int] = {}
        for frame in frames:
            counts[frame[offset]] = counts.get(frame[offset], 0) + 1
        ratio = max(counts.values()) / len(frames)
        ratios.append(ratio)
        if ratio == 1.0 and common == offset:
            common += 1
    return common, sum(ratios) / len(ratios)


def unexplained_ranges(stream_size: int, frames: tuple[FrameRange, ...]) -> tuple[FrameRange, ...]:
    """Calculate every non-covered region without losing noise bytes."""

    if stream_size <= 0:
        return ()
    output: list[FrameRange] = []
    cursor = 0
    for item in sorted(frames):
        if item.start > cursor:
            output.append(FrameRange(cursor, item.start))
        cursor = max(cursor, item.end)
    if cursor < stream_size:
        output.append(FrameRange(cursor, stream_size))
    return tuple(output)


def score_candidate(
    *,
    stream_size: int,
    frames: tuple[FrameRange, ...],
    expected_boundaries: int | None = None,
    magic_consistency: float = 0.0,
    valid_observations: int | None = None,
    total_observations: int | None = None,
    corruption_recoveries: int = 0,
) -> tuple[float, dict[str, float]]:
    """Compute a documented heuristic score (not a calibrated probability)."""

    covered = sum(frame.size for frame in frames)
    coverage = covered / stream_size if stream_size else 0.0
    valid = valid_observations if valid_observations is not None else len(frames)
    total = total_observations if total_observations is not None else max(valid, 1)
    valid_ratio = valid / max(total, 1)
    leftover = 1.0 - min(coverage, 1.0)
    frame_count = min(math.log2(len(frames) + 1) / 4.0, 1.0)
    if expected_boundaries is None:
        false_boundary_rate = 0.0
    else:
        false_boundary_rate = max(expected_boundaries - len(frames), 0) / max(
            expected_boundaries, 1
        )
    recovery = min(corruption_recoveries / max(len(frames), 1), 1.0)
    components = {
        "covered_bytes_ratio": round(coverage, 6),
        "valid_frame_ratio": round(valid_ratio, 6),
        "leftover_penalty": round(leftover, 6),
        "frame_count_support": round(frame_count, 6),
        "magic_consistency": round(magic_consistency, 6),
        "false_boundary_rate": round(false_boundary_rate, 6),
        "corruption_recovery": round(recovery, 6),
    }
    score = (
        0.29 * coverage
        + 0.22 * valid_ratio
        + 0.15 * frame_count
        + 0.24 * magic_consistency
        + 0.05 * recovery
        - 0.15 * leftover
        - 0.10 * false_boundary_rate
    )
    return round(max(0.0, min(score, 1.0)), 6), components
