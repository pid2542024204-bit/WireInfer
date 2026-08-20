"""Bounded, explainable distances between binary messages."""

from __future__ import annotations

import math
from dataclasses import dataclass

from .features import FeatureSet, sample_bytes


class DistanceLimitError(ValueError):
    """Raised when an exact edit-distance request exceeds its cell budget."""


class ComparisonBudgetExceeded(RuntimeError):
    """Raised when no more pairwise comparisons may be consumed."""


@dataclass(slots=True)
class ComparisonBudget:
    """Mutable counter shared by clustering distance calls."""

    limit: int
    used: int = 0

    def __post_init__(self) -> None:
        if not isinstance(self.limit, int) or isinstance(self.limit, bool) or self.limit < 0:
            raise ValueError("comparison budget limit must be a non-negative integer")
        if not isinstance(self.used, int) or isinstance(self.used, bool) or self.used < 0:
            raise ValueError("used comparison count must be a non-negative integer")
        if self.used > self.limit:
            raise ValueError("used comparisons cannot exceed the limit")

    @property
    def remaining(self) -> int:
        return self.limit - self.used

    @property
    def exhausted(self) -> bool:
        return self.used >= self.limit

    def consume(self, count: int = 1) -> None:
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise ValueError("comparison count must be a non-negative integer")
        if self.used + count > self.limit:
            raise ComparisonBudgetExceeded(
                f"pairwise comparison budget exhausted ({self.used}/{self.limit})"
            )
        self.used += count


@dataclass(frozen=True, slots=True)
class DistanceWeights:
    """Weights for interpretable distance components."""

    length: float = 0.20
    prefix: float = 0.30
    position: float = 0.20
    edit: float = 0.30

    def __post_init__(self) -> None:
        values: list[float] = []
        for name in ("length", "prefix", "position", "edit"):
            value: object = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError(f"{name} distance weight must be a real number")
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"{name} distance weight must be finite and non-negative")
            values.append(value)
        if sum(values) <= 0:
            raise ValueError("at least one distance weight must be positive")

    @property
    def total(self) -> float:
        return self.length + self.prefix + self.position + self.edit


@dataclass(frozen=True, slots=True)
class DistanceComponent:
    name: str
    raw_distance: float
    weight: float
    contribution: float
    evidence: str

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "raw_distance": self.raw_distance,
            "weight": self.weight,
            "contribution": self.contribution,
            "evidence": self.evidence,
        }


@dataclass(frozen=True, slots=True)
class DistanceExplanation:
    distance: float
    components: tuple[DistanceComponent, ...]
    approximate: bool
    compared_lengths: tuple[int, int]

    @property
    def component_map(self) -> dict[str, float]:
        return {component.name: component.raw_distance for component in self.components}

    def to_dict(self) -> dict[str, object]:
        return {
            "distance": self.distance,
            "approximate": self.approximate,
            "compared_lengths": list(self.compared_lengths),
            "components": [component.to_dict() for component in self.components],
        }


def normalized_edit_distance(
    first: object,
    second: object,
    *,
    max_cells: int = 2_000_000,
) -> float:
    """Return exact Levenshtein distance divided by the longer byte length."""

    a = sample_bytes(first)
    b = sample_bytes(second)
    if not isinstance(max_cells, int) or isinstance(max_cells, bool) or max_cells < 0:
        raise ValueError("max_cells must be a non-negative integer")
    if a == b:
        return 0.0
    if not a or not b:
        return 1.0
    cells = len(a) * len(b)
    if cells > max_cells:
        raise DistanceLimitError(
            f"edit distance requires {cells:,} cells, exceeding max_cells={max_cells:,}"
        )

    # Iterate along the shorter sequence to cap the score row at O(min(n, m)).
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for row, byte_a in enumerate(a, start=1):
        current = [row]
        for column, byte_b in enumerate(b, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[column] + 1,
                    previous[column - 1] + (byte_a != byte_b),
                )
            )
        previous = current
    return previous[-1] / max(len(a), len(b))


def _prefix_distance(a: bytes, b: bytes, prefix_length: int) -> tuple[float, str]:
    width = min(prefix_length, max(len(a), len(b)))
    if width == 0:
        return 0.0, "both compared prefixes are empty"
    mismatches = sum(
        position >= len(a) or position >= len(b) or a[position] != b[position]
        for position in range(width)
    )
    return mismatches / width, f"{mismatches}/{width} prefix positions differ"


def _position_distance(
    a: bytes,
    b: bytes,
    context: FeatureSet | None,
    max_positions: int,
) -> tuple[float, str]:
    width = min(max(len(a), len(b)), max_positions)
    if width == 0:
        return 0.0, "no absolute byte positions to compare"
    weighted_mismatches = 0.0
    total_weight = 0.0
    mismatch_count = 0
    candidate_positions = (
        {candidate.position for candidate in context.candidate_type_positions[:1]}
        if context is not None
        else set()
    )
    candidate_mismatch = False
    for position in range(width):
        if context is not None and position < len(context.positions):
            feature = context.positions[position]
            weight = 0.25 + 0.75 * feature.stability * feature.coverage
        else:
            weight = 1.0
        differs = position >= len(a) or position >= len(b) or a[position] != b[position]
        total_weight += weight
        if differs:
            mismatch_count += 1
            weighted_mismatches += weight
            if position in candidate_positions:
                candidate_mismatch = True
    distance = weighted_mismatches / total_weight if total_weight else 0.0
    if candidate_mismatch:
        # A leading low-cardinality varying byte is the best inexpensive type
        # discriminator available.  Keep this as a transparent floor rather
        # than an unreported hard clustering rule.
        distance = max(distance, 0.75)
    evidence = f"{mismatch_count}/{width} bounded absolute positions differ"
    if candidate_mismatch:
        evidence += "; leading candidate message-type position differs"
    return distance, evidence


def explain_distance(
    first: object,
    second: object,
    *,
    context: FeatureSet | None = None,
    weights: DistanceWeights | None = None,
    prefix_length: int | None = None,
    max_positions: int | None = None,
    max_edit_cells: int = 2_000_000,
    budget: ComparisonBudget | None = None,
    approximate: bool = False,
) -> DistanceExplanation:
    """Compute a weighted distance and retain every component as evidence.

    ``approximate=True`` replaces Levenshtein work with a conservative blend of
    the already bounded length, prefix, and position signals.  Clustering uses
    this mode only after its explicit comparison budget is exhausted.
    """

    a = sample_bytes(first)
    b = sample_bytes(second)
    resolved_weights = weights or DistanceWeights()
    resolved_prefix = context.prefix_length if prefix_length is None and context else prefix_length
    if resolved_prefix is None:
        resolved_prefix = 4
    resolved_positions = (
        context.max_positions if max_positions is None and context else max_positions
    )
    if resolved_positions is None:
        resolved_positions = 256
    for name, value in (
        ("prefix_length", resolved_prefix),
        ("max_positions", resolved_positions),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")

    if budget is not None:
        budget.consume()

    maximum_length = max(len(a), len(b))
    length_distance = abs(len(a) - len(b)) / maximum_length if maximum_length else 0.0
    prefix_distance, prefix_evidence = _prefix_distance(a, b, resolved_prefix)
    position_distance, position_evidence = _position_distance(a, b, context, resolved_positions)
    if approximate:
        edit_distance = max(
            length_distance,
            0.5 * prefix_distance + 0.5 * position_distance,
        )
        edit_evidence = "bounded proxy used; exact edit comparison budget unavailable"
    else:
        edit_distance = normalized_edit_distance(a, b, max_cells=max_edit_cells)
        edit_evidence = "exact normalized byte Levenshtein distance"

    raw_components = (
        (
            "length",
            length_distance,
            resolved_weights.length,
            f"lengths {len(a)} and {len(b)}",
        ),
        ("prefix", prefix_distance, resolved_weights.prefix, prefix_evidence),
        ("position", position_distance, resolved_weights.position, position_evidence),
        ("edit", edit_distance, resolved_weights.edit, edit_evidence),
    )
    total_weight = resolved_weights.total
    components = tuple(
        DistanceComponent(
            name=name,
            raw_distance=round(raw_distance, 12),
            weight=weight,
            contribution=round(raw_distance * weight / total_weight, 12),
            evidence=evidence,
        )
        for name, raw_distance, weight, evidence in raw_components
    )
    distance = sum(component.contribution for component in components)
    return DistanceExplanation(
        distance=round(min(1.0, max(0.0, distance)), 12),
        components=components,
        approximate=approximate,
        compared_lengths=(len(a), len(b)),
    )


def sample_distance(first: object, second: object, **kwargs: object) -> float:
    """Return only the total from :func:`explain_distance`."""

    return explain_distance(first, second, **kwargs).distance  # type: ignore[arg-type]


# Naming alias used in inference-method descriptions.
normalized_alignment_distance = normalized_edit_distance
