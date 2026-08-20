"""Shared inference candidate model."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class SemanticCandidate:
    """A role hypothesis before non-overlapping field selection."""

    role: str
    start: int
    end: int
    confidence: float
    score_components: Mapping[str, float]
    hypothesis: Mapping[str, Any]
    evidence: tuple[str, ...]
    coverage: float
    alternatives: tuple[Mapping[str, Any], ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.role:
            raise ValueError("semantic role must not be empty")
        if self.start < 0 or self.end <= self.start:
            raise ValueError("candidate byte range must be non-empty")
        for name, value in {"confidence": self.confidence, "coverage": self.coverage}.items():
            if not math.isfinite(value) or not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1")
        if not self.score_components:
            raise ValueError("candidate score components must not be empty")
        if not self.evidence:
            raise ValueError("candidate evidence must not be empty")

    @property
    def width(self) -> int:
        return self.end - self.start


def as_bytes(sample: object) -> bytes:
    """Normalize bytes or a Sample-like object without importing the model layer."""

    if isinstance(sample, bytes):
        return sample
    if isinstance(sample, (bytearray, memoryview)):
        return bytes(sample)
    raw = getattr(sample, "raw", None)
    if isinstance(raw, bytes):
        return raw
    raise TypeError("samples must be bytes-like or expose a bytes-valued raw attribute")


def normalize_samples(samples: object) -> tuple[bytes, ...]:
    """Materialize a finite non-empty sample sequence."""

    output: tuple[bytes, ...]
    if isinstance(samples, (bytes, bytearray, memoryview)):
        output = (as_bytes(samples),)
    else:
        if not isinstance(samples, Iterable):
            raise TypeError("samples must be an iterable")
        output = tuple(as_bytes(sample) for sample in samples)
    if not output:
        raise ValueError("at least one sample is required")
    if any(not sample for sample in output):
        raise ValueError("empty messages are not valid inference samples")
    return output


def bounded_score(
    components: Mapping[str, float], weights: Mapping[str, float] | None = None
) -> float:
    """Compute a transparent weighted mean over unit-interval measurements."""

    if not components:
        raise ValueError("at least one score component is required")
    effective = weights or {name: 1.0 for name in components}
    numerator = 0.0
    denominator = 0.0
    for name, value in components.items():
        if not 0.0 <= value <= 1.0:
            raise ValueError(f"score component {name!r} must be between 0 and 1")
        weight = effective.get(name, 0.0)
        if weight < 0.0:
            raise ValueError("score weights must be non-negative")
        numerator += value * weight
        denominator += weight
    if denominator == 0.0:
        raise ValueError("at least one score weight must be positive")
    return round(numerator / denominator, 6)
