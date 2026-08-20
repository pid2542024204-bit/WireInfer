"""Deterministic, explainable features for binary message clustering."""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass


def sample_bytes(value: object) -> bytes:
    """Coerce bytes or a Sample-like object exposing ``raw`` to immutable bytes."""

    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raw = getattr(value, "raw", None)
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, (bytearray, memoryview)):
        return bytes(raw)
    raise TypeError("sample must be bytes-like or expose a bytes-like 'raw' attribute")


@dataclass(frozen=True, slots=True)
class PositionFeature:
    """Distribution and stability statistics for one absolute byte position."""

    position: int
    present_count: int
    missing_count: int
    distinct_count: int
    modal_byte: int | None
    modal_count: int
    coverage: float
    stability: float
    entropy: float
    values: tuple[tuple[int, int], ...]

    @property
    def variability(self) -> float:
        return 1.0 - self.stability

    def to_dict(self) -> dict[str, object]:
        return {
            "position": self.position,
            "present_count": self.present_count,
            "missing_count": self.missing_count,
            "distinct_count": self.distinct_count,
            "modal_byte": self.modal_byte,
            "modal_count": self.modal_count,
            "coverage": self.coverage,
            "stability": self.stability,
            "variability": self.variability,
            "entropy": self.entropy,
            "values": [{"byte": value, "count": count} for value, count in self.values],
        }


@dataclass(frozen=True, slots=True)
class TypeFieldCandidate:
    """Low-cardinality varying position that may encode a message type."""

    position: int
    values: tuple[tuple[int, int], ...]
    coverage: float
    score: float
    rationale: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "position": self.position,
            "values": [{"byte": value, "count": count} for value, count in self.values],
            "coverage": self.coverage,
            "score": self.score,
            "rationale": list(self.rationale),
        }


@dataclass(frozen=True, slots=True)
class SampleFeature:
    """Per-sample feature vector retaining interpretable byte values."""

    sample_index: int
    raw: bytes
    length: int
    prefix: bytes
    position_signature: tuple[int | None, ...]
    stable_match_ratio: float
    variable_mask: tuple[bool, ...]

    @property
    def deviation_mask(self) -> tuple[bool, ...]:
        """Alias clarifying that the mask is relative to dataset modal bytes."""

        return self.variable_mask

    def to_dict(self) -> dict[str, object]:
        return {
            "sample_index": self.sample_index,
            "raw_hex": self.raw.hex(),
            "length": self.length,
            "prefix_hex": self.prefix.hex(),
            "position_signature": list(self.position_signature),
            "stable_match_ratio": self.stable_match_ratio,
            "variable_mask": list(self.variable_mask),
        }


@dataclass(frozen=True, slots=True)
class FeatureSet:
    """Dataset context plus the feature vector for every sample."""

    samples: tuple[SampleFeature, ...]
    positions: tuple[PositionFeature, ...]
    prefix_length: int
    max_positions: int
    length_distribution: tuple[tuple[int, int], ...]
    common_prefix: bytes
    variable_positions: tuple[int, ...]
    candidate_type_positions: tuple[TypeFieldCandidate, ...]

    @property
    def sample_count(self) -> int:
        return len(self.samples)

    @property
    def lengths(self) -> tuple[int, ...]:
        return tuple(sample.length for sample in self.samples)

    def to_dict(self) -> dict[str, object]:
        return {
            "sample_count": self.sample_count,
            "prefix_length": self.prefix_length,
            "max_positions": self.max_positions,
            "length_distribution": [
                {"length": length, "count": count} for length, count in self.length_distribution
            ],
            "common_prefix_hex": self.common_prefix.hex(),
            "variable_positions": list(self.variable_positions),
            "candidate_type_positions": [
                candidate.to_dict() for candidate in self.candidate_type_positions
            ],
            "positions": [position.to_dict() for position in self.positions],
            "samples": [sample.to_dict() for sample in self.samples],
        }


def common_prefix(sequences: Iterable[object]) -> bytes:
    """Return the exact common byte prefix of ``sequences``."""

    raws = tuple(sample_bytes(sequence) for sequence in sequences)
    if not raws:
        return b""
    shortest = min(len(sequence) for sequence in raws)
    first = raws[0]
    end = 0
    while end < shortest and all(sequence[end] == first[end] for sequence in raws[1:]):
        end += 1
    return first[:end]


def _entropy(counts: Counter[int]) -> float:
    total = sum(counts.values())
    if total <= 1:
        return 0.0
    entropy = 0.0
    for count in counts.values():
        probability = count / total
        entropy -= probability * math.log2(probability)
    # Normalize to the byte alphabet so the value is always in [0, 1].
    return entropy / 8.0


def _position_features(
    raws: tuple[bytes, ...],
    position_count: int,
) -> tuple[PositionFeature, ...]:
    sample_count = len(raws)
    positions: list[PositionFeature] = []
    for position in range(position_count):
        counts = Counter(raw[position] for raw in raws if position < len(raw))
        present = sum(counts.values())
        values = tuple(sorted(counts.items()))
        if counts:
            modal_count = max(counts.values())
            modal_byte = min(value for value, count in counts.items() if count == modal_count)
            stability = modal_count / present
        else:  # pragma: no cover - position_count prevents this case
            modal_count = 0
            modal_byte = None
            stability = 0.0
        positions.append(
            PositionFeature(
                position=position,
                present_count=present,
                missing_count=sample_count - present,
                distinct_count=len(counts),
                modal_byte=modal_byte,
                modal_count=modal_count,
                coverage=present / sample_count if sample_count else 0.0,
                stability=stability,
                entropy=_entropy(counts),
                values=values,
            )
        )
    return tuple(positions)


def _type_candidates(
    positions: tuple[PositionFeature, ...],
    sample_count: int,
    prefix_search_length: int,
) -> tuple[TypeFieldCandidate, ...]:
    if sample_count < 2:
        return ()
    cardinality_limit = max(2, min(16, int(math.sqrt(sample_count)) + 1))
    candidates: list[TypeFieldCandidate] = []
    for feature in positions[:prefix_search_length]:
        if feature.coverage < 0.8:
            continue
        if not 2 <= feature.distinct_count <= cardinality_limit:
            continue
        balance = 1.0 - feature.stability
        cardinality_score = 1.0 - (feature.distinct_count - 2) / max(1, cardinality_limit - 1)
        location_score = 1.0 - feature.position / max(1, prefix_search_length)
        score = (
            0.4 * feature.coverage
            + 0.35 * balance
            + 0.15 * cardinality_score
            + 0.1 * location_score
        )
        candidates.append(
            TypeFieldCandidate(
                position=feature.position,
                values=feature.values,
                coverage=feature.coverage,
                score=round(score, 12),
                rationale=(
                    f"{feature.distinct_count} low-cardinality values",
                    f"coverage={feature.coverage:.3f}",
                    f"modal_fraction={feature.stability:.3f}",
                    "located near message prefix",
                ),
            )
        )
    return tuple(sorted(candidates, key=lambda item: (-item.score, item.position)))


def extract_features(
    samples: object,
    *,
    prefix_length: int = 4,
    max_positions: int = 256,
    type_field_search_length: int = 8,
) -> FeatureSet:
    """Extract bounded length, prefix, and positional-stability features."""

    for name, value in (
        ("prefix_length", prefix_length),
        ("max_positions", max_positions),
        ("type_field_search_length", type_field_search_length),
    ):
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    if max_positions == 0 and type_field_search_length:
        # This is valid, but no absolute-position feature can be produced.
        type_field_search_length = 0

    try:
        raw_values: tuple[object, ...] = tuple(samples)  # type: ignore[arg-type]
    except TypeError as exc:
        raise TypeError("samples must be an iterable") from exc
    raws = tuple(sample_bytes(sample) for sample in raw_values)
    if not raws:
        return FeatureSet((), (), prefix_length, max_positions, (), b"", (), ())

    position_count = min(max(len(raw) for raw in raws), max_positions)
    positions = _position_features(raws, position_count)
    variable_positions = tuple(
        position.position
        for position in positions
        if position.distinct_count > 1 or position.missing_count > 0
    )
    stable_positions = tuple(
        position for position in positions if position.coverage >= 0.8 and position.stability >= 0.8
    )

    sample_features: list[SampleFeature] = []
    variable_set = set(variable_positions)
    for index, raw in enumerate(raws):
        if stable_positions:
            matches = sum(
                position.position < len(raw) and raw[position.position] == position.modal_byte
                for position in stable_positions
            )
            stable_match_ratio = matches / len(stable_positions)
        else:
            stable_match_ratio = 1.0
        sample_features.append(
            SampleFeature(
                sample_index=index,
                raw=raw,
                length=len(raw),
                prefix=raw[:prefix_length],
                position_signature=tuple(
                    raw[position] if position < len(raw) else None
                    for position in range(position_count)
                ),
                stable_match_ratio=stable_match_ratio,
                variable_mask=tuple(
                    position in variable_set
                    and (position >= len(raw) or raw[position] != positions[position].modal_byte)
                    for position in range(position_count)
                ),
            )
        )

    length_counts = Counter(len(raw) for raw in raws)
    return FeatureSet(
        samples=tuple(sample_features),
        positions=positions,
        prefix_length=prefix_length,
        max_positions=max_positions,
        length_distribution=tuple(sorted(length_counts.items())),
        common_prefix=common_prefix(raws),
        variable_positions=variable_positions,
        candidate_type_positions=_type_candidates(
            positions,
            len(raws),
            min(type_field_search_length, position_count),
        ),
    )


# Concise alias useful to pipeline code.
compute_features = extract_features
