"""Byte-column measurements used as observed evidence."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass
from itertools import pairwise

from wireinfer.inference.common import normalize_samples


def shannon_entropy(values: bytes | list[int] | tuple[int, ...]) -> float:
    """Return Shannon entropy in bits for a finite byte sequence."""

    if not values:
        return 0.0
    counts = Counter(values)
    size = len(values)
    return -sum((count / size) * math.log2(count / size) for count in counts.values())


@dataclass(frozen=True, slots=True)
class ColumnProfile:
    offset: int
    present: int
    coverage: float
    entropy_bits: float
    normalized_entropy: float
    distinct_values: int
    majority_value: int
    majority_ratio: float
    change_ratio: float
    printable_ratio: float
    nul_ratio: float


def column_profiles(samples: object) -> tuple[ColumnProfile, ...]:
    """Measure every byte column, including variable-length coverage."""

    messages = normalize_samples(samples)
    maximum = max(map(len, messages))
    output: list[ColumnProfile] = []
    for offset in range(maximum):
        values = [message[offset] for message in messages if offset < len(message)]
        counts = Counter(values)
        majority, majority_count = counts.most_common(1)[0]
        transitions = sum(left != right for left, right in pairwise(values))
        entropy = shannon_entropy(values)
        output.append(
            ColumnProfile(
                offset=offset,
                present=len(values),
                coverage=len(values) / len(messages),
                entropy_bits=round(entropy, 6),
                normalized_entropy=round(entropy / 8.0, 6),
                distinct_values=len(counts),
                majority_value=majority,
                majority_ratio=round(majority_count / len(values), 6),
                change_ratio=round(transitions / max(len(values) - 1, 1), 6),
                printable_ratio=round(
                    sum(value in {9, 10, 13} or 32 <= value <= 126 for value in values)
                    / len(values),
                    6,
                ),
                nul_ratio=round(values.count(0) / len(values), 6),
            )
        )
    return tuple(output)


def adjacent_covariance(samples: object, left_offset: int) -> float:
    """Return normalized absolute covariance for adjacent byte columns."""

    messages = normalize_samples(samples)
    pairs = [
        (message[left_offset], message[left_offset + 1])
        for message in messages
        if left_offset + 1 < len(message)
    ]
    if len(pairs) < 2:
        return 0.0
    left_mean = sum(left for left, _ in pairs) / len(pairs)
    right_mean = sum(right for _, right in pairs) / len(pairs)
    covariance = sum((left - left_mean) * (right - right_mean) for left, right in pairs) / len(
        pairs
    )
    left_variance = sum((left - left_mean) ** 2 for left, _ in pairs) / len(pairs)
    right_variance = sum((right - right_mean) ** 2 for _, right in pairs) / len(pairs)
    denominator = math.sqrt(left_variance * right_variance)
    return round(abs(covariance / denominator), 6) if denominator else 0.0
