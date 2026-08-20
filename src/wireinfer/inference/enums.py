"""Low-cardinality enum and message-type hypotheses."""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Sequence

from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples


def detect_enums(
    samples: object,
    *,
    cluster_labels: Sequence[int] | None = None,
    max_cardinality: int = 16,
) -> tuple[SemanticCandidate, ...]:
    """Detect repeated low-cardinality byte values, optionally scored against clusters."""

    messages = normalize_samples(samples)
    if cluster_labels is not None and len(cluster_labels) != len(messages):
        raise ValueError("cluster_labels must have one entry per sample")
    maximum = min(map(len, messages))
    output: list[SemanticCandidate] = []
    useful_limit = min(max_cardinality, max(2, int(math.sqrt(len(messages))) + 1))
    for offset in range(maximum):
        values = [message[offset] for message in messages]
        counts = Counter(values)
        cardinality = len(counts)
        if cardinality < 2 or cardinality > useful_limit:
            continue
        repetition = 1.0 - cardinality / len(values)
        balance = min(counts.values()) / max(counts.values())
        association = 0.0
        if cluster_labels is not None:
            by_value: dict[int, Counter[int]] = defaultdict(Counter)
            for value, label in zip(values, cluster_labels, strict=True):
                by_value[value][label] += 1
            correctly_associated = sum(group.most_common(1)[0][1] for group in by_value.values())
            association = correctly_associated / len(values)
        length_association_groups: dict[int, set[int]] = defaultdict(set)
        for value, message in zip(values, messages, strict=True):
            length_association_groups[value].add(len(message))
        stable_length_groups = (
            sum(len(lengths) == 1 for lengths in length_association_groups.values()) / cardinality
        )
        components = {
            "low_cardinality": 1.0 - (cardinality - 2) / max(useful_limit - 1, 1),
            "repeated_support": repetition,
            "value_balance": balance,
            "cluster_association": association,
            "length_association": stable_length_groups,
        }
        role = "message_type" if max(association, stable_length_groups) >= 0.8 else "enum"
        weights = {
            "low_cardinality": 0.25,
            "repeated_support": 0.25,
            "value_balance": 0.1,
            "cluster_association": 0.25 if cluster_labels is not None else 0.0,
            "length_association": 0.15,
        }
        confidence = bounded_score(components, weights)
        if confidence < 0.45:
            continue
        output.append(
            SemanticCandidate(
                role=role,
                start=offset,
                end=offset + 1,
                confidence=confidence,
                score_components=components,
                hypothesis={
                    "values": [
                        {"value": value, "sample_count": count}
                        for value, count in sorted(counts.items())
                    ]
                },
                evidence=(
                    f"{cardinality} distinct values across {len(values)} samples",
                    f"most frequent value appears {max(counts.values())} times",
                ),
                coverage=1.0,
                alternatives=(
                    {
                        "role": "enum" if role == "message_type" else "integer",
                        "reason": "low cardinality alone does not prove semantics",
                    },
                ),
            )
        )
    return tuple(sorted(output, key=lambda item: (item.confidence, -item.start), reverse=True))
