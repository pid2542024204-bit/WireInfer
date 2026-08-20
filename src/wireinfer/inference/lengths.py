"""Length-field semantic hypotheses for already framed messages."""

from __future__ import annotations

from collections import Counter

from wireinfer.config import ByteOrderName
from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples


def detect_length_fields(
    samples: object,
    *,
    max_offset: int = 8,
    widths: tuple[int, ...] = (1, 2, 4),
    endians: tuple[ByteOrderName, ...] = ("big", "little"),
    maximum_adjustment: int = 32,
) -> tuple[SemanticCandidate, ...]:
    """Relate decoded fields to total or remaining message lengths."""

    messages = normalize_samples(samples)
    output: list[SemanticCandidate] = []
    limit = min(max_offset, min(map(len, messages)) - 1)
    for offset in range(limit + 1):
        for width in widths:
            if any(offset + width > len(message) for message in messages):
                continue
            for endian in endians:
                values = [
                    int.from_bytes(message[offset : offset + width], endian, signed=False)
                    for message in messages
                ]
                if len(set(values)) < 2:
                    continue
                relations = {
                    "total_frame_length": [
                        len(message) - value
                        for message, value in zip(messages, values, strict=True)
                    ],
                    "remaining_after_field": [
                        len(message) - (offset + width) - value
                        for message, value in zip(messages, values, strict=True)
                    ],
                }
                for relation, adjustments in relations.items():
                    adjustment_counts = Counter(adjustments)
                    adjustment, matches = adjustment_counts.most_common(1)[0]
                    if abs(adjustment) > maximum_adjustment:
                        continue
                    match_ratio = matches / len(messages)
                    if match_ratio < 0.75:
                        continue
                    coverage = 1.0
                    variability = min(len(set(values)) / min(len(values), 8), 1.0)
                    small_adjustment = 1.0 - abs(adjustment) / max(maximum_adjustment, 1)
                    components = {
                        "relation_match": match_ratio,
                        "value_variability": variability,
                        "small_adjustment": small_adjustment,
                        "sample_coverage": coverage,
                    }
                    confidence = bounded_score(
                        components,
                        {
                            "relation_match": 0.6,
                            "value_variability": 0.15,
                            "small_adjustment": 0.1,
                            "sample_coverage": 0.15,
                        },
                    )
                    failed = [
                        index
                        for index, observed in enumerate(adjustments)
                        if observed != adjustment
                    ]
                    output.append(
                        SemanticCandidate(
                            role="length",
                            start=offset,
                            end=offset + width,
                            confidence=confidence,
                            score_components=components,
                            hypothesis={
                                "endian": endian,
                                "width": width,
                                "relation": relation,
                                "adjustment": adjustment,
                                "matched_samples": matches,
                                "failed_samples": failed,
                            },
                            evidence=(
                                f"decoded value matches {relation} with adjustment {adjustment} "
                                f"in {matches}/{len(messages)} samples",
                                f"field takes {len(set(values))} distinct values",
                            ),
                            coverage=coverage,
                            alternatives=(
                                {
                                    "role": "integer",
                                    "reason": "numeric correlation can be coincidental",
                                },
                                {"endian": "little" if endian == "big" else "big"},
                            ),
                            warnings=(f"{len(failed)} sample(s) contradict this relation",)
                            if failed
                            else (),
                        )
                    )
    output.sort(
        key=lambda item: (
            item.confidence,
            item.hypothesis["relation"] == "total_frame_length",
            -item.width,
            -item.start,
        ),
        reverse=True,
    )
    return tuple(output)
