"""Unsigned and signed integer interpretations for proposed field ranges."""

from __future__ import annotations

import statistics
from collections.abc import Iterable

from wireinfer.config import ByteOrderName
from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples


def detect_integers(
    samples: object,
    ranges: Iterable[tuple[int, int]],
    *,
    endians: tuple[ByteOrderName, ...] = ("big", "little"),
) -> tuple[SemanticCandidate, ...]:
    """Describe numeric interpretations without inventing physical units or names."""

    messages = normalize_samples(samples)
    output: list[SemanticCandidate] = []
    for start, end in ranges:
        width = end - start
        if width not in {1, 2, 4, 8} or any(end > len(message) for message in messages):
            continue
        effective_endians = ("big",) if width == 1 else endians
        for endian in effective_endians:
            unsigned = [
                int.from_bytes(message[start:end], endian, signed=False) for message in messages
            ]
            signed = [
                int.from_bytes(message[start:end], endian, signed=True) for message in messages
            ]
            variation = min(len(set(unsigned)) / min(len(unsigned), 8), 1.0)
            nonconstant = 1.0 if len(set(unsigned)) > 1 else 0.0
            bounded_distribution = 1.0 - min(
                statistics.pstdev(unsigned) / max((1 << (8 * width)) - 1, 1), 1.0
            )
            components = {
                "natural_width": 1.0,
                "nonconstant": nonconstant,
                "value_variation": variation,
                "bounded_distribution": bounded_distribution,
            }
            confidence = bounded_score(
                components,
                {
                    "natural_width": 0.25,
                    "nonconstant": 0.25,
                    "value_variation": 0.25,
                    "bounded_distribution": 0.25,
                },
            )
            if confidence < 0.45:
                continue
            output.append(
                SemanticCandidate(
                    role="integer",
                    start=start,
                    end=end,
                    confidence=confidence,
                    score_components=components,
                    hypothesis={
                        "width": width,
                        "endian": endian,
                        "unsigned": {
                            "minimum": min(unsigned),
                            "maximum": max(unsigned),
                            "median": statistics.median(unsigned),
                        },
                        "signed": {
                            "minimum": min(signed),
                            "maximum": max(signed),
                            "median": statistics.median(signed),
                        },
                    },
                    evidence=(
                        f"range has a natural {width}-byte integer width",
                        f"decoded values span {min(unsigned)} through {max(unsigned)}",
                    ),
                    coverage=1.0,
                    alternatives=(
                        {"signed": True, "reason": "signedness requires external semantics"},
                        {"endian": "little" if endian == "big" else "big"},
                    ),
                    warnings=("no physical unit or domain-specific name is inferred",),
                )
            )
    output.sort(key=lambda item: (item.confidence, -item.width, -item.start), reverse=True)
    return tuple(output)
