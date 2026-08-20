"""Natural-width monotonic counter detection."""

from __future__ import annotations

from collections import Counter
from itertools import pairwise

from wireinfer.config import ByteOrderName
from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples


def detect_counters(
    samples: object,
    *,
    widths: tuple[int, ...] = (1, 2, 4),
    endians: tuple[ByteOrderName, ...] = ("big", "little"),
) -> tuple[SemanticCandidate, ...]:
    """Detect fixed-step counters, natural wraps, duplicates, and lost-packet jumps."""

    messages = normalize_samples(samples)
    if len(messages) < 4:
        return ()
    minimum = min(map(len, messages))
    output: list[SemanticCandidate] = []
    for width in widths:
        modulus = 1 << (8 * width)
        for offset in range(0, minimum - width + 1):
            for endian in endians:
                values = [
                    int.from_bytes(message[offset : offset + width], endian, signed=False)
                    for message in messages
                ]
                if len(set(values)) < max(3, len(values) // 2):
                    continue
                deltas = [(right - left) % modulus for left, right in pairwise(values)]
                positive = [delta for delta in deltas if delta > 0]
                if not positive:
                    continue
                step, _ = Counter(positive).most_common(1)[0]
                if step > max(256, modulus // 8):
                    continue
                supported = sum(
                    delta == 0 or (delta % step == 0 and delta // step <= 32) for delta in deltas
                )
                support = supported / len(deltas)
                direct_step = deltas.count(step) / len(deltas)
                unique_ratio = len(set(values)) / len(values)
                wrap_count = sum(
                    right < left and delta <= step * 32
                    for (left, right), delta in zip(pairwise(values), deltas, strict=True)
                )
                jump_count = sum(delta > step and delta % step == 0 for delta in deltas)
                components = {
                    "monotonic_step_support": support,
                    "direct_step_support": direct_step,
                    "value_uniqueness": unique_ratio,
                    "natural_wrap_support": 1.0 if wrap_count else 0.5,
                }
                confidence = bounded_score(
                    components,
                    {
                        "monotonic_step_support": 0.45,
                        "direct_step_support": 0.25,
                        "value_uniqueness": 0.2,
                        "natural_wrap_support": 0.1,
                    },
                )
                if support < 0.75 or confidence < 0.6:
                    continue
                output.append(
                    SemanticCandidate(
                        role="counter",
                        start=offset,
                        end=offset + width,
                        confidence=confidence,
                        score_components=components,
                        hypothesis={
                            "width": width,
                            "endian": endian,
                            "step": step,
                            "modulus": modulus,
                            "wrap_count": wrap_count,
                            "jump_count": jump_count,
                        },
                        evidence=(
                            f"{supported}/{len(deltas)} transitions follow step {step} "
                            "or a bounded multiple",
                            f"{len(set(values))}/{len(values)} values are distinct",
                        ),
                        coverage=1.0,
                        alternatives=(
                            {
                                "role": "integer",
                                "reason": "ordering may induce an accidental monotonic trend",
                            },
                            {"endian": "little" if endian == "big" else "big"},
                        ),
                        warnings=(
                            "sample order is treated as observation order; timestamps or "
                            "per-flow grouping can strengthen this hypothesis",
                        ),
                    )
                )
    output.sort(
        key=lambda item: (
            item.confidence,
            -int(item.hypothesis["step"]),
            item.width,
            -item.start,
        ),
        reverse=True,
    )
    unique: list[SemanticCandidate] = []
    identities: set[tuple[int, int, int, int]] = set()
    for candidate in output:
        identity = (
            candidate.start,
            candidate.end,
            int(candidate.hypothesis["step"]),
            int(candidate.hypothesis["modulus"]),
        )
        if identity not in identities:
            unique.append(candidate)
            identities.add(identity)
    return tuple(unique)
