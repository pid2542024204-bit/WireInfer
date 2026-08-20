"""Stable repeated-byte padding hypotheses."""

from __future__ import annotations

from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples
from wireinfer.inference.entropy import column_profiles


def detect_padding(samples: object, *, minimum_width: int = 2) -> tuple[SemanticCandidate, ...]:
    messages = normalize_samples(samples)
    profiles = column_profiles(messages)
    output: list[SemanticCandidate] = []
    cursor = 0
    while cursor < len(profiles):
        profile = profiles[cursor]
        if profile.majority_ratio < 0.98 or profile.coverage < 0.8:
            cursor += 1
            continue
        value = profile.majority_value
        end = cursor + 1
        while (
            end < len(profiles)
            and profiles[end].majority_value == value
            and profiles[end].majority_ratio >= 0.98
            and profiles[end].coverage >= 0.8
        ):
            end += 1
        if end - cursor < minimum_width:
            cursor = end
            continue
        suffix = end == max(map(len, messages))
        conventional = value in {0x00, 0xFF}
        components = {
            "stability": min(item.majority_ratio for item in profiles[cursor:end]),
            "repeated_byte": 1.0,
            "suffix_position": 1.0 if suffix else 0.0,
            "conventional_value": 1.0 if conventional else 0.5,
        }
        confidence = bounded_score(
            components,
            {
                "stability": 0.4,
                "repeated_byte": 0.2,
                "suffix_position": 0.25,
                "conventional_value": 0.15,
            },
        )
        output.append(
            SemanticCandidate(
                role="padding",
                start=cursor,
                end=end,
                confidence=confidence,
                score_components=components,
                hypothesis={"byte_value": value, "width": end - cursor},
                evidence=(
                    f"0x{value:02x} repeats across {end - cursor} adjacent positions",
                    "values are stable in at least 98% of present samples",
                ),
                coverage=min(item.coverage for item in profiles[cursor:end]),
                alternatives=(
                    {
                        "role": "constant",
                        "reason": "padding is a semantic interpretation of constant bytes",
                    },
                ),
            )
        )
        cursor = end
    return tuple(output)
