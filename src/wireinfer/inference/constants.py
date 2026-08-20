"""Constant and leading magic detection."""

from __future__ import annotations

from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples
from wireinfer.inference.entropy import column_profiles


def detect_constants(
    samples: object,
    *,
    minimum_majority: float = 0.95,
    minimum_coverage: float = 0.8,
) -> tuple[SemanticCandidate, ...]:
    """Group adjacent highly stable columns into multi-byte constants."""

    messages = normalize_samples(samples)
    profiles = column_profiles(messages)
    stable = [
        profile.coverage >= minimum_coverage and profile.majority_ratio >= minimum_majority
        for profile in profiles
    ]
    output: list[SemanticCandidate] = []
    cursor = 0
    while cursor < len(stable):
        if not stable[cursor]:
            cursor += 1
            continue
        end = cursor + 1
        while end < len(stable) and stable[end]:
            end += 1
        selected = profiles[cursor:end]
        value = bytes(profile.majority_value for profile in selected)
        coverage = min(profile.coverage for profile in selected)
        stability = min(profile.majority_ratio for profile in selected)
        leading = 1.0 if cursor == 0 else 0.0
        width_support = min(len(value) / 4.0, 1.0)
        components = {
            "stability": stability,
            "sample_coverage": coverage,
            "leading_position": leading,
            "multi_byte_specificity": width_support,
        }
        role = "magic" if cursor == 0 and len(value) <= 8 else "constant"
        output.append(
            SemanticCandidate(
                role=role,
                start=cursor,
                end=end,
                confidence=bounded_score(
                    components,
                    {
                        "stability": 0.45,
                        "sample_coverage": 0.25,
                        "leading_position": 0.2,
                        "multi_byte_specificity": 0.1,
                    },
                ),
                score_components=components,
                hypothesis={"value_hex": value.hex()},
                evidence=(
                    f"majority value is stable in at least {stability:.1%} of present samples",
                    f"range is present in at least {coverage:.1%} of samples",
                ),
                coverage=coverage,
                alternatives=(
                    {
                        "role": "constant" if role == "magic" else "unknown",
                        "reason": "role depends on framing context",
                    },
                ),
            )
        )
        cursor = end
    return tuple(output)
