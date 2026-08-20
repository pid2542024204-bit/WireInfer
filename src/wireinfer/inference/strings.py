"""Printable fixed-width and NUL-terminated string detection."""

from __future__ import annotations

from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples
from wireinfer.inference.entropy import column_profiles


def detect_strings(
    samples: object,
    *,
    minimum_printable_ratio: float = 0.8,
    minimum_width: int = 2,
) -> tuple[SemanticCandidate, ...]:
    """Find contiguous regions that safely decode as ASCII/UTF-8 text candidates."""

    messages = normalize_samples(samples)
    profiles = column_profiles(messages)
    printable = [
        profile.coverage >= 0.8 and profile.printable_ratio >= minimum_printable_ratio
        for profile in profiles
    ]
    output: list[SemanticCandidate] = []
    cursor = 0
    while cursor < len(printable):
        if not printable[cursor]:
            cursor += 1
            continue
        end = cursor + 1
        while end < len(printable) and printable[end]:
            end += 1
        if end - cursor < minimum_width:
            cursor = end
            continue
        present_messages = [message for message in messages if len(message) >= end]
        decoded = [message[cursor:end] for message in present_messages]
        strict_utf8 = sum(_is_utf8(value.rstrip(b"\x00")) for value in decoded) / len(
            present_messages
        )
        printable_ratio = min(profile.printable_ratio for profile in profiles[cursor:end])
        coverage = len(present_messages) / len(messages)
        nul_terminated = sum(
            end < len(message) and message[end] == 0 for message in present_messages
        ) / len(present_messages)
        components = {
            "printable_ratio": printable_ratio,
            "utf8_decodable": strict_utf8,
            "sample_coverage": coverage,
            "contiguous_width": min((end - cursor) / 8.0, 1.0),
        }
        confidence = bounded_score(
            components,
            {
                "printable_ratio": 0.45,
                "utf8_decodable": 0.2,
                "sample_coverage": 0.2,
                "contiguous_width": 0.15,
            },
        )
        output.append(
            SemanticCandidate(
                role="string",
                start=cursor,
                end=end,
                confidence=confidence,
                score_components=components,
                hypothesis={
                    "encoding": "ascii" if printable_ratio == 1.0 else "utf-8",
                    "fixed_width": end - cursor,
                    "nul_terminated_ratio": nul_terminated,
                    "examples": [value.decode("utf-8", errors="replace") for value in decoded[:5]],
                },
                evidence=(
                    f"each column is printable in at least {printable_ratio:.1%} of samples",
                    f"{strict_utf8:.1%} of observed byte strings decode as UTF-8",
                ),
                coverage=coverage,
                alternatives=(
                    {
                        "role": "payload",
                        "reason": "binary payloads can coincidentally be printable",
                    },
                ),
            )
        )
        cursor = end
    return tuple(output)


def _is_utf8(value: bytes) -> bool:
    try:
        value.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    return True
