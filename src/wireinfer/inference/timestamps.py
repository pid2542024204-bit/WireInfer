"""Conservative timestamp candidates."""

from __future__ import annotations

from datetime import UTC, datetime
from itertools import pairwise

from wireinfer.config import ByteOrderName
from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples

_EARLIEST = datetime(2000, 1, 1, tzinfo=UTC).timestamp()
_LATEST = datetime(2100, 1, 1, tzinfo=UTC).timestamp()


def detect_timestamps(
    samples: object,
    *,
    widths: tuple[int, ...] = (4, 8),
    endians: tuple[ByteOrderName, ...] = ("big", "little"),
) -> tuple[SemanticCandidate, ...]:
    """Detect Unix seconds/milliseconds/microseconds or monotonic device time."""

    messages = normalize_samples(samples)
    if len(messages) < 3:
        return ()
    minimum = min(map(len, messages))
    output: list[SemanticCandidate] = []
    for width in widths:
        for offset in range(0, minimum - width + 1):
            for endian in endians:
                values = [
                    int.from_bytes(message[offset : offset + width], endian, signed=False)
                    for message in messages
                ]
                if len(set(values)) < 3:
                    continue
                candidates = {
                    "unix_seconds": [float(value) for value in values],
                    "unix_milliseconds": [value / 1_000.0 for value in values],
                    "unix_microseconds": [value / 1_000_000.0 for value in values],
                }
                for kind, seconds in candidates.items():
                    plausible = sum(_EARLIEST <= value <= _LATEST for value in seconds) / len(
                        seconds
                    )
                    monotonic = sum(right >= left for left, right in pairwise(values)) / (
                        len(values) - 1
                    )
                    variation = min(len(set(values)) / len(values), 1.0)
                    if plausible < 0.8:
                        continue
                    components = {
                        "calendar_range": plausible,
                        "monotonic_order": monotonic,
                        "value_variation": variation,
                        "natural_width": 1.0 if width in {4, 8} else 0.0,
                    }
                    confidence = bounded_score(
                        components,
                        {
                            "calendar_range": 0.5,
                            "monotonic_order": 0.25,
                            "value_variation": 0.15,
                            "natural_width": 0.1,
                        },
                    )
                    output.append(
                        SemanticCandidate(
                            role="timestamp",
                            start=offset,
                            end=offset + width,
                            confidence=confidence,
                            score_components=components,
                            hypothesis={
                                "format": kind,
                                "endian": endian,
                                "minimum_iso": datetime.fromtimestamp(
                                    min(seconds), UTC
                                ).isoformat(),
                                "maximum_iso": datetime.fromtimestamp(
                                    max(seconds), UTC
                                ).isoformat(),
                            },
                            evidence=(
                                f"{plausible:.1%} of decoded values lie between years "
                                "2000 and 2100",
                                f"{monotonic:.1%} of adjacent observations are non-decreasing",
                            ),
                            coverage=1.0,
                            alternatives=(
                                {
                                    "role": "integer",
                                    "reason": "calendar-range matching may be coincidental",
                                },
                                {"endian": "little" if endian == "big" else "big"},
                            ),
                            warnings=(
                                "timestamp remains a candidate until external protocol "
                                "context confirms its epoch and units",
                            ),
                        )
                    )
                # A monotonic device time has no defensible epoch. Keep it lower
                # confidence and label it explicitly rather than inventing dates.
                monotonic = sum(right >= left for left, right in pairwise(values)) / (
                    len(values) - 1
                )
                if monotonic >= 0.9 and not any(_EARLIEST <= value <= _LATEST for value in values):
                    components = {
                        "monotonic_order": monotonic,
                        "value_variation": len(set(values)) / len(values),
                        "unknown_epoch_penalty": 0.35,
                    }
                    output.append(
                        SemanticCandidate(
                            role="timestamp",
                            start=offset,
                            end=offset + width,
                            confidence=bounded_score(
                                components,
                                {
                                    "monotonic_order": 0.55,
                                    "value_variation": 0.25,
                                    "unknown_epoch_penalty": 0.2,
                                },
                            ),
                            score_components=components,
                            hypothesis={"format": "monotonic_device_time", "endian": endian},
                            evidence=(f"{monotonic:.1%} of adjacent values are non-decreasing",),
                            coverage=1.0,
                            alternatives=(
                                {
                                    "role": "counter",
                                    "reason": "a monotonic integer is also counter-like",
                                },
                            ),
                            warnings=("epoch and unit are unknown",),
                        )
                    )
    output.sort(key=lambda item: (item.confidence, -item.width, -item.start), reverse=True)
    return tuple(output)
