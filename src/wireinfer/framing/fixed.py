"""Fixed-frame-length candidates."""

from __future__ import annotations

from dataclasses import replace

from wireinfer.framing.scoring import (
    FrameRange,
    FramingCandidate,
    prefix_consistency,
    score_candidate,
    unexplained_ranges,
)


def _integer_parameter(candidate: FramingCandidate, name: str) -> int:
    value = candidate.parameters[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"framing parameter {name!r} must be an integer")
    return value


def infer_fixed_lengths(
    stream: bytes,
    *,
    min_frame_length: int = 2,
    max_frame_length: int = 4096,
    min_frames: int = 3,
    top_k: int = 8,
) -> tuple[FramingCandidate, ...]:
    """Rank bounded fixed-length interpretations of a byte stream."""

    if min_frame_length <= 0 or max_frame_length < min_frame_length:
        raise ValueError("invalid fixed-frame search bounds")
    upper = min(max_frame_length, len(stream) // min_frames)
    candidates: list[FramingCandidate] = []
    for size in range(min_frame_length, upper + 1):
        frame_count = len(stream) // size
        if frame_count < min_frames:
            continue
        ranges = tuple(FrameRange(index * size, (index + 1) * size) for index in range(frame_count))
        payloads = tuple(stream[item.start : item.end] for item in ranges)
        common_width, positional = prefix_consistency(payloads)
        # A completely stable one-byte prefix is useful evidence, while stability
        # across a larger magic receives a specificity bonus.
        magic = positional * min(0.55 + common_width * 0.15, 1.0)
        score, components = score_candidate(
            stream_size=len(stream),
            frames=ranges,
            magic_consistency=magic,
        )
        components["length_consistency"] = 1.0
        components["common_prefix_width"] = float(common_width)
        leftovers = unexplained_ranges(len(stream), ranges)
        warnings: tuple[str, ...] = ()
        if leftovers:
            warnings = (f"{sum(item.size for item in leftovers)} trailing byte(s) are unexplained",)
        candidates.append(
            FramingCandidate(
                kind="fixed",
                frames=ranges,
                score=score,
                score_components=components,
                parameters={"frame_length": size, "common_prefix_width": common_width},
                unexplained=leftovers,
                warnings=warnings,
            )
        )
    supported_sizes = [
        _integer_parameter(item, "frame_length")
        for item in candidates
        if item.score_components["common_prefix_width"] >= 1.0
        and item.score_components["covered_bytes_ratio"] >= 0.95
    ]
    if supported_sizes:
        fundamental = min(supported_sizes)
        rescored: list[FramingCandidate] = []
        for item in candidates:
            size = _integer_parameter(item, "frame_length")
            fit = fundamental / size if size % fundamental == 0 else 0.0
            components = dict(item.score_components)
            components["fundamental_period_fit"] = round(fit, 6)
            rescored.append(
                replace(
                    item,
                    score=round(0.65 * item.score + 0.35 * fit, 6),
                    score_components=components,
                )
            )
        candidates = rescored
    candidates.sort(
        key=lambda item: (
            item.score,
            float(item.score_components["common_prefix_width"]),
            item.covered_bytes,
            -_integer_parameter(item, "frame_length"),
        ),
        reverse=True,
    )
    return tuple(candidates[:top_k])
