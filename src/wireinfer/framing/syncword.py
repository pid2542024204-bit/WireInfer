"""Repeated sync-word discovery and boundary candidates."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from itertools import pairwise

from wireinfer.framing.scoring import (
    FrameRange,
    FramingCandidate,
    score_candidate,
    unexplained_ranges,
)


def _integer_parameter(candidate: FramingCandidate, name: str) -> int:
    value = candidate.parameters[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"framing parameter {name!r} must be an integer")
    return value


@dataclass(frozen=True, slots=True)
class SyncWord:
    value: bytes
    offsets: tuple[int, ...]
    support: int
    specificity: float


def _non_overlapping_offsets(stream: bytes, value: bytes) -> tuple[int, ...]:
    offsets: list[int] = []
    cursor = 0
    while True:
        index = stream.find(value, cursor)
        if index < 0:
            break
        offsets.append(index)
        cursor = index + len(value)
    return tuple(offsets)


def discover_sync_words(
    stream: bytes,
    *,
    min_width: int = 1,
    max_width: int = 4,
    min_occurrences: int = 3,
    max_words: int = 32,
) -> tuple[SyncWord, ...]:
    """Find repeated 1--4 byte words with bounded memory use."""

    if min_width <= 0 or max_width < min_width:
        raise ValueError("invalid sync-word width bounds")
    counts: dict[bytes, int] = {}
    max_width = min(max_width, len(stream))
    for width in range(min_width, max_width + 1):
        for offset in range(0, len(stream) - width + 1):
            value = stream[offset : offset + width]
            counts[value] = counts.get(value, 0) + 1
    words: list[SyncWord] = []
    for value, raw_count in counts.items():
        if raw_count < min_occurrences:
            continue
        offsets = _non_overlapping_offsets(stream, value)
        if len(offsets) < min_occurrences:
            continue
        gaps = [right - left for left, right in pairwise(offsets)]
        separated_ratio = sum(gap > len(value) for gap in gaps) / len(gaps) if gaps else 0.0
        if not gaps or separated_ratio < 0.7:
            continue
        # Longer words are exponentially less likely to repeat by accident. The
        # support term saturates so common payload bytes cannot dominate specificity.
        specificity = min(1.0, len(value) / 4.0 + min(len(offsets), 8) / 16.0)
        words.append(SyncWord(value, offsets, len(offsets), round(specificity, 6)))
    words.sort(key=lambda item: (item.specificity, len(item.value), item.support), reverse=True)
    # Suppress strict prefixes that identify the exact same boundaries as a longer word.
    output: list[SyncWord] = []
    for word in words:
        if any(
            len(existing.value) > len(word.value)
            and existing.value.startswith(word.value)
            and existing.offsets == word.offsets
            for existing in output
        ):
            continue
        output.append(word)
        if len(output) >= max_words:
            break
    return tuple(output)


def infer_sync_words(
    stream: bytes,
    *,
    min_occurrences: int = 3,
    top_k: int = 8,
) -> tuple[FramingCandidate, ...]:
    """Turn repeated words into frame ranges while retaining leading/trailing noise."""

    candidates: list[FramingCandidate] = []
    words = discover_sync_words(
        stream,
        min_occurrences=min_occurrences,
        max_words=256,
    )
    maximum_support = max((word.support for word in words), default=1)
    for word in words:
        offsets = word.offsets
        raw_lengths = [right - left for left, right in pairwise(offsets)]
        if len(stream) - offsets[-1] >= len(word.value):
            raw_lengths.append(len(stream) - offsets[-1])
        mode_length, mode_count = Counter(raw_lengths).most_common(1)[0]
        fixed_like = mode_length > len(word.value) and mode_count / max(len(raw_lengths), 1) >= 0.55
        if fixed_like:
            filtered = [offsets[0]]
            search_index = 1
            while search_index < len(offsets):
                minimum_next = filtered[-1] + mode_length
                maximum_next = minimum_next + 4
                while search_index < len(offsets) and offsets[search_index] < minimum_next:
                    search_index += 1
                if search_index >= len(offsets) or offsets[search_index] > maximum_next:
                    break
                filtered.append(offsets[search_index])
                search_index += 1
            ranges = [FrameRange(start, start + mode_length) for start in filtered[:-1]]
            final_start = filtered[-1]
            if final_start + mode_length <= len(stream):
                ranges.append(FrameRange(final_start, final_start + mode_length))
        else:
            ranges = [FrameRange(left, right) for left, right in pairwise(offsets)]
            if offsets[-1] < len(stream) and len(stream) - offsets[-1] >= len(word.value):
                ranges.append(FrameRange(offsets[-1], len(stream)))
        if len(ranges) < min_occurrences:
            continue
        frame_tuple = tuple(ranges)
        magic = min(1.0, 0.55 + len(word.value) * 0.1125)
        score, components = score_candidate(
            stream_size=len(stream),
            frames=frame_tuple,
            expected_boundaries=len(offsets),
            magic_consistency=magic,
        )
        lengths = [frame.size for frame in frame_tuple]
        components["length_consistency"] = round(
            1.0 - (max(lengths) - min(lengths)) / max(max(lengths), 1), 6
        )
        components["sync_specificity"] = word.specificity
        components["fixed_gap_support"] = round(mode_count / max(len(raw_lengths), 1), 6)
        relative_support = word.support / maximum_support
        components["relative_sync_support"] = round(relative_support, 6)
        prefix_support = max(
            (
                other.support
                for other in words
                if len(other.value) < len(word.value) and word.value.startswith(other.value)
            ),
            default=word.support,
        )
        boundary_completeness = min(word.support / prefix_support, 1.0)
        starts_near_beginning = 1.0 if offsets[0] == 0 else 0.0
        components["prefix_boundary_completeness"] = round(boundary_completeness, 6)
        components["starts_near_stream_beginning"] = round(starts_near_beginning, 6)
        score = round(
            0.35 * score
            + 0.1 * relative_support
            + 0.2 * components["length_consistency"]
            + 0.05 * word.specificity
            + 0.1 * starts_near_beginning
            + 0.2 * boundary_completeness,
            6,
        )
        leftovers = unexplained_ranges(len(stream), frame_tuple)
        warnings: tuple[str, ...] = ()
        if leftovers:
            warnings = ("bytes before the first sync word are retained as unexplained noise",)
        candidates.append(
            FramingCandidate(
                kind="sync",
                frames=frame_tuple,
                score=score,
                score_components=components,
                parameters={
                    "sync_word": word.value.hex(),
                    "sync_width": len(word.value),
                    "occurrences": word.support,
                },
                unexplained=leftovers,
                warnings=warnings,
            )
        )
    candidates.sort(
        key=lambda item: (
            item.score,
            float(item.score_components["sync_specificity"]),
            _integer_parameter(item, "sync_width"),
        ),
        reverse=True,
    )
    return tuple(candidates[:top_k])
