"""Bounded length-field model search."""

from __future__ import annotations

from bisect import bisect_left
from collections.abc import Iterable

from wireinfer.config import ByteOrderName
from wireinfer.framing.scoring import (
    FrameRange,
    FramingCandidate,
    prefix_consistency,
    score_candidate,
    unexplained_ranges,
)
from wireinfer.framing.syncword import SyncWord, discover_sync_words


def _integer_parameter(candidate: FramingCandidate, name: str) -> int:
    value = candidate.parameters[name]
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"framing parameter {name!r} must be an integer")
    return value


def _read_length(
    stream: bytes,
    start: int,
    offset: int,
    width: int,
    endian: ByteOrderName,
) -> int | None:
    field_start = start + offset
    field_end = field_start + width
    if field_end > len(stream):
        return None
    return int.from_bytes(stream[field_start:field_end], endian, signed=False)


def _parse_without_sync(
    stream: bytes,
    *,
    offset: int,
    width: int,
    endian: ByteOrderName,
    adjustment: int,
    max_frame_length: int,
) -> tuple[tuple[FrameRange, ...], int, int]:
    frames: list[FrameRange] = []
    cursor = 0
    observations = 0
    while cursor + offset + width <= len(stream):
        observations += 1
        value = _read_length(stream, cursor, offset, width, endian)
        if value is None:
            break
        total = value + adjustment
        minimum = offset + width
        if total < minimum or total > max_frame_length or cursor + total > len(stream):
            break
        frames.append(FrameRange(cursor, cursor + total))
        cursor += total
    return tuple(frames), len(frames), observations


def _parse_at_syncs(
    stream: bytes,
    word: SyncWord,
    *,
    offset: int,
    width: int,
    endian: ByteOrderName,
    adjustment: int,
    max_frame_length: int,
) -> tuple[tuple[FrameRange, ...], int, int, int]:
    frames: list[FrameRange] = []
    valid = 0
    recoveries = 0
    offsets = word.offsets
    index = 0
    observations = 0
    while index < len(offsets):
        start = offsets[index]
        observations += 1
        value = _read_length(stream, start, offset, width, endian)
        if value is None:
            recoveries += 1
            index += 1
            continue
        total = value + adjustment
        minimum = max(len(word.value), offset + width)
        if total < minimum or total > max_frame_length or start + total > len(stream):
            recoveries += 1
            index += 1
            continue
        expected_end = start + total
        next_index = bisect_left(offsets, expected_end, lo=index + 1)
        if next_index < len(offsets):
            next_sync = offsets[next_index]
            if next_sync > expected_end + 4:
                recoveries += 1
                index += 1
                continue
        else:
            next_sync = len(stream)
            if next_sync > expected_end + 4:
                recoveries += 1
                index += 1
                continue
        if expected_end > next_sync:
            recoveries += 1
            index += 1
            continue
        frames.append(FrameRange(start, expected_end))
        valid += 1
        if next_index >= len(offsets):
            break
        index = next_index
    return tuple(frames), valid, observations, recoveries


def _adjustments(offset: int, width: int, maximum: int) -> Iterable[int]:
    # Try total length first, then natural header size, then every other bounded
    # payload-overhead interpretation in stable order.
    preferred = [0, offset + width]
    yield from dict.fromkeys(preferred + list(range(1, maximum + 1)))


def infer_length_fields(
    stream: bytes,
    *,
    max_offset: int = 8,
    widths: tuple[int, ...] = (1, 2, 4),
    endians: tuple[ByteOrderName, ...] = ("big", "little"),
    max_adjustment: int = 24,
    max_frame_length: int = 1_048_576,
    min_frames: int = 3,
    top_k: int = 16,
) -> tuple[FramingCandidate, ...]:
    """Search explicit total/payload length models with fixed finite bounds."""

    if max_offset < 0 or max_adjustment < 0 or max_frame_length <= 0:
        raise ValueError("length-field search bounds must be non-negative")
    all_sync_words = discover_sync_words(stream, max_words=256)
    maximum_sync_support = max((word.support for word in all_sync_words), default=1)
    ranked_contexts = sorted(
        all_sync_words,
        key=lambda word: (
            word.offsets[0] == 0,
            word.support,
            len(word.value),
            word.specificity,
        ),
        reverse=True,
    )[:24]
    contexts: tuple[SyncWord | None, ...] = (None, *ranked_contexts)
    candidates: list[FramingCandidate] = []
    seen: set[tuple[tuple[FrameRange, ...], int, int, str, int, str]] = set()
    for word in contexts:
        for offset in range(max_offset + 1):
            for width in widths:
                for endian in endians:
                    for adjustment in _adjustments(offset, width, max_adjustment):
                        recoveries = 0
                        if word is None:
                            frames, valid, total = _parse_without_sync(
                                stream,
                                offset=offset,
                                width=width,
                                endian=endian,
                                adjustment=adjustment,
                                max_frame_length=max_frame_length,
                            )
                            sync_hex = ""
                        else:
                            frames, valid, total, recoveries = _parse_at_syncs(
                                stream,
                                word,
                                offset=offset,
                                width=width,
                                endian=endian,
                                adjustment=adjustment,
                                max_frame_length=max_frame_length,
                            )
                            sync_hex = word.value.hex()
                        if len(frames) < min_frames:
                            continue
                        field_values = {
                            _read_length(stream, frame.start, offset, width, endian)
                            for frame in frames
                        }
                        if len(field_values) < 2:
                            # A constant byte can always be made to look like a fixed
                            # length through a fitted adjustment. Fixed framing is the
                            # simpler and better-supported explanation in that case.
                            continue
                        identity = (frames, offset, width, endian, adjustment, sync_hex)
                        if identity in seen:
                            continue
                        seen.add(identity)
                        if word is None:
                            payloads = tuple(stream[item.start : item.end] for item in frames)
                            common_width, positional = prefix_consistency(payloads)
                            magic = positional * min(0.55 + common_width * 0.15, 1.0)
                        else:
                            common_width = len(word.value)
                            magic = min(1.0, 0.55 + len(word.value) * 0.1125)
                        score, components = score_candidate(
                            stream_size=len(stream),
                            frames=frames,
                            expected_boundaries=total,
                            magic_consistency=magic,
                            valid_observations=valid,
                            total_observations=total,
                            corruption_recoveries=recoveries,
                        )
                        components["length_consistency"] = 1.0
                        components["common_prefix_width"] = float(common_width)
                        components["length_value_variation"] = min(
                            len(field_values) / min(len(frames), 8), 1.0
                        )
                        exact_coverage = components["covered_bytes_ratio"]
                        early_field = max(0.0, 1.0 - offset / max(max_offset + 1, 1))
                        adjustment_simplicity = max(
                            0.0, 1.0 - abs(adjustment) / max(max_adjustment, 1)
                        )
                        if word is None:
                            context_completeness = 1.0
                        else:
                            starts_near_beginning = 1.0 if word.offsets[0] == 0 else 0.0
                            context_completeness = (
                                min(len(frames) / max(word.support, 1), 1.0) * starts_near_beginning
                            )
                        common_prefix_support = min(common_width / 2.0, 1.0)
                        complete_partition = 1.0 if exact_coverage >= 0.999999 else 0.0
                        components["early_field_position"] = round(early_field, 6)
                        components["adjustment_simplicity"] = round(adjustment_simplicity, 6)
                        components["context_completeness"] = round(context_completeness, 6)
                        components["common_prefix_support"] = round(common_prefix_support, 6)
                        components["complete_partition"] = complete_partition
                        score = round(
                            0.25 * score
                            + 0.18 * exact_coverage
                            + 0.08 * complete_partition
                            + 0.09 * early_field
                            + 0.09 * adjustment_simplicity
                            + 0.09 * components["length_value_variation"]
                            + 0.13 * context_completeness
                            + 0.09 * common_prefix_support,
                            6,
                        )
                        frame_denominator = maximum_sync_support if word is None else word.support
                        frame_support = min(len(frames) / max(frame_denominator, 1), 1.0)
                        components["relative_frame_support"] = round(frame_support, 6)
                        score = round(
                            min(1.0, 0.68 * score + 0.18 * frame_support + 0.16),
                            6,
                        )
                        leftovers = unexplained_ranges(len(stream), frames)
                        interpretation = (
                            "total_frame_length" if adjustment == 0 else "value_plus_constant"
                        )
                        warnings: tuple[str, ...] = ()
                        if recoveries:
                            warnings = (
                                f"rejected {recoveries} sync-delimited observation(s) "
                                "that contradicted the length model",
                            )
                        candidates.append(
                            FramingCandidate(
                                kind="length",
                                frames=frames,
                                score=score,
                                score_components=components,
                                parameters={
                                    "field_offset": offset,
                                    "field_width": width,
                                    "endian": endian,
                                    "length_adjustment": adjustment,
                                    "interpretation": interpretation,
                                    "sync_word": sync_hex or None,
                                },
                                unexplained=leftovers,
                                warnings=warnings,
                            )
                        )
    candidates.sort(
        key=lambda item: (
            item.score,
            item.covered_bytes,
            len(item.frames),
            -_integer_parameter(item, "field_width"),
            -_integer_parameter(item, "field_offset"),
        ),
        reverse=True,
    )
    return tuple(candidates[:top_k])
