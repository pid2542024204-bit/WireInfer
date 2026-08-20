"""Framing candidate orchestration."""

from __future__ import annotations

from dataclasses import replace

from wireinfer.config import ByteOrderName, InferenceConfig
from wireinfer.errors import InferenceError, ResourceLimitError
from wireinfer.framing.fixed import infer_fixed_lengths
from wireinfer.framing.length_field import infer_length_fields
from wireinfer.framing.scoring import FramingCandidate
from wireinfer.framing.syncword import infer_sync_words


def _deduplicate(candidates: list[FramingCandidate]) -> list[FramingCandidate]:
    output: list[FramingCandidate] = []
    seen: set[tuple[str, tuple[tuple[int, int], ...], tuple[tuple[str, str], ...]]] = set()
    for candidate in candidates:
        identity = (
            candidate.kind,
            tuple((frame.start, frame.end) for frame in candidate.frames),
            tuple(sorted((key, repr(value)) for key, value in candidate.parameters.items())),
        )
        if identity not in seen:
            output.append(candidate)
            seen.add(identity)
    return output


def _rescore_granularity(candidates: list[FramingCandidate]) -> list[FramingCandidate]:
    """Penalize hypotheses that explain a stream only by merging many real frames."""

    eligible = [
        item
        for item in candidates
        if item.score_components.get("covered_bytes_ratio", 0.0) >= 0.9
        and item.score_components.get("valid_frame_ratio", 0.0) >= 0.9
    ]
    maximum_frames = max((len(item.frames) for item in eligible), default=0)
    if maximum_frames == 0:
        return candidates
    output: list[FramingCandidate] = []
    for candidate in candidates:
        granularity = min(len(candidate.frames) / maximum_frames, 1.0)
        components = dict(candidate.score_components)
        components["frame_granularity"] = round(granularity, 6)
        output.append(
            replace(
                candidate,
                score=round(0.92 * candidate.score + 0.08 * granularity, 6),
                score_components=components,
            )
        )
    return output


def infer_framing(
    stream: bytes | bytearray | memoryview,
    config: InferenceConfig | None = None,
) -> tuple[FramingCandidate, ...]:
    """Return multiple ranked, deterministic boundary hypotheses."""

    settings = config or InferenceConfig()
    data = bytes(stream)
    if not data:
        raise InferenceError("cannot infer message boundaries from an empty byte stream")
    if len(data) > settings.max_total_bytes:
        raise ResourceLimitError(
            f"raw stream has {len(data)} bytes, above max_total_bytes={settings.max_total_bytes}",
            hint="raise max_total_bytes only for a trusted local input",
        )
    candidates: list[FramingCandidate] = []
    per_kind = max(4, settings.max_framing_candidates // 2)
    if settings.framing_hint in {"auto", "fixed"}:
        candidates.extend(infer_fixed_lengths(data, top_k=per_kind))
    if settings.framing_hint in {"auto", "sync"}:
        candidates.extend(infer_sync_words(data, top_k=per_kind))
    if settings.framing_hint in {"auto", "length"}:
        endians: tuple[ByteOrderName, ...] = (
            ("big", "little") if settings.byte_order_hint == "auto" else (settings.byte_order_hint,)
        )
        candidates.extend(
            infer_length_fields(
                data,
                endians=endians,
                max_frame_length=settings.max_sample_size,
                top_k=per_kind,
            )
        )
    candidates = _rescore_granularity(_deduplicate(candidates))
    candidates.sort(
        key=lambda item: (item.score, item.covered_bytes, len(item.frames), item.kind),
        reverse=True,
    )
    return tuple(candidates[: settings.max_framing_candidates])
