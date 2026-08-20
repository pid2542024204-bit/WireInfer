"""Bounded reader for uninterpreted binary byte streams."""

from __future__ import annotations

from pathlib import Path

from wireinfer.models import Sample

from .common import (
    DEFAULT_LIMITS,
    InputFormatError,
    InputLimitError,
    InputLimits,
    SampleAccumulator,
    read_limited_file,
)


def parse_binary(
    data: bytes,
    *,
    source: str = "<memory>",
    limits: InputLimits = DEFAULT_LIMITS,
    frame_size: int | None = None,
    allow_trailing: bool = False,
) -> list[Sample]:
    """Normalize a raw stream, optionally applying an explicit fixed-size hint.

    With no hint the complete bounded stream is retained as one Sample so the
    framing engine can evaluate fixed-size, sync-word, and length-field
    candidates itself.  No message-boundary inference is hidden in this reader.
    """

    if not isinstance(data, bytes):
        raise TypeError("binary input must be bytes")
    if not data:
        raise InputFormatError(
            "raw binary input is empty",
            source=source,
            hint="Provide a file containing at least one byte",
        )
    if len(data) > limits.max_raw_stream_bytes:
        raise InputLimitError(
            f"raw stream size {len(data)} bytes exceeds "
            f"max_raw_stream_bytes={limits.max_raw_stream_bytes}",
            source=source,
            hint="Use a smaller stream or explicitly raise the raw-stream limit",
        )
    if len(data) > limits.max_total_bytes:
        raise InputLimitError(
            f"raw stream size {len(data)} bytes exceeds max_total_bytes={limits.max_total_bytes}",
            source=source,
            hint="Use a smaller stream or explicitly raise the total-byte limit",
        )
    if frame_size is None:
        return [
            Sample(
                raw=data,
                source=source,
                index=0,
                stream_offset=0,
                metadata={"input_format": "raw-binary", "framing": "unresolved"},
            )
        ]
    if isinstance(frame_size, bool) or not isinstance(frame_size, int) or frame_size <= 0:
        raise ValueError("frame_size must be a positive integer when provided")
    if frame_size > limits.max_sample_bytes:
        raise InputLimitError(
            f"frame_size={frame_size} exceeds max_sample_bytes={limits.max_sample_bytes}",
            source=source,
            hint="Choose a smaller frame size or explicitly raise the per-message limit",
        )
    remainder = len(data) % frame_size
    if remainder and not allow_trailing:
        raise InputFormatError(
            f"raw stream has {remainder} trailing byte(s) after fixed-size frames of "
            f"{frame_size} bytes",
            source=source,
            hint=(
                "Correct the frame-size hint or set allow_trailing=True to retain the partial tail"
            ),
        )
    accumulator = SampleAccumulator(source=source, limits=limits)
    offset = 0
    while offset < len(data):
        raw = data[offset : offset + frame_size]
        truncated = len(raw) != frame_size
        accumulator.add(
            raw,
            stream_offset=offset,
            metadata={
                "input_format": "raw-binary",
                "framing": "explicit-fixed-size",
                "frame_size": frame_size,
                "truncated": truncated,
            },
        )
        offset += len(raw)
    return accumulator.samples


def load_binary(
    path: str | Path,
    *,
    limits: InputLimits = DEFAULT_LIMITS,
    frame_size: int | None = None,
    allow_trailing: bool = False,
) -> list[Sample]:
    data, source = read_limited_file(path, limits)
    return parse_binary(
        data,
        source=source,
        limits=limits,
        frame_size=frame_size,
        allow_trailing=allow_trailing,
    )


load_raw_binary = load_binary
