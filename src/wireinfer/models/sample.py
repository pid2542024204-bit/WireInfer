"""Normalized input samples used throughout WireInfer.

The ingest layer deliberately normalizes every supported file format into this
small immutable model.  Keeping the original bytes intact is important: later
inference stages must be able to account for every byte rather than silently
discarding data they do not understand.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


def _encode_metadata_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("sample metadata cannot contain NaN or infinity")
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("sample metadata mapping keys must be strings")
        return {key: _encode_metadata_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode_metadata_value(item) for item in value]
    raise TypeError(f"sample metadata contains unsupported value type {type(value).__name__}")


def _decode_metadata_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        if set(value) == {"$bytes"} and isinstance(value["$bytes"], str):
            try:
                return bytes.fromhex(value["$bytes"])
            except ValueError as exc:
                raise ValueError("sample metadata has invalid hexadecimal $bytes") from exc
        return {str(key): _decode_metadata_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_metadata_value(item) for item in value]
    return value


def _validate_optional_label(value: str | None, name: str) -> None:
    if value is not None and (not isinstance(value, str) or not value.strip()):
        raise ValueError(f"{name} must be a non-empty string when provided")


@dataclass(frozen=True, slots=True)
class Sample:
    """One normalized protocol message or a contiguous byte-stream region.

    ``stream_offset`` is an offset in the source stream when one is known.  For
    TCP captures it is the first TCP sequence number represented by ``raw``;
    for a raw file it is a zero-based file offset.
    """

    raw: bytes
    source: str
    index: int
    timestamp: float | None = None
    direction: str | None = None
    flow: str | None = None
    stream_offset: int | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.raw, bytes):
            raise TypeError("raw must be bytes")
        if not self.raw:
            raise ValueError("raw must contain at least one byte")
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError("source must be a non-empty string")
        if isinstance(self.index, bool) or not isinstance(self.index, int) or self.index < 0:
            raise ValueError("index must be a non-negative integer")
        if self.timestamp is not None:
            timestamp_value: object = self.timestamp
            if isinstance(timestamp_value, bool) or not isinstance(timestamp_value, (int, float)):
                raise TypeError("timestamp must be a finite number when provided")
            timestamp = float(timestamp_value)
            if not math.isfinite(timestamp):
                raise ValueError("timestamp must be finite")
            object.__setattr__(self, "timestamp", timestamp)
        _validate_optional_label(self.direction, "direction")
        _validate_optional_label(self.flow, "flow")
        if self.stream_offset is not None and (
            isinstance(self.stream_offset, bool)
            or not isinstance(self.stream_offset, int)
            or self.stream_offset < 0
        ):
            raise ValueError("stream_offset must be a non-negative integer when provided")
        if not isinstance(self.metadata, Mapping):
            raise TypeError("metadata must be a mapping")
        metadata = dict(self.metadata)
        if any(not isinstance(key, str) for key in metadata):
            raise TypeError("metadata keys must be strings")
        # Copy caller-owned mappings so a frozen Sample cannot be changed through
        # later mutations of the original dictionary.
        object.__setattr__(self, "metadata", metadata)

    def __len__(self) -> int:
        return len(self.raw)

    @property
    def end_offset(self) -> int | None:
        """Exclusive source-stream end offset, if an offset is known."""

        if self.stream_offset is None:
            return None
        return self.stream_offset + len(self.raw)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-friendly representation using hexadecimal raw bytes."""

        return {
            "raw": self.raw.hex(),
            "source": self.source,
            "index": self.index,
            "timestamp": self.timestamp,
            "direction": self.direction,
            "flow": self.flow,
            "stream_offset": self.stream_offset,
            "metadata": _encode_metadata_value(self.metadata),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Sample:
        """Build a sample from :meth:`to_dict` output."""

        try:
            encoded = value["raw"]
            if not isinstance(encoded, str):
                raise TypeError("raw must be a hexadecimal string")
            raw = bytes.fromhex(encoded)
            return cls(
                raw=raw,
                source=value["source"],
                index=value["index"],
                timestamp=value.get("timestamp"),
                direction=value.get("direction"),
                flow=value.get("flow"),
                stream_offset=value.get("stream_offset"),
                metadata=_decode_metadata_value(value.get("metadata", {})),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid serialized Sample: {exc}") from exc
