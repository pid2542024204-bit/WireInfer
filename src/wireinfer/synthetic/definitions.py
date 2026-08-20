"""Synthetic protocol definitions and immutable ground truth."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class GroundTruthField:
    name: str
    role: str
    offset: int | str
    size: int | str
    byte_order: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.name or not self.role:
            raise ValueError("ground-truth fields require a name and role")
        if isinstance(self.offset, int) and self.offset < 0:
            raise ValueError("ground-truth field offsets must be non-negative")
        if isinstance(self.offset, str) and not self.offset:
            raise ValueError("ground-truth offset expressions must not be empty")
        if isinstance(self.size, int) and self.size <= 0:
            raise ValueError("ground-truth integer sizes must be positive")
        if isinstance(self.size, str) and not self.size:
            raise ValueError("ground-truth size expressions must not be empty")


@dataclass(frozen=True, slots=True)
class SyntheticProtocol:
    family: str
    name: str
    magic: bytes
    byte_order: str
    framing: Mapping[str, Any]
    message_fields: Mapping[int, tuple[GroundTruthField, ...]]
    checksum_algorithm: str
    seed: int

    def __post_init__(self) -> None:
        if not self.magic:
            raise ValueError("synthetic protocols require non-empty magic")
        if self.byte_order not in {"big", "little"}:
            raise ValueError("synthetic protocol byte order must be big or little")
        if not self.message_fields:
            raise ValueError("synthetic protocols require at least one message type")


@dataclass(frozen=True, slots=True)
class GeneratedDataset:
    protocol: SyntheticProtocol
    messages: tuple[bytes, ...]
    message_types: tuple[int, ...]
    valid: tuple[bool, ...]
    stream: bytes
    stream_ranges: tuple[tuple[int, int], ...]
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        count = len(self.messages)
        if count == 0:
            raise ValueError("generated datasets require messages")
        if len(self.message_types) != count or len(self.valid) != count:
            raise ValueError("message types and validity flags must match message count")
        if len(self.stream_ranges) != count:
            raise ValueError("stream ranges must map each generated message")
        for message, (start, end) in zip(self.messages, self.stream_ranges, strict=True):
            if start < 0 or end <= start or self.stream[start:end] != message:
                raise ValueError("stream range does not reproduce its generated message")

    @property
    def valid_messages(self) -> tuple[bytes, ...]:
        return tuple(
            message for message, valid in zip(self.messages, self.valid, strict=True) if valid
        )
