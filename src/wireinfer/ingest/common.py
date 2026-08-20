"""Shared resource limits and diagnostics for local input readers."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, overload

from wireinfer.models import Sample


class IngestError(ValueError):
    """Base class for actionable, user-facing input failures."""

    def __init__(
        self,
        problem: str,
        *,
        source: str | None = None,
        line: int | None = None,
        packet: int | None = None,
        hint: str | None = None,
    ) -> None:
        self.problem = problem
        self.source = source
        self.line = line
        self.packet = packet
        self.hint = hint
        location = source or "input"
        if line is not None:
            location += f":{line}"
        if packet is not None:
            location += f" (packet {packet})"
        message = f"{location}: {problem}"
        if hint:
            message += f". {hint}"
        super().__init__(message)


class InputFormatError(IngestError):
    """The input bytes do not follow the selected format."""


class InputLimitError(IngestError):
    """A configured resource limit was reached before unsafe allocation."""


class UnsupportedCaptureError(IngestError):
    """The capture is valid but uses an unsupported link/capture format."""


@dataclass(frozen=True, slots=True)
class InputLimits:
    """Hard bounds applied before or during parsing.

    Defaults are intentionally generous for command-line analysis yet small
    enough to avoid accidental multi-gigabyte allocations.  Applications can
    pass a smaller immutable instance for untrusted or constrained workloads.
    """

    max_file_bytes: int = 64 * 1024 * 1024
    max_samples: int = 100_000
    max_sample_bytes: int = 1024 * 1024
    max_total_bytes: int = 128 * 1024 * 1024
    max_line_chars: int = 2_100_000
    max_json_depth: int = 64
    max_json_values: int = 100_000
    max_raw_stream_bytes: int = 64 * 1024 * 1024
    max_pcap_packets: int = 1_000_000
    max_pcap_packet_bytes: int = 4 * 1024 * 1024
    max_flows: int = 10_000
    max_tcp_stream_bytes: int = 16 * 1024 * 1024
    max_tcp_segments_per_flow: int = 100_000

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


DEFAULT_LIMITS = InputLimits()


@dataclass(frozen=True, slots=True)
class IngestResult(Sequence[Sample]):
    """Samples plus non-fatal diagnostics, useful for lossy capture formats."""

    samples: tuple[Sample, ...]
    warnings: tuple[str, ...]
    input_format: str
    source: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "samples", tuple(self.samples))
        object.__setattr__(self, "warnings", tuple(self.warnings))
        if any(not isinstance(sample, Sample) for sample in self.samples):
            raise TypeError("IngestResult samples must be Sample objects")
        if any(not isinstance(warning, str) or not warning.strip() for warning in self.warnings):
            raise ValueError("IngestResult warnings must be non-empty strings")
        if not self.input_format.strip() or not self.source.strip():
            raise ValueError("input_format and source must be non-empty")

    def __len__(self) -> int:
        return len(self.samples)

    def __iter__(self) -> Iterator[Sample]:
        return iter(self.samples)

    @overload
    def __getitem__(self, index: int) -> Sample: ...

    @overload
    def __getitem__(self, index: slice) -> tuple[Sample, ...]: ...

    def __getitem__(self, index: int | slice) -> Sample | tuple[Sample, ...]:
        return self.samples[index]


def source_name(path: str | Path) -> str:
    try:
        return str(Path(path))
    except TypeError as exc:
        raise TypeError("input path must be a string or pathlib.Path") from exc


def read_limited_file(path: str | Path, limits: InputLimits = DEFAULT_LIMITS) -> tuple[bytes, str]:
    """Read a regular local file without exceeding ``max_file_bytes``."""

    source = source_name(path)
    candidate = Path(path)
    try:
        stat = candidate.stat()
    except OSError as exc:
        raise IngestError(
            f"cannot access input file ({exc.strerror or exc})",
            source=source,
            hint="Check that the path exists and is readable",
        ) from exc
    if not candidate.is_file():
        raise IngestError(
            "input path is not a regular file",
            source=source,
            hint="Provide a path to a local file",
        )
    if stat.st_size > limits.max_file_bytes:
        raise InputLimitError(
            f"file size {stat.st_size} bytes exceeds max_file_bytes={limits.max_file_bytes}",
            source=source,
            hint="Use a smaller capture or explicitly raise the configured input limit",
        )
    try:
        with candidate.open("rb") as handle:
            data = handle.read(limits.max_file_bytes + 1)
    except OSError as exc:
        raise IngestError(
            f"cannot read input file ({exc.strerror or exc})",
            source=source,
            hint="Check file permissions and retry",
        ) from exc
    # Protect against a file growing between stat() and read().
    if len(data) > limits.max_file_bytes:
        raise InputLimitError(
            f"file grew beyond max_file_bytes={limits.max_file_bytes} while being read",
            source=source,
            hint="Use a stable, smaller input file",
        )
    return data, source


def decode_utf8(data: bytes, *, source: str) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InputFormatError(
            f"text input is not valid UTF-8 near byte offset {exc.start}",
            source=source,
            hint="Save the file as UTF-8 or select the binary input format",
        ) from exc


class SampleAccumulator:
    """Centralize sample-count and byte-count enforcement for text readers."""

    def __init__(self, *, source: str, limits: InputLimits) -> None:
        self.source = source
        self.limits = limits
        self.samples: list[Sample] = []
        self.total_bytes = 0

    def add(
        self,
        raw: bytes,
        *,
        timestamp: float | None = None,
        direction: str | None = None,
        flow: str | None = None,
        stream_offset: int | None = None,
        metadata: dict[str, Any] | None = None,
        line: int | None = None,
        packet: int | None = None,
        size_limit: int | None = None,
    ) -> Sample:
        if not raw:
            raise InputFormatError(
                "message data is empty",
                source=self.source,
                line=line,
                packet=packet,
                hint="Provide at least one data byte",
            )
        effective_size_limit = self.limits.max_sample_bytes if size_limit is None else size_limit
        if len(raw) > effective_size_limit:
            raise InputLimitError(
                f"message size {len(raw)} bytes exceeds the configured limit "
                f"{effective_size_limit}",
                source=self.source,
                line=line,
                packet=packet,
                hint="Split the input or explicitly raise the per-message limit",
            )
        if len(self.samples) >= self.limits.max_samples:
            raise InputLimitError(
                f"sample count exceeds max_samples={self.limits.max_samples}",
                source=self.source,
                line=line,
                packet=packet,
                hint="Use --max-samples or analyze a smaller input",
            )
        new_total = self.total_bytes + len(raw)
        if new_total > self.limits.max_total_bytes:
            raise InputLimitError(
                f"decoded data exceeds max_total_bytes={self.limits.max_total_bytes}",
                source=self.source,
                line=line,
                packet=packet,
                hint="Analyze a smaller input or explicitly raise the total-byte limit",
            )
        sample = Sample(
            raw=raw,
            source=self.source,
            index=len(self.samples),
            timestamp=timestamp,
            direction=direction,
            flow=flow,
            stream_offset=stream_offset,
            metadata=metadata or {},
        )
        self.samples.append(sample)
        self.total_bytes = new_total
        return sample


def require_samples(samples: Sequence[Sample], *, source: str, input_format: str) -> None:
    if not samples:
        raise InputFormatError(
            f"{input_format} input contains no messages",
            source=source,
            hint="Add at least one non-empty message in the selected format",
        )
