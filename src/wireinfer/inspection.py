"""Bounded, read-only summaries of normalized protocol samples.

The inspection layer is deliberately descriptive: it measures what was loaded
without attempting framing or semantic inference.  It never includes source
paths, metadata, or message bytes in its result, making the result suitable for
terminal and report presentation after the usual escaping rules are applied.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass
from itertools import chain
from statistics import fmean
from typing import Any

from wireinfer.ingest import IngestResult
from wireinfer.models import Sample


class InspectionLimitError(ValueError):
    """Inspection stopped before exceeding an explicit resource limit."""


@dataclass(frozen=True, slots=True)
class InspectionLimits:
    """Hard processing and presentation bounds for :func:`inspect_samples`."""

    max_samples: int = 100_000
    max_total_bytes: int = 128 * 1024 * 1024
    max_categories: int = 50
    max_common_lengths: int = 50
    max_warnings: int = 100
    max_text_chars: int = 160

    def __post_init__(self) -> None:
        for name in self.__dataclass_fields__:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


DEFAULT_INSPECTION_LIMITS = InspectionLimits()


@dataclass(frozen=True, slots=True)
class LengthCount:
    """One observed message length and its frequency."""

    length: int
    count: int


@dataclass(frozen=True, slots=True)
class LengthDistribution:
    """Bounded distribution summary; quantiles use linear interpolation."""

    minimum: int | None
    maximum: int | None
    mean: float | None
    median: float | None
    p25: float | None
    p75: float | None
    distinct_count: int
    common: tuple[LengthCount, ...]
    omitted_distinct_count: int


@dataclass(frozen=True, slots=True)
class CategoryCount:
    """A presentation-safe direction or flow label and its sample count."""

    label: str
    count: int
    label_truncated: bool = False


@dataclass(frozen=True, slots=True)
class CategorySummary:
    """Bounded counts for optional categorical sample metadata."""

    known_count: int
    missing_count: int
    distinct_count: int
    entries: tuple[CategoryCount, ...]
    omitted_distinct_count: int


@dataclass(frozen=True, slots=True)
class TimestampSummary:
    """Timestamp availability and covered wall-clock range."""

    available_count: int
    missing_count: int
    earliest: float | None
    latest: float | None
    span_seconds: float | None


@dataclass(frozen=True, slots=True)
class EntropySummary:
    """Shannon entropy measurements in bits per byte."""

    overall: float
    per_sample_minimum: float
    per_sample_mean: float
    per_sample_maximum: float


@dataclass(frozen=True, slots=True)
class InspectionSummary:
    """Safe, bounded observations for the ``wireinfer inspect`` command."""

    input_format: str
    message_count: int
    byte_count: int
    length_distribution: LengthDistribution
    directions: CategorySummary
    flows: CategorySummary
    timestamps: TimestampSummary
    possible_text_ratio: float
    entropy: EntropySummary
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation with no raw sample data."""

        return asdict(self)


def _percentile(sorted_values: Sequence[int], fraction: float) -> float | None:
    if not sorted_values:
        return None
    position = (len(sorted_values) - 1) * fraction
    lower = math.floor(position)
    upper = math.ceil(position)
    if lower == upper:
        return float(sorted_values[lower])
    weight = position - lower
    return sorted_values[lower] * (1.0 - weight) + sorted_values[upper] * weight


def _entropy_from_counts(counts: Sequence[int], size: int) -> float:
    if size == 0:
        return 0.0
    return -sum((count / size) * math.log2(count / size) for count in counts if count > 0)


def _safe_text(value: str, max_chars: int) -> tuple[str, bool]:
    """Make control characters visible and stop output growth at ``max_chars``."""

    output: list[str] = []
    length = 0
    truncated = False
    for character in value:
        rendered = character if character.isprintable() else f"\\u{ord(character):04x}"
        if length + len(rendered) > max_chars:
            truncated = True
            break
        output.append(rendered)
        length += len(rendered)
    joined = "".join(output)
    if not truncated:
        return joined, False
    marker = "..."[:max_chars]
    return joined[: max_chars - len(marker)] + marker, True


def _category_summary(values: Sequence[str | None], limits: InspectionLimits) -> CategorySummary:
    counts = Counter(value for value in values if value is not None)
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    visible = ordered[: limits.max_categories]
    entries: list[CategoryCount] = []
    for label, count in visible:
        safe_label, truncated = _safe_text(label, limits.max_text_chars)
        entries.append(CategoryCount(label=safe_label, count=count, label_truncated=truncated))
    known_count = sum(counts.values())
    return CategorySummary(
        known_count=known_count,
        missing_count=len(values) - known_count,
        distinct_count=len(counts),
        entries=tuple(entries),
        omitted_distinct_count=len(ordered) - len(visible),
    )


def _bounded_warnings(warnings: Iterable[str], limits: InspectionLimits) -> tuple[list[str], bool]:
    output: list[str] = []
    omitted = False
    for warning in warnings:
        if not isinstance(warning, str) or not warning.strip():
            raise TypeError("inspection warnings must be non-empty strings")
        if len(output) >= limits.max_warnings:
            omitted = True
            break
        output.append(_safe_text(warning, limits.max_text_chars)[0])
    return output, omitted


def _input_format_from_samples(samples: Sequence[Sample]) -> str:
    formats = {
        value
        for sample in samples
        if isinstance((value := sample.metadata.get("input_format")), str) and value.strip()
    }
    if len(formats) == 1:
        return formats.pop()
    return "mixed" if formats else "unknown"


def inspect_samples(
    samples: Sequence[Sample] | IngestResult,
    *,
    input_format: str | None = None,
    warnings: Iterable[str] = (),
    limits: InspectionLimits = DEFAULT_INSPECTION_LIMITS,
) -> InspectionSummary:
    """Measure normalized samples without exposing their content.

    Passing an :class:`~wireinfer.ingest.IngestResult` automatically carries its
    format and non-fatal ingest warnings into the summary.  Explicit keyword
    values are useful for in-memory samples and take precedence where applicable.
    Both processing and returned category/warning cardinality are bounded.
    """

    if isinstance(warnings, (str, bytes)):
        raise TypeError("warnings must be an iterable of warning strings, not a string")
    if isinstance(samples, IngestResult):
        normalized: Sequence[Sample] = samples.samples
        warning_sources: Iterable[str] = chain(samples.warnings, warnings)
    else:
        normalized = samples
        warning_sources = warnings
    if not isinstance(normalized, Sequence):
        raise TypeError("samples must be a bounded sequence of Sample objects")
    if len(normalized) > limits.max_samples:
        raise InspectionLimitError(
            f"sample count {len(normalized)} exceeds max_samples={limits.max_samples}"
        )
    for index, sample in enumerate(normalized):
        if not isinstance(sample, Sample):
            raise TypeError(f"samples[{index}] is not a Sample")
    if input_format is None:
        selected_format = (
            samples.input_format
            if isinstance(samples, IngestResult)
            else _input_format_from_samples(normalized)
        )
    else:
        selected_format = input_format
    if not isinstance(selected_format, str) or not selected_format.strip():
        raise ValueError("input_format must be a non-empty string")

    safe_format, format_truncated = _safe_text(selected_format, limits.max_text_chars)
    summary_warnings, warnings_omitted = _bounded_warnings(warning_sources, limits)
    lengths: list[int] = []
    directions: list[str | None] = []
    flows: list[str | None] = []
    timestamps: list[float] = []
    byte_counts = [0] * 256
    per_sample_entropy: list[float] = []
    total_bytes = 0
    text_bytes = 0

    for index, sample in enumerate(normalized):
        if index >= limits.max_samples:
            raise InspectionLimitError(f"sample count exceeds max_samples={limits.max_samples}")
        if not isinstance(sample, Sample):
            raise TypeError(f"samples[{index}] is not a Sample")
        sample_size = len(sample.raw)
        if total_bytes + sample_size > limits.max_total_bytes:
            raise InspectionLimitError(
                f"sample bytes exceed max_total_bytes={limits.max_total_bytes}"
            )
        total_bytes += sample_size
        lengths.append(sample_size)
        directions.append(sample.direction)
        flows.append(sample.flow)
        if sample.timestamp is not None:
            timestamps.append(sample.timestamp)

        sample_counts = [0] * 256
        for byte in sample.raw:
            byte_counts[byte] += 1
            sample_counts[byte] += 1
            if byte in {9, 10, 13} or 32 <= byte <= 126:
                text_bytes += 1
        per_sample_entropy.append(_entropy_from_counts(sample_counts, sample_size))

    length_counts = Counter(lengths)
    common_lengths = sorted(length_counts.items(), key=lambda item: (-item[1], item[0]))[
        : limits.max_common_lengths
    ]
    sorted_lengths = sorted(lengths)
    length_distribution = LengthDistribution(
        minimum=sorted_lengths[0] if sorted_lengths else None,
        maximum=sorted_lengths[-1] if sorted_lengths else None,
        mean=round(fmean(sorted_lengths), 6) if sorted_lengths else None,
        median=_percentile(sorted_lengths, 0.5),
        p25=_percentile(sorted_lengths, 0.25),
        p75=_percentile(sorted_lengths, 0.75),
        distinct_count=len(length_counts),
        common=tuple(LengthCount(length=length, count=count) for length, count in common_lengths),
        omitted_distinct_count=len(length_counts) - len(common_lengths),
    )
    direction_summary = _category_summary(directions, limits)
    flow_summary = _category_summary(flows, limits)
    missing_timestamps = len(normalized) - len(timestamps)
    timestamp_summary = TimestampSummary(
        available_count=len(timestamps),
        missing_count=missing_timestamps,
        earliest=min(timestamps) if timestamps else None,
        latest=max(timestamps) if timestamps else None,
        span_seconds=(max(timestamps) - min(timestamps)) if timestamps else None,
    )

    if not normalized:
        summary_warnings.append("No samples were supplied; byte-derived statistics are zero")
    else:
        if direction_summary.missing_count:
            summary_warnings.append(
                f"{direction_summary.missing_count} sample(s) have no direction label"
            )
        if flow_summary.missing_count:
            summary_warnings.append(f"{flow_summary.missing_count} sample(s) have no flow label")
        if missing_timestamps:
            summary_warnings.append(f"{missing_timestamps} sample(s) have no timestamp")
    for name, summary in (("direction", direction_summary), ("flow", flow_summary)):
        if summary.omitted_distinct_count:
            summary_warnings.append(
                f"{summary.omitted_distinct_count} distinct {name} label(s) omitted from summary"
            )
        if any(entry.label_truncated for entry in summary.entries):
            summary_warnings.append(f"Long {name} label(s) were truncated for safe display")
    if format_truncated:
        summary_warnings.append("The input format label was truncated for safe display")
    warnings_exceed_limit = warnings_omitted or len(summary_warnings) > limits.max_warnings
    if warnings_exceed_limit:
        omission_notice = _safe_text(
            "Additional ingest or inspection warnings were omitted at the configured limit",
            limits.max_text_chars,
        )[0]
        bounded_summary_warnings = (
            *summary_warnings[: limits.max_warnings - 1],
            omission_notice,
        )
    else:
        bounded_summary_warnings = tuple(summary_warnings)
    entropy = EntropySummary(
        overall=round(_entropy_from_counts(byte_counts, total_bytes), 6),
        per_sample_minimum=round(min(per_sample_entropy), 6) if per_sample_entropy else 0.0,
        per_sample_mean=round(fmean(per_sample_entropy), 6) if per_sample_entropy else 0.0,
        per_sample_maximum=round(max(per_sample_entropy), 6) if per_sample_entropy else 0.0,
    )
    return InspectionSummary(
        input_format=safe_format,
        message_count=len(normalized),
        byte_count=total_bytes,
        length_distribution=length_distribution,
        directions=direction_summary,
        flows=flow_summary,
        timestamps=timestamp_summary,
        possible_text_ratio=round(text_bytes / total_bytes, 6) if total_bytes else 0.0,
        entropy=entropy,
        warnings=bounded_summary_warnings,
    )


def inspect_result(
    result: IngestResult,
    *,
    limits: InspectionLimits = DEFAULT_INSPECTION_LIMITS,
) -> InspectionSummary:
    """Convenience wrapper for inspecting a complete ingest result."""

    if not isinstance(result, IngestResult):
        raise TypeError("result must be an IngestResult")
    return inspect_samples(result, limits=limits)


__all__ = [
    "DEFAULT_INSPECTION_LIMITS",
    "CategoryCount",
    "CategorySummary",
    "EntropySummary",
    "InspectionLimitError",
    "InspectionLimits",
    "InspectionSummary",
    "LengthCount",
    "LengthDistribution",
    "TimestampSummary",
    "inspect_result",
    "inspect_samples",
]
