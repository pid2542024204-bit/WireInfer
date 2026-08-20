"""Shared, bounded report views and escaping helpers."""

from __future__ import annotations

import json
import math
import re
import unicodedata
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from html import escape as html_escape
from typing import Any, Literal, TypeVar

from wireinfer.models import Evidence, FieldRole, FieldSpec, Finding, InferenceResult

Certainty = Literal["certain", "possible", "unknown"]
T = TypeVar("T")


@dataclass(frozen=True, slots=True)
class ReportLimits:
    """Hard presentation limits that keep reports useful on large inputs.

    Reports always retain aggregate counts. These limits only bound previews and
    repeated details; they never change the underlying inference result.
    """

    sample_previews: int = 8
    sample_preview_bytes: int = 48
    findings: int = 100
    evidence_per_finding: int = 8
    alternatives_per_finding: int = 8
    message_types: int = 64
    fields_per_message_type: int = 256
    summary_items: int = 20
    anomalies: int = 100
    value_chars: int = 240

    def __post_init__(self) -> None:
        non_negative = {
            "sample_previews": self.sample_previews,
            "findings": self.findings,
            "evidence_per_finding": self.evidence_per_finding,
            "alternatives_per_finding": self.alternatives_per_finding,
            "message_types": self.message_types,
            "fields_per_message_type": self.fields_per_message_type,
            "summary_items": self.summary_items,
            "anomalies": self.anomalies,
        }
        for name, value in non_negative.items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")
        for name, value in {
            "sample_preview_bytes": self.sample_preview_bytes,
            "value_chars": self.value_chars,
        }.items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


DEFAULT_LIMITS = ReportLimits()


@dataclass(frozen=True, slots=True)
class InputSummary:
    sample_count: int
    total_bytes: int
    minimum_length: int
    maximum_length: int
    mean_length: float
    timestamped_samples: int
    printable_ratio: float
    length_distribution: tuple[tuple[int, int], ...]
    omitted_length_buckets: int
    sources: tuple[str, ...]
    omitted_sources: int
    directions: tuple[str, ...]
    omitted_directions: int
    flows: tuple[str, ...]
    omitted_flows: int


@dataclass(frozen=True, slots=True)
class SamplePreview:
    index: int
    source: str
    length: int
    direction: str | None
    flow: str | None
    hex_bytes: str
    omitted_bytes: int


def resolve_limits(limits: ReportLimits | None) -> ReportLimits:
    """Return validated limits while keeping a single immutable default."""

    if limits is None:
        return DEFAULT_LIMITS
    if not isinstance(limits, ReportLimits):
        raise TypeError("limits must be a ReportLimits instance or None")
    return limits


def _limited_sorted(values: set[str], limit: int) -> tuple[tuple[str, ...], int]:
    ordered = sorted(values)
    return tuple(ordered[:limit]), max(0, len(ordered) - limit)


def summarize_input(result: InferenceResult, limits: ReportLimits) -> InputSummary:
    """Compute bounded aggregate input information without retaining raw data."""

    samples = result.samples
    lengths = [len(sample.raw) for sample in samples]
    total_bytes = sum(lengths)
    distribution = sorted(Counter(lengths).items())
    bounded_distribution = tuple(distribution[: limits.summary_items])
    sources, omitted_sources = _limited_sorted(
        {sample.source for sample in samples}, limits.summary_items
    )
    directions, omitted_directions = _limited_sorted(
        {sample.direction for sample in samples if sample.direction is not None},
        limits.summary_items,
    )
    flows, omitted_flows = _limited_sorted(
        {sample.flow for sample in samples if sample.flow is not None}, limits.summary_items
    )
    printable = sum(
        1 for sample in samples for byte in sample.raw if byte in {9, 10, 13} or 32 <= byte <= 126
    )
    return InputSummary(
        sample_count=len(samples),
        total_bytes=total_bytes,
        minimum_length=min(lengths, default=0),
        maximum_length=max(lengths, default=0),
        mean_length=(total_bytes / len(samples)) if samples else 0.0,
        timestamped_samples=sum(sample.timestamp is not None for sample in samples),
        printable_ratio=(printable / total_bytes) if total_bytes else 0.0,
        length_distribution=bounded_distribution,
        omitted_length_buckets=max(0, len(distribution) - len(bounded_distribution)),
        sources=sources,
        omitted_sources=omitted_sources,
        directions=directions,
        omitted_directions=omitted_directions,
        flows=flows,
        omitted_flows=omitted_flows,
    )


def sample_previews(result: InferenceResult, limits: ReportLimits) -> tuple[SamplePreview, ...]:
    """Return at most the configured number and bytes of sample previews."""

    previews: list[SamplePreview] = []
    for sample in result.samples[: limits.sample_previews]:
        visible = sample.raw[: limits.sample_preview_bytes]
        previews.append(
            SamplePreview(
                index=sample.index,
                source=sample.source,
                length=len(sample.raw),
                direction=sample.direction,
                flow=sample.flow,
                hex_bytes=visible.hex(),
                omitted_bytes=len(sample.raw) - len(visible),
            )
        )
    return tuple(previews)


def omitted_sample_count(result: InferenceResult, limits: ReportLimits) -> int:
    return max(0, len(result.samples) - min(len(result.samples), limits.sample_previews))


def field_certainty(field: FieldSpec) -> Certainty:
    """Map a field to a presentation category without claiming probability."""

    if field.role is FieldRole.UNKNOWN:
        return "unknown"
    if field.confidence >= 0.8:
        return "certain"
    return "possible"


def field_range(field: FieldSpec) -> str:
    if isinstance(field.offset, int) and isinstance(field.size, int):
        return f"[{field.offset}:{field.offset + field.size})"
    return f"offset={field.offset}, size={field.size}"


def ordered_fields(fields: Sequence[FieldSpec]) -> tuple[FieldSpec, ...]:
    """Render fixed layouts in byte order while preserving dynamic dependency order."""

    if all(isinstance(field.offset, int) for field in fields):
        return tuple(sorted(fields, key=lambda field: (int(field.offset), field.name)))
    return tuple(fields)


def finding_range(finding: Finding) -> str:
    if finding.byte_range is not None:
        return f"[{finding.byte_range.start}:{finding.byte_range.end})"
    assert finding.expression is not None
    return finding.expression


def evidence_text(evidence: Evidence, max_chars: int) -> str:
    samples = ""
    if evidence.sample_indices:
        indices = ",".join(str(index) for index in evidence.sample_indices[:20])
        omitted = len(evidence.sample_indices) - min(20, len(evidence.sample_indices))
        suffix = f",+{omitted}" if omitted else ""
        samples = f"; samples={indices}{suffix}"
    details = ""
    if evidence.details:
        details = f"; details={display_value(evidence.details, max_chars=max_chars)}"
    return truncate_text(
        f"{evidence.level.value}: {evidence.description}{samples}{details}", max_chars
    )


def resolved_field_evidence(
    field: FieldSpec, evidence_references: Mapping[str, str], *, max_chars: int
) -> tuple[str, ...]:
    return tuple(
        truncate_text(
            evidence_references.get(reference, f"unresolved evidence reference: {reference}"),
            max_chars,
        )
        for reference in field.evidence_refs
    )


def _jsonable(value: Any, *, depth: int = 0) -> Any:
    if depth > 5:
        return "..."
    if isinstance(value, bytes):
        return f"0x{value.hex()}"
    if isinstance(value, Enum):
        return value.value
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Mapping):
        items = sorted(
            (
                (key if isinstance(key, str) else f"<{type(key).__name__}>", item)
                for key, item in value.items()
            ),
            key=lambda item: item[0],
        )
        return {key: _jsonable(item, depth=depth + 1) for key, item in items[:100]}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item, depth=depth + 1) for item in value[:100]]
    return f"<{type(value).__name__}>"


def display_value(value: Any, *, max_chars: int) -> str:
    """Create a deterministic bounded representation without invoking custom repr."""

    encoded = _jsonable(value)
    if isinstance(encoded, str):
        rendered = encoded
    else:
        rendered = json.dumps(encoded, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return truncate_text(rendered, max_chars)


def truncate_text(value: str, max_chars: int) -> str:
    if len(value) <= max_chars:
        return value
    if max_chars == 1:
        return "…"
    return value[: max_chars - 1] + "…"


def single_line(value: str) -> str:
    """Neutralize control characters and line structure for terminal/markup cells."""

    output: list[str] = []
    for character in value:
        codepoint = ord(character)
        if character == "\n":
            output.append(r"\n")
        elif character == "\r":
            output.append(r"\r")
        elif character == "\t":
            output.append(r"\t")
        elif unicodedata.category(character) in {"Cc", "Cf"}:
            if codepoint <= 0xFF:
                output.append(f"\\x{codepoint:02x}")
            elif codepoint <= 0xFFFF:
                output.append(f"\\u{codepoint:04x}")
            else:
                output.append(f"\\U{codepoint:08x}")
        else:
            output.append(character)
    return "".join(output)


def terminal_text(value: str, *, max_chars: int) -> str:
    return single_line(truncate_text(value, max_chars))


_MARKDOWN_SPECIAL = re.compile(r"([\\`*_{}\[\]|])")


def markdown_text(value: str, *, max_chars: int) -> str:
    """Escape untrusted text so it cannot create Markdown or raw HTML structure."""

    bounded = single_line(truncate_text(value, max_chars))
    escaped_html = html_escape(bounded, quote=False)
    return _MARKDOWN_SPECIAL.sub(r"\\\1", escaped_html)


def html_text(value: str, *, max_chars: int) -> str:
    """Escape untrusted text for HTML text and quoted attribute contexts."""

    return html_escape(single_line(truncate_text(value, max_chars)), quote=True)


def _sequence_of_indices(value: Any) -> tuple[int, ...]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes, bytearray)):
        return ()
    return tuple(item for item in value if isinstance(item, int) and not isinstance(item, bool))


def collect_anomalies(result: InferenceResult) -> tuple[str, ...]:
    """Collect contradictory evidence and cluster outliers without raw sample bodies."""

    anomalies: list[str] = []
    for finding in result.findings:
        for evidence in finding.contradicting_evidence:
            anomalies.append(f"{finding.kind}: {evidence.description}")
    for position, cluster in enumerate(result.clusters):
        cluster_id = cluster.get("cluster_id", cluster.get("id", position))
        outliers = _sequence_of_indices(cluster.get("outliers", ()))
        if outliers:
            rendered = ", ".join(str(index) for index in outliers[:50])
            omitted = len(outliers) - min(50, len(outliers))
            suffix = f" (+{omitted} more)" if omitted else ""
            anomalies.append(f"cluster {cluster_id} outlier sample indices: {rendered}{suffix}")
        nested = cluster.get("clusters")
        if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes, bytearray)):
            for nested_position, nested_cluster in enumerate(nested):
                if not isinstance(nested_cluster, Mapping):
                    continue
                nested_id = nested_cluster.get("cluster_id", nested_position)
                nested_outliers = _sequence_of_indices(nested_cluster.get("outliers", ()))
                if nested_outliers:
                    rendered = ", ".join(str(index) for index in nested_outliers[:50])
                    anomalies.append(f"cluster {nested_id} outlier sample indices: {rendered}")
    metric_outliers = _sequence_of_indices(result.metrics.get("outliers", ()))
    if metric_outliers:
        rendered = ", ".join(str(index) for index in metric_outliers[:50])
        anomalies.append(f"reported outlier sample indices: {rendered}")
    return tuple(anomalies)


def limited_items(items: Sequence[T], limit: int) -> tuple[tuple[T, ...], int]:
    visible = tuple(items[:limit])
    return visible, max(0, len(items) - len(visible))


def format_named_values(
    values: Mapping[str, Any], *, limit: int, max_chars: int
) -> tuple[tuple[tuple[str, str], ...], int]:
    ordered = sorted(values.items(), key=lambda item: item[0])
    visible = tuple(
        (name, display_value(value, max_chars=max_chars)) for name, value in ordered[:limit]
    )
    return visible, max(0, len(ordered) - len(visible))
