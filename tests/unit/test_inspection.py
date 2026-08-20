from __future__ import annotations

import math
from collections.abc import Iterable

import pytest

from wireinfer.ingest import IngestResult
from wireinfer.inspection import (
    InspectionLimitError,
    InspectionLimits,
    inspect_result,
    inspect_samples,
)
from wireinfer.models import Sample


def _sample(
    raw: bytes,
    index: int,
    *,
    timestamp: float | None = None,
    direction: str | None = None,
    flow: str | None = None,
    metadata: dict[str, object] | None = None,
) -> Sample:
    return Sample(
        raw=raw,
        source="/private/capture.bin",
        index=index,
        timestamp=timestamp,
        direction=direction,
        flow=flow,
        metadata=metadata or {},
    )


def test_empty_input_has_finite_zero_statistics_and_warning() -> None:
    summary = inspect_samples([], input_format="hex-lines")

    assert summary.input_format == "hex-lines"
    assert summary.message_count == 0
    assert summary.byte_count == 0
    assert summary.length_distribution.minimum is None
    assert summary.length_distribution.mean is None
    assert summary.possible_text_ratio == 0.0
    assert summary.entropy.overall == 0.0
    assert summary.entropy.per_sample_mean == 0.0
    assert summary.timestamps.span_seconds is None
    assert "No samples" in summary.warnings[0]


def test_inspection_summarizes_lengths_categories_timestamps_text_and_entropy() -> None:
    samples = [
        _sample(b"ABCD", 0, timestamp=10.0, direction="tx", flow="f1"),
        _sample(b"A\x00", 1, timestamp=13.5, direction="rx", flow="f1"),
        _sample(bytes(range(8)), 2, direction="tx"),
    ]

    summary = inspect_samples(samples, input_format="jsonl")

    assert summary.message_count == 3
    assert summary.byte_count == 14
    assert summary.length_distribution.minimum == 2
    assert summary.length_distribution.maximum == 8
    assert summary.length_distribution.mean == pytest.approx(14 / 3, abs=1e-6)
    assert summary.length_distribution.median == 4.0
    assert summary.length_distribution.p25 == 3.0
    assert summary.length_distribution.p75 == 6.0
    assert [(item.length, item.count) for item in summary.length_distribution.common] == [
        (2, 1),
        (4, 1),
        (8, 1),
    ]
    assert [(item.label, item.count) for item in summary.directions.entries] == [
        ("tx", 2),
        ("rx", 1),
    ]
    assert summary.flows.known_count == 2
    assert summary.flows.missing_count == 1
    assert summary.timestamps.available_count == 2
    assert summary.timestamps.missing_count == 1
    assert summary.timestamps.earliest == 10.0
    assert summary.timestamps.latest == 13.5
    assert summary.timestamps.span_seconds == 3.5
    assert summary.possible_text_ratio == pytest.approx(5 / 14, abs=1e-6)
    assert 0.0 < summary.entropy.overall <= 8.0
    assert summary.entropy.per_sample_minimum == 1.0
    assert summary.entropy.per_sample_mean == 2.0
    assert summary.entropy.per_sample_maximum == 3.0
    assert math.isfinite(summary.entropy.per_sample_mean)


def test_ingest_result_carries_format_and_bounded_sanitized_warnings() -> None:
    result = IngestResult(
        samples=(
            _sample(
                b"RAW!",
                0,
                direction="tx\x1b[31m",
                flow="f" * 20,
                metadata={"input_format": "should-not-override"},
            ),
        ),
        warnings=("capture\x1b[2J warning", "second warning"),
        input_format="pcap",
        source="/secret/path/capture.pcap",
    )

    summary = inspect_result(
        result,
        limits=InspectionLimits(max_warnings=5, max_text_chars=10),
    )

    assert summary.input_format == "pcap"
    assert summary.directions.entries[0].label == "tx\\u001..."
    assert summary.directions.entries[0].label_truncated is True
    assert summary.flows.entries[0].label == "fffffff..."
    assert summary.warnings[0] == "capture..."
    serialized = summary.to_dict()
    serialized_text = repr(serialized)
    assert "/secret/path" not in serialized_text
    assert "74657874" not in serialized_text
    assert "RAW!" not in serialized_text


def test_input_format_is_inferred_without_exposing_sample_metadata() -> None:
    samples = [
        _sample(b"A", 0, metadata={"input_format": "raw-binary", "token": "secret"}),
        _sample(b"B", 1, metadata={"input_format": "raw-binary"}),
    ]

    summary = inspect_samples(samples)

    assert summary.input_format == "raw-binary"
    assert "secret" not in repr(summary.to_dict())


def test_category_and_common_length_output_are_bounded() -> None:
    samples = [
        _sample(bytes(index + 1), index, direction=f"d{index}", flow=f"f{index}")
        for index in range(5)
    ]
    summary = inspect_samples(
        samples,
        input_format="binary",
        limits=InspectionLimits(max_categories=2, max_common_lengths=3),
    )

    assert len(summary.directions.entries) == 2
    assert summary.directions.distinct_count == 5
    assert summary.directions.omitted_distinct_count == 3
    assert len(summary.flows.entries) == 2
    assert len(summary.length_distribution.common) == 3
    assert summary.length_distribution.omitted_distinct_count == 2
    assert any("distinct direction" in warning for warning in summary.warnings)


def test_processing_limits_and_invalid_inputs_fail_before_unbounded_work() -> None:
    samples = [_sample(b"aa", 0), _sample(b"bb", 1)]

    with pytest.raises(InspectionLimitError, match="max_samples=1"):
        inspect_samples(samples, input_format="binary", limits=InspectionLimits(max_samples=1))
    with pytest.raises(InspectionLimitError, match="max_total_bytes=3"):
        inspect_samples(
            samples,
            input_format="binary",
            limits=InspectionLimits(max_total_bytes=3),
        )
    with pytest.raises(TypeError, match=r"samples\[0\]"):
        inspect_samples([b"not-a-sample"], input_format="binary")  # type: ignore[list-item]
    with pytest.raises(ValueError, match="input_format"):
        inspect_samples(samples, input_format="")
    with pytest.raises(TypeError, match="warnings must be an iterable"):
        inspect_samples(samples, input_format="binary", warnings="warning")
    with pytest.raises(ValueError, match="max_categories"):
        InspectionLimits(max_categories=0)


def test_warning_input_is_consumed_only_to_configured_bound() -> None:
    consumed = 0

    def warnings() -> Iterable[str]:
        nonlocal consumed
        for index in range(1_000):
            consumed += 1
            yield f"warning-{index}"

    summary = inspect_samples(
        [],
        input_format="binary",
        warnings=warnings(),
        limits=InspectionLimits(max_warnings=2),
    )

    assert consumed == 3
    assert len(summary.warnings) == 2
    assert summary.warnings == (
        "warning-0",
        "Additional ingest or inspection warnings were omitted at the configured limit",
    )
