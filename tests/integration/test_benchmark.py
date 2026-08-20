from __future__ import annotations

import pytest

from wireinfer.benchmark import run_benchmark


def test_benchmark_calculates_acceptance_metrics_from_truth() -> None:
    result = run_benchmark(seed=7001, sample_count=24)

    assert result.framing_precision >= 0.98
    assert result.framing_recall >= 0.98
    assert result.noisy_frame_recall >= 0.90
    assert 0.0 < result.noise_byte_ratio <= 0.01
    assert result.cluster_purity >= 0.90
    assert result.field_boundary_f1 >= 0.90
    assert result.semantic_role_accuracy >= 0.80
    assert result.checksum_detection_rate == 1.0
    assert result.generated_parser_success_rate == 1.0
    assert result.peak_sample_count == 24
    assert result.acceptance_passed
    assert "acceptance: PASS" in result.to_text()
    assert result.to_dict()["seed"] == 7001


@pytest.mark.parametrize("sample_count", [11, 513, True])
def test_benchmark_rejects_unbounded_or_invalid_sample_counts(sample_count: object) -> None:
    with pytest.raises(ValueError, match="sample_count"):
        run_benchmark(sample_count=sample_count)  # type: ignore[arg-type]
