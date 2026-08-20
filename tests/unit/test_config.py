from __future__ import annotations

import pytest

from wireinfer.config import InferenceConfig
from wireinfer.errors import ConfigurationError


def test_default_config_is_deterministic_and_serializable() -> None:
    first = InferenceConfig()
    second = InferenceConfig()

    assert first == second
    assert first.to_dict()["seed"] == 0
    assert first.max_samples == 10_000


@pytest.mark.parametrize(
    ("keyword", "value"),
    [
        ("max_samples", 0),
        ("max_sample_size", -1),
        ("max_alignment_cells", 0),
        ("clustering_distance_threshold", 1.1),
    ],
)
def test_invalid_resource_and_score_limits_fail_early(keyword: str, value: int | float) -> None:
    with pytest.raises(ConfigurationError, match=keyword):
        InferenceConfig(**{keyword: value})  # type: ignore[arg-type]


def test_outlier_threshold_cannot_be_stricter_than_cluster_threshold() -> None:
    with pytest.raises(ConfigurationError, match="outlier_distance_threshold"):
        InferenceConfig(clustering_distance_threshold=0.8, outlier_distance_threshold=0.4)
