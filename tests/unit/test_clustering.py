from __future__ import annotations

import random
from dataclasses import dataclass

import pytest

from wireinfer.clustering import (
    ComparisonBudget,
    ComparisonBudgetExceeded,
    DistanceLimitError,
    cluster_samples,
    explain_distance,
    extract_features,
    normalized_edit_distance,
)


@dataclass
class SampleLike:
    raw: bytes


MESSAGES = [
    SampleLike(b"\xaa\x01ab"),
    SampleLike(b"\xaa\x01ac"),
    SampleLike(b"\xaa\x02xy"),
    SampleLike(b"\xaa\x02xz"),
]


def test_feature_extraction_reports_length_prefix_and_position_stability() -> None:
    features = extract_features(MESSAGES, prefix_length=2)

    assert features.sample_count == 4
    assert features.length_distribution == ((4, 4),)
    assert features.common_prefix == b"\xaa"
    assert features.positions[0].modal_byte == 0xAA
    assert features.positions[0].stability == 1.0
    assert features.positions[1].stability == 0.5
    assert 1 in features.variable_positions
    assert features.samples[0].prefix == b"\xaa\x01"
    assert features.candidate_type_positions[0].position == 1
    assert features.to_dict()["common_prefix_hex"] == "aa"


def test_normalized_edit_distance_is_exact_symmetric_and_bounded() -> None:
    assert normalized_edit_distance(b"ABC", b"AXBC") == pytest.approx(0.25)
    assert normalized_edit_distance(b"AXBC", b"ABC") == pytest.approx(0.25)
    assert normalized_edit_distance(b"", b"") == 0.0
    assert normalized_edit_distance(b"", b"A") == 1.0

    with pytest.raises(DistanceLimitError, match="exceeding max_cells"):
        normalized_edit_distance(b"abc", b"xyz", max_cells=8)


def test_explainable_distance_exposes_weighted_components() -> None:
    features = extract_features(MESSAGES)
    explanation = explain_distance(MESSAGES[0], MESSAGES[2], context=features)

    assert 0.0 <= explanation.distance <= 1.0
    assert set(explanation.component_map) == {"length", "prefix", "position", "edit"}
    assert explanation.component_map["edit"] == pytest.approx(0.75)
    assert "candidate message-type" in next(
        component.evidence for component in explanation.components if component.name == "position"
    )
    assert not explanation.approximate


def test_comparison_budget_never_overruns() -> None:
    budget = ComparisonBudget(1)
    explain_distance(b"a", b"b", budget=budget)

    assert budget.used == 1
    assert budget.exhausted
    with pytest.raises(ComparisonBudgetExceeded):
        explain_distance(b"a", b"c", budget=budget)


def test_clustering_is_deterministic_structured_and_separates_types() -> None:
    first = cluster_samples(MESSAGES, threshold=0.25)
    second = cluster_samples(MESSAGES, threshold=0.25)

    assert first == second
    assert first.assignments == (0, 0, 1, 1)
    assert first.cluster_count == 2
    assert first.outliers == ()
    assert [cluster.sample_count for cluster in first.clusters] == [2, 2]
    assert first.clusters[0].common_prefix == b"\xaa\x01a"
    assert first.clusters[1].common_prefix == b"\xaa\x02x"
    assert first.clusters[0].separation_evidence[0].other_cluster_id == 1
    assert first.cluster_for_sample(3).cluster_id == 1
    assert first.to_dict()["assignments"] == [0, 0, 1, 1]


def test_clustering_marks_singletons_as_outliers() -> None:
    result = cluster_samples(
        [b"\xaa\x01a", b"\xaa\x01b", b"\xff\xff\xff"],
        threshold=0.3,
    )

    assert result.cluster_count == 2
    assert result.outliers == (2,)
    assert result.clusters[result.assignments[2]].outliers == (2,)


def test_clustering_falls_back_after_pairwise_budget() -> None:
    result = cluster_samples(
        [b"\x00a", b"\x10b", b"\x20c", b"\x30d"],
        max_pairwise_comparisons=1,
        max_clusters=4,
        min_cluster_size=1,
        threshold=0.05,
    )

    assert result.comparisons_used == 1
    assert result.approximate_comparisons > 0
    assert result.budget_exhausted
    assert result.warnings


def test_empty_clustering_result_has_no_phantom_cluster() -> None:
    result = cluster_samples([])

    assert result.clusters == ()
    assert result.assignments == ()
    assert result.features.sample_count == 0


def test_randomized_edit_distance_invariants() -> None:
    rng = random.Random(0xED17)
    for _ in range(50):
        first = bytes(rng.randrange(256) for _ in range(rng.randrange(12)))
        second = bytes(rng.randrange(256) for _ in range(rng.randrange(12)))

        forward = normalized_edit_distance(first, second)
        reverse = normalized_edit_distance(second, first)

        assert 0.0 <= forward <= 1.0
        assert forward == reverse
        assert normalized_edit_distance(first, first) == 0.0
