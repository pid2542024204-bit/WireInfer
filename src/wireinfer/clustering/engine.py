"""Deterministic leader clustering with explicit comparison budgets."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field, replace

from .distance import (
    ComparisonBudget,
    DistanceExplanation,
    DistanceLimitError,
    DistanceWeights,
    explain_distance,
)
from .features import FeatureSet, common_prefix, extract_features, sample_bytes


@dataclass(frozen=True, slots=True)
class ClusteringConfig:
    """Operational and scoring limits for deterministic clustering."""

    distance_threshold: float = 0.28
    prefix_length: int = 4
    max_positions: int = 256
    max_pairwise_comparisons: int = 10_000
    max_edit_cells: int = 2_000_000
    max_clusters: int = 128
    representative_count: int = 3
    min_cluster_size: int = 2
    outlier_distance_factor: float = 1.25
    weights: DistanceWeights = field(default_factory=DistanceWeights)

    def __post_init__(self) -> None:
        if not math.isfinite(self.distance_threshold) or not 0.0 <= self.distance_threshold <= 1.0:
            raise ValueError("distance_threshold must be between 0 and 1")
        for name, value, allow_zero in (
            ("prefix_length", self.prefix_length, True),
            ("max_positions", self.max_positions, True),
            ("max_pairwise_comparisons", self.max_pairwise_comparisons, True),
            ("max_edit_cells", self.max_edit_cells, True),
            ("max_clusters", self.max_clusters, False),
            ("representative_count", self.representative_count, False),
            ("min_cluster_size", self.min_cluster_size, False),
        ):
            minimum = 0 if allow_zero else 1
            if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
                qualifier = "non-negative" if allow_zero else "positive"
                raise ValueError(f"{name} must be a {qualifier} integer")
        if not math.isfinite(self.outlier_distance_factor) or self.outlier_distance_factor < 1.0:
            raise ValueError("outlier_distance_factor must be finite and at least 1.0")


@dataclass(frozen=True, slots=True)
class AssignmentEvidence:
    sample_index: int
    cluster_id: int
    representative_index: int
    distance: float
    explanation: DistanceExplanation
    forced_by_cluster_limit: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "sample_index": self.sample_index,
            "cluster_id": self.cluster_id,
            "representative_index": self.representative_index,
            "distance": self.distance,
            "forced_by_cluster_limit": self.forced_by_cluster_limit,
            "explanation": self.explanation.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class SeparationEvidence:
    other_cluster_id: int
    representative_distance: float
    representative_indices: tuple[int, int]
    differing_prefix_positions: tuple[int, ...]
    length_ranges: tuple[tuple[int, int], tuple[int, int]]
    approximate: bool
    explanation: DistanceExplanation

    def to_dict(self) -> dict[str, object]:
        return {
            "other_cluster_id": self.other_cluster_id,
            "representative_distance": self.representative_distance,
            "representative_indices": list(self.representative_indices),
            "differing_prefix_positions": list(self.differing_prefix_positions),
            "length_ranges": [list(value) for value in self.length_ranges],
            "approximate": self.approximate,
            "explanation": self.explanation.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class Cluster:
    """One message cluster and the evidence needed to inspect it."""

    cluster_id: int
    sample_indices: tuple[int, ...]
    sample_count: int
    representative_indices: tuple[int, ...]
    representative_samples: tuple[bytes, ...]
    common_prefix: bytes
    length_distribution: tuple[tuple[int, int], ...]
    separation_evidence: tuple[SeparationEvidence, ...]
    outliers: tuple[int, ...]
    mean_intra_distance: float
    max_intra_distance: float

    @property
    def id(self) -> int:
        return self.cluster_id

    @property
    def outlier_indices(self) -> tuple[int, ...]:
        return self.outliers

    def to_dict(self) -> dict[str, object]:
        return {
            "cluster_id": self.cluster_id,
            "sample_indices": list(self.sample_indices),
            "sample_count": self.sample_count,
            "representative_indices": list(self.representative_indices),
            "representative_samples_hex": [sample.hex() for sample in self.representative_samples],
            "common_prefix_hex": self.common_prefix.hex(),
            "length_distribution": [
                {"length": length, "count": count} for length, count in self.length_distribution
            ],
            "separation_evidence": [evidence.to_dict() for evidence in self.separation_evidence],
            "outliers": list(self.outliers),
            "mean_intra_distance": self.mean_intra_distance,
            "max_intra_distance": self.max_intra_distance,
        }


@dataclass(frozen=True, slots=True)
class ClusterResult:
    """Structured result for a complete clustering run."""

    clusters: tuple[Cluster, ...]
    assignments: tuple[int, ...]
    assignment_evidence: tuple[AssignmentEvidence, ...]
    outliers: tuple[int, ...]
    features: FeatureSet
    comparisons_used: int
    comparison_budget: int
    approximate_comparisons: int
    budget_exhausted: bool
    warnings: tuple[str, ...]

    @property
    def cluster_count(self) -> int:
        return len(self.clusters)

    @property
    def sample_count(self) -> int:
        return len(self.assignments)

    @property
    def outlier_indices(self) -> tuple[int, ...]:
        return self.outliers

    def cluster_for_sample(self, sample_index: int) -> Cluster:
        if not 0 <= sample_index < len(self.assignments):
            raise IndexError("sample index outside clustering result")
        return self.clusters[self.assignments[sample_index]]

    def to_dict(self) -> dict[str, object]:
        return {
            "cluster_count": self.cluster_count,
            "sample_count": self.sample_count,
            "clusters": [cluster.to_dict() for cluster in self.clusters],
            "assignments": list(self.assignments),
            "assignment_evidence": [evidence.to_dict() for evidence in self.assignment_evidence],
            "outliers": list(self.outliers),
            "features": self.features.to_dict(),
            "comparisons_used": self.comparisons_used,
            "comparison_budget": self.comparison_budget,
            "approximate_comparisons": self.approximate_comparisons,
            "budget_exhausted": self.budget_exhausted,
            "warnings": list(self.warnings),
        }


# Both spellings are useful: the shorter name mirrors the domain object while
# the longer name reads naturally in API annotations.
ClusteringResult = ClusterResult


@dataclass(slots=True)
class _ProvisionalCluster:
    leader: int
    members: list[int]


def _config_with_overrides(
    config: ClusteringConfig | None,
    *,
    threshold: float | None,
    distance_threshold: float | None,
    prefix_length: int | None,
    max_positions: int | None,
    max_pairwise_comparisons: int | None,
    comparison_budget: int | None,
    max_edit_cells: int | None,
    max_clusters: int | None,
    representative_count: int | None,
    min_cluster_size: int | None,
    outlier_distance_factor: float | None,
    weights: DistanceWeights | None,
) -> ClusteringConfig:
    resolved = config or ClusteringConfig()
    if threshold is not None and distance_threshold is not None and threshold != distance_threshold:
        raise ValueError("threshold and distance_threshold conflict")
    if (
        max_pairwise_comparisons is not None
        and comparison_budget is not None
        and max_pairwise_comparisons != comparison_budget
    ):
        raise ValueError("max_pairwise_comparisons and comparison_budget conflict")
    resolved_threshold = distance_threshold if distance_threshold is not None else threshold
    resolved_budget = (
        max_pairwise_comparisons if max_pairwise_comparisons is not None else comparison_budget
    )
    if resolved_threshold is not None:
        resolved = replace(resolved, distance_threshold=resolved_threshold)
    if prefix_length is not None:
        resolved = replace(resolved, prefix_length=prefix_length)
    if max_positions is not None:
        resolved = replace(resolved, max_positions=max_positions)
    if resolved_budget is not None:
        resolved = replace(resolved, max_pairwise_comparisons=resolved_budget)
    if max_edit_cells is not None:
        resolved = replace(resolved, max_edit_cells=max_edit_cells)
    if max_clusters is not None:
        resolved = replace(resolved, max_clusters=max_clusters)
    if representative_count is not None:
        resolved = replace(resolved, representative_count=representative_count)
    if min_cluster_size is not None:
        resolved = replace(resolved, min_cluster_size=min_cluster_size)
    if outlier_distance_factor is not None:
        resolved = replace(resolved, outlier_distance_factor=outlier_distance_factor)
    if weights is not None:
        resolved = replace(resolved, weights=weights)
    return resolved


def _different_prefix_positions(a: bytes, b: bytes, width: int) -> tuple[int, ...]:
    return tuple(
        position
        for position in range(min(width, max(len(a), len(b))))
        if position >= len(a) or position >= len(b) or a[position] != b[position]
    )


def cluster_samples(
    samples: object,
    *,
    config: ClusteringConfig | None = None,
    threshold: float | None = None,
    distance_threshold: float | None = None,
    prefix_length: int | None = None,
    max_positions: int | None = None,
    max_pairwise_comparisons: int | None = None,
    comparison_budget: int | None = None,
    max_edit_cells: int | None = None,
    max_clusters: int | None = None,
    representative_count: int | None = None,
    min_cluster_size: int | None = None,
    outlier_distance_factor: float | None = None,
    weights: DistanceWeights | None = None,
) -> ClusterResult:
    """Cluster byte samples deterministically with bounded pair comparisons.

    Samples are processed in canonical byte order, so leader choice does not
    depend on hash iteration or platform details.  Once the exact comparison
    budget is spent, a documented bounded proxy replaces edit distance; the
    result reports every such comparison and a warning.
    """

    resolved = _config_with_overrides(
        config,
        threshold=threshold,
        distance_threshold=distance_threshold,
        prefix_length=prefix_length,
        max_positions=max_positions,
        max_pairwise_comparisons=max_pairwise_comparisons,
        comparison_budget=comparison_budget,
        max_edit_cells=max_edit_cells,
        max_clusters=max_clusters,
        representative_count=representative_count,
        min_cluster_size=min_cluster_size,
        outlier_distance_factor=outlier_distance_factor,
        weights=weights,
    )
    try:
        sample_values: tuple[object, ...] = tuple(samples)  # type: ignore[arg-type]
    except TypeError as exc:
        raise TypeError("samples must be an iterable") from exc
    raws = tuple(sample_bytes(sample) for sample in sample_values)
    features = extract_features(
        raws,
        prefix_length=resolved.prefix_length,
        max_positions=resolved.max_positions,
    )
    if not raws:
        return ClusterResult(
            clusters=(),
            assignments=(),
            assignment_evidence=(),
            outliers=(),
            features=features,
            comparisons_used=0,
            comparison_budget=resolved.max_pairwise_comparisons,
            approximate_comparisons=0,
            budget_exhausted=False,
            warnings=(),
        )

    budget = ComparisonBudget(resolved.max_pairwise_comparisons)
    approximate_count = 0
    cache: dict[tuple[int, int], DistanceExplanation] = {}

    def compare(first_index: int, second_index: int) -> DistanceExplanation:
        nonlocal approximate_count
        key = (
            min(first_index, second_index),
            max(first_index, second_index),
        )
        if key in cache:
            return cache[key]
        if budget.remaining:
            try:
                explanation = explain_distance(
                    raws[first_index],
                    raws[second_index],
                    context=features,
                    weights=resolved.weights,
                    max_edit_cells=resolved.max_edit_cells,
                    budget=budget,
                )
            except DistanceLimitError:
                approximate_count += 1
                explanation = explain_distance(
                    raws[first_index],
                    raws[second_index],
                    context=features,
                    weights=resolved.weights,
                    max_edit_cells=resolved.max_edit_cells,
                    approximate=True,
                )
        else:
            approximate_count += 1
            explanation = explain_distance(
                raws[first_index],
                raws[second_index],
                context=features,
                weights=resolved.weights,
                max_edit_cells=resolved.max_edit_cells,
                approximate=True,
            )
        cache[key] = explanation
        return explanation

    processing_order = sorted(
        range(len(raws)),
        key=lambda index: (len(raws[index]), raws[index], index),
    )
    # A strong, low-cardinality prefix candidate is direct structural evidence:
    # messages with different discriminator bytes should not be merged merely
    # because their opaque payloads happen to be close under edit distance.
    type_position = (
        features.candidate_type_positions[0].position
        if features.candidate_type_positions and features.candidate_type_positions[0].score >= 0.78
        else None
    )
    provisional: list[_ProvisionalCluster] = []
    assignments = [-1] * len(raws)
    evidences: list[AssignmentEvidence | None] = [None] * len(raws)
    forced_indices: set[int] = set()

    for sample_index in processing_order:
        if not provisional:
            zero = explain_distance(
                raws[sample_index],
                raws[sample_index],
                context=features,
                weights=resolved.weights,
                max_edit_cells=resolved.max_edit_cells,
            )
            provisional.append(_ProvisionalCluster(sample_index, [sample_index]))
            assignments[sample_index] = 0
            evidences[sample_index] = AssignmentEvidence(
                sample_index,
                0,
                sample_index,
                0.0,
                zero,
            )
            continue

        compatible_groups = [
            (cluster_id, group)
            for cluster_id, group in enumerate(provisional)
            if type_position is None
            or (
                type_position < len(raws[sample_index])
                and type_position < len(raws[group.leader])
                and raws[sample_index][type_position] == raws[group.leader][type_position]
            )
        ]
        if not compatible_groups and len(provisional) < resolved.max_clusters:
            cluster_id = len(provisional)
            provisional.append(_ProvisionalCluster(sample_index, [sample_index]))
            zero = explain_distance(
                raws[sample_index],
                raws[sample_index],
                context=features,
                weights=resolved.weights,
                max_edit_cells=resolved.max_edit_cells,
            )
            assignments[sample_index] = cluster_id
            evidences[sample_index] = AssignmentEvidence(
                sample_index,
                cluster_id,
                sample_index,
                0.0,
                zero,
            )
            continue
        if not compatible_groups:
            compatible_groups = list(enumerate(provisional))
        candidates = [
            (compare(sample_index, group.leader), cluster_id, group.leader)
            for cluster_id, group in compatible_groups
        ]
        best, cluster_id, leader = min(
            candidates,
            key=lambda item: (
                item[0].distance,
                raws[item[2]],
                item[2],
                item[1],
            ),
        )
        forced = False
        if best.distance > resolved.distance_threshold:
            if len(provisional) < resolved.max_clusters:
                cluster_id = len(provisional)
                leader = sample_index
                provisional.append(_ProvisionalCluster(sample_index, [sample_index]))
                zero = explain_distance(
                    raws[sample_index],
                    raws[sample_index],
                    context=features,
                    weights=resolved.weights,
                    max_edit_cells=resolved.max_edit_cells,
                )
                assignments[sample_index] = cluster_id
                evidences[sample_index] = AssignmentEvidence(
                    sample_index,
                    cluster_id,
                    sample_index,
                    0.0,
                    zero,
                )
                continue
            forced = True
            forced_indices.add(sample_index)
        provisional[cluster_id].members.append(sample_index)
        assignments[sample_index] = cluster_id
        evidences[sample_index] = AssignmentEvidence(
            sample_index,
            cluster_id,
            leader,
            best.distance,
            best,
            forced_by_cluster_limit=forced,
        )

    complete_evidence = tuple(evidence for evidence in evidences if evidence is not None)
    if len(complete_evidence) != len(raws):  # pragma: no cover - invariant
        raise RuntimeError("not every sample received assignment evidence")

    outlier_set = set(forced_indices)
    for group in provisional:
        if len(group.members) < resolved.min_cluster_size:
            outlier_set.update(group.members)
        for sample_index in group.members:
            evidence = evidences[sample_index]
            if (
                evidence is not None
                and evidence.distance
                > resolved.distance_threshold * resolved.outlier_distance_factor
            ):
                outlier_set.add(sample_index)

    clusters: list[Cluster] = []
    assignment_distances = {
        evidence.sample_index: evidence.distance for evidence in complete_evidence
    }
    for cluster_id, group in enumerate(provisional):
        members = tuple(sorted(group.members))
        member_evidence = [evidences[index] for index in members]
        distances = [evidence.distance for evidence in member_evidence if evidence is not None]
        representatives = tuple(
            sorted(
                members,
                key=lambda index: (
                    0 if index == group.leader else 1,
                    assignment_distances[index],
                    len(raws[index]),
                    raws[index],
                    index,
                ),
            )[: resolved.representative_count]
        )
        member_raws = tuple(raws[index] for index in members)
        length_counts = Counter(len(raw) for raw in member_raws)

        separation: tuple[SeparationEvidence, ...] = ()
        if len(provisional) > 1:
            alternatives: list[tuple[DistanceExplanation, int, int]] = []
            for other_id, other in enumerate(provisional):
                if other_id == cluster_id:
                    continue
                alternatives.append((compare(group.leader, other.leader), other_id, other.leader))
            nearest, other_id, other_leader = min(
                alternatives,
                key=lambda item: (item[0].distance, item[1]),
            )
            other_lengths = [len(raws[index]) for index in provisional[other_id].members]
            own_lengths = [len(raws[index]) for index in members]
            separation = (
                SeparationEvidence(
                    other_cluster_id=other_id,
                    representative_distance=nearest.distance,
                    representative_indices=(group.leader, other_leader),
                    differing_prefix_positions=_different_prefix_positions(
                        raws[group.leader],
                        raws[other_leader],
                        resolved.prefix_length,
                    ),
                    length_ranges=(
                        (min(own_lengths), max(own_lengths)),
                        (min(other_lengths), max(other_lengths)),
                    ),
                    approximate=nearest.approximate,
                    explanation=nearest,
                ),
            )
        clusters.append(
            Cluster(
                cluster_id=cluster_id,
                sample_indices=members,
                sample_count=len(members),
                representative_indices=representatives,
                representative_samples=tuple(raws[index] for index in representatives),
                common_prefix=common_prefix(member_raws),
                length_distribution=tuple(sorted(length_counts.items())),
                separation_evidence=separation,
                outliers=tuple(index for index in members if index in outlier_set),
                mean_intra_distance=(
                    round(sum(distances) / len(distances), 12) if distances else 0.0
                ),
                max_intra_distance=round(max(distances), 12) if distances else 0.0,
            )
        )

    warnings: list[str] = []
    if approximate_count:
        warnings.append(
            f"used {approximate_count} bounded proxy distances after comparison "
            "or edit-cell budget limits"
        )
    if forced_indices:
        warnings.append(
            f"max_clusters={resolved.max_clusters} forced assignment of "
            f"{len(forced_indices)} samples"
        )
    return ClusterResult(
        clusters=tuple(clusters),
        assignments=tuple(assignments),
        assignment_evidence=complete_evidence,
        outliers=tuple(sorted(outlier_set)),
        features=features,
        comparisons_used=budget.used,
        comparison_budget=budget.limit,
        approximate_comparisons=approximate_count,
        budget_exhausted=bool(approximate_count and budget.exhausted),
        warnings=tuple(warnings),
    )


def deterministic_cluster(samples: object, **kwargs: object) -> ClusterResult:
    """Alias for :func:`cluster_samples`."""

    return cluster_samples(samples, **kwargs)  # type: ignore[arg-type]


cluster = deterministic_cluster
