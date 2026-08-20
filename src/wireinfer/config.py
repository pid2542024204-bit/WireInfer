"""Centralized inference settings and resource limits."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Literal

from wireinfer.errors import ConfigurationError

ByteOrderHint = Literal["auto", "little", "big"]
ByteOrderName = Literal["little", "big"]
FramingHint = Literal["auto", "messages", "fixed", "sync", "length"]
ChecksumSearch = Literal["off", "fast", "standard"]


@dataclass(frozen=True, slots=True)
class InferenceConfig:
    """Deterministic inference controls.

    Confidence values emitted by WireInfer are transparent heuristic scores, not
    calibrated probabilities. Thresholds live here so algorithms do not hide magic
    values throughout the codebase.
    """

    seed: int = 0
    max_samples: int = 10_000
    max_sample_size: int = 1_048_576
    max_total_bytes: int = 128 * 1_048_576
    max_alignment_cells: int = 4_000_000
    max_pairwise_comparisons: int = 20_000
    max_field_width: int = 16
    max_framing_candidates: int = 32
    min_cluster_size: int = 2
    max_clusters: int = 32
    clustering_distance_threshold: float = 0.42
    outlier_distance_threshold: float = 0.72
    framing_hint: FramingHint = "auto"
    byte_order_hint: ByteOrderHint = "auto"
    checksum_search: ChecksumSearch = "standard"
    direction: str | None = None
    flow: str | None = None

    def __post_init__(self) -> None:
        positive = {
            "max_samples": self.max_samples,
            "max_sample_size": self.max_sample_size,
            "max_total_bytes": self.max_total_bytes,
            "max_alignment_cells": self.max_alignment_cells,
            "max_pairwise_comparisons": self.max_pairwise_comparisons,
            "max_field_width": self.max_field_width,
            "max_framing_candidates": self.max_framing_candidates,
            "min_cluster_size": self.min_cluster_size,
            "max_clusters": self.max_clusters,
        }
        for name, value in positive.items():
            if value <= 0:
                raise ConfigurationError(f"{name} must be greater than zero (got {value})")
        for name, threshold_value in {
            "clustering_distance_threshold": self.clustering_distance_threshold,
            "outlier_distance_threshold": self.outlier_distance_threshold,
        }.items():
            if not 0.0 <= threshold_value <= 1.0:
                raise ConfigurationError(f"{name} must be between 0 and 1 (got {threshold_value})")
        if self.outlier_distance_threshold < self.clustering_distance_threshold:
            raise ConfigurationError(
                "outlier_distance_threshold must not be below clustering_distance_threshold"
            )

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable record of all effective settings."""

        return asdict(self)
