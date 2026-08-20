"""Stable public API surface."""

from __future__ import annotations

from collections.abc import Iterable

from wireinfer.config import InferenceConfig
from wireinfer.inference.engine import infer_messages
from wireinfer.models import InferenceResult, Sample


def infer(
    samples: Iterable[Sample | bytes | bytearray | memoryview],
    config: InferenceConfig | None = None,
) -> InferenceResult:
    """Infer an evidence-backed protocol specification from normalized samples."""

    return infer_messages(samples, config)
