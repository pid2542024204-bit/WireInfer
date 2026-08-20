"""WireInfer public package interface."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wireinfer.config import InferenceConfig

if TYPE_CHECKING:
    from collections.abc import Iterable

    from wireinfer.models import Sample
    from wireinfer.models.result import InferenceResult

__all__ = ["InferenceConfig", "__version__", "infer"]

__version__ = "0.1.0"


def infer(
    samples: Iterable[Sample | bytes | bytearray | memoryview],
    config: InferenceConfig | None = None,
) -> InferenceResult:
    """Infer a protocol from normalized samples.

    Importing the implementation lazily keeps package metadata and generated parsers
    independent from CLI-only imports.
    """

    from wireinfer.api import infer as infer_protocol

    return infer_protocol(samples, config)


def __getattr__(name: str) -> Any:
    if name == "InferenceResult":
        from wireinfer.models.result import InferenceResult

        return InferenceResult
    raise AttributeError(name)
