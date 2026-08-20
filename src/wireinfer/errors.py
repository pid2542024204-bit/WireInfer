"""Domain exceptions with actionable user-facing messages."""

from __future__ import annotations

from pathlib import Path


class WireInferError(Exception):
    """Base class for expected, safe-to-report failures."""


class ConfigurationError(WireInferError):
    """Raised when an inference or resource-limit setting is invalid."""


class InputError(WireInferError):
    """Raised when a local input cannot be safely normalized."""

    def __init__(
        self,
        message: str,
        *,
        source: str | Path | None = None,
        line: int | None = None,
        hint: str | None = None,
    ) -> None:
        location = ""
        if source is not None:
            location = f" in {source}"
        if line is not None:
            location += f" at line {line}"
        detail = f"{message}{location}"
        if hint:
            detail += f". {hint}"
        super().__init__(detail)
        self.source = str(source) if source is not None else None
        self.line = line
        self.hint = hint


class ResourceLimitError(InputError):
    """Raised before an input could exhaust configured time or memory bounds."""


class InferenceError(WireInferError):
    """Raised when samples are valid but cannot support an inference run."""


class SpecValidationError(WireInferError):
    """Raised when a ProtocolSpec is malformed or internally inconsistent."""


class GenerationError(WireInferError):
    """Raised when a generator cannot truthfully implement a specification."""
