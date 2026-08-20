"""Public parser-generation API.

Every generator performs a complete capability check before creating its first
file.  Call :func:`check_capabilities` directly to present limitations without
attempting generation.
"""

from __future__ import annotations

from pathlib import Path

from wireinfer.models import ProtocolSpec

from ._common import (
    CapabilityIssue,
    CapabilityReport,
    GeneratedArtifact,
    GenerationTarget,
)
from .capabilities import (
    check_capabilities,
    check_kaitai_capabilities,
    check_python_capabilities,
    check_wireshark_capabilities,
)
from .kaitai import generate_kaitai
from .python import generate_python
from .wireshark import generate_wireshark


def generate(
    spec: ProtocolSpec,
    target: GenerationTarget | str,
    target_dir: str | Path,
) -> GeneratedArtifact:
    """Generate one checked target artifact."""

    resolved = GenerationTarget(target)
    if resolved is GenerationTarget.PYTHON:
        return generate_python(spec, target_dir)
    if resolved is GenerationTarget.KAITAI:
        return generate_kaitai(spec, target_dir)
    return generate_wireshark(spec, target_dir)


def generate_all(spec: ProtocolSpec, target_dir: str | Path) -> tuple[GeneratedArtifact, ...]:
    """Generate all targets, refusing partial output on a known incompatibility."""

    targets = tuple(GenerationTarget)
    reports = tuple(check_capabilities(spec, target) for target in targets)
    for report in reports:
        report.require_supported()
    root = Path(target_dir)
    return tuple(generate(spec, target, root / target.value) for target in targets)


__all__ = [
    "CapabilityIssue",
    "CapabilityReport",
    "GeneratedArtifact",
    "GenerationTarget",
    "check_capabilities",
    "check_kaitai_capabilities",
    "check_python_capabilities",
    "check_wireshark_capabilities",
    "generate",
    "generate_all",
    "generate_kaitai",
    "generate_python",
    "generate_wireshark",
]
