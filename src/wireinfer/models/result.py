"""Evidence-backed inference result models."""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from .protocol import ProtocolSpec
from .sample import Sample


def _encode_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if isinstance(value, StrEnum):
        return value.value
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("finding data cannot contain NaN or infinity")
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("finding data mapping keys must be strings")
        return {key: _encode_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode_value(item) for item in value]
    raise TypeError(f"finding data contains unsupported value type {type(value).__name__}")


def _decode_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        if set(value) == {"$bytes"} and isinstance(value["$bytes"], str):
            try:
                return bytes.fromhex(value["$bytes"])
            except ValueError as exc:
                raise ValueError("finding data has invalid hexadecimal $bytes") from exc
        return {str(key): _decode_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_value(item) for item in value]
    return value


class EvidenceLevel(StrEnum):
    """How directly a statement is supported by the input data."""

    OBSERVED_FACT = "observed_fact"
    DERIVED_MEASUREMENT = "derived_measurement"
    HYPOTHESIS = "hypothesis"
    UNSUPPORTED_GUESS = "unsupported_guess"


@dataclass(frozen=True, slots=True, order=True)
class ByteRange:
    """A half-open byte range ``[start, end)``."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if isinstance(self.start, bool) or not isinstance(self.start, int) or self.start < 0:
            raise ValueError("byte range start must be a non-negative integer")
        if isinstance(self.end, bool) or not isinstance(self.end, int) or self.end <= self.start:
            raise ValueError("byte range end must be greater than start")

    def __len__(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict[str, int]:
        return {"start": self.start, "end": self.end}


@dataclass(frozen=True, slots=True)
class Evidence:
    """A traceable observation or measurement supporting a finding."""

    description: str
    level: EvidenceLevel = EvidenceLevel.OBSERVED_FACT
    sample_indices: tuple[int, ...] = ()
    details: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.description, str) or not self.description.strip():
            raise ValueError("evidence description must be a non-empty string")
        try:
            level = EvidenceLevel(self.level)
        except ValueError as exc:
            raise ValueError(f"unknown evidence level: {self.level!r}") from exc
        object.__setattr__(self, "level", level)
        indices = tuple(self.sample_indices)
        if any(
            isinstance(index, bool) or not isinstance(index, int) or index < 0 for index in indices
        ):
            raise ValueError("evidence sample indices must be non-negative integers")
        object.__setattr__(self, "sample_indices", indices)
        if not isinstance(self.details, Mapping):
            raise TypeError("evidence details must be a mapping")
        object.__setattr__(self, "details", dict(self.details))

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "level": self.level.value,
            "sample_indices": list(self.sample_indices),
            "details": _encode_value(self.details),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Evidence:
        return cls(
            description=value["description"],
            level=value.get("level", EvidenceLevel.OBSERVED_FACT.value),
            sample_indices=tuple(value.get("sample_indices", ())),
            details=_decode_value(value.get("details", {})),
        )


@dataclass(frozen=True, slots=True)
class AlternativeHypothesis:
    """A lower-ranked explanation retained alongside a Finding."""

    hypothesis: str
    confidence: float
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.hypothesis, str) or not self.hypothesis.strip():
            raise ValueError("alternative hypothesis must be a non-empty string")
        _validate_unit_interval(self.confidence, "alternative confidence")
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ValueError("alternative reason must be a non-empty string")

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis": self.hypothesis,
            "confidence": self.confidence,
            "reason": self.reason,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> AlternativeHypothesis:
        return cls(
            hypothesis=value["hypothesis"],
            confidence=value["confidence"],
            reason=value["reason"],
        )


def _validate_unit_interval(value: float, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if not math.isfinite(float(value)) or not 0.0 <= float(value) <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1")


def confidence_from_scores(score_components: Mapping[str, float]) -> float:
    """Compute a transparent unweighted score average.

    The result is an explainable ranking score, not a calibrated statistical
    probability.  Callers with a domain-specific rule may still construct a
    :class:`Finding` directly and record each rule input in ``score_components``.
    """

    if not score_components:
        raise ValueError("at least one score component is required")
    values: list[float] = []
    for name, score in score_components.items():
        if not isinstance(name, str) or not name.strip():
            raise ValueError("score component names must be non-empty strings")
        _validate_unit_interval(score, f"score component {name!r}")
        values.append(float(score))
    return sum(values) / len(values)


@dataclass(frozen=True, slots=True)
class Finding:
    """A scored, evidence-backed protocol inference conclusion.

    Confidence is deliberately documented as a ranking score.  Every finding
    exposes its score components so reports cannot present it as a mysterious or
    calibrated probability.
    """

    kind: str
    value_hypothesis: Any
    confidence: float
    score_components: Mapping[str, float]
    supporting_evidence: tuple[Evidence, ...]
    sample_coverage: float
    byte_range: ByteRange | None = None
    expression: str | None = None
    contradicting_evidence: tuple[Evidence, ...] = ()
    alternative_hypotheses: tuple[AlternativeHypothesis, ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("finding kind must be a non-empty string")
        if self.byte_range is None and (self.expression is None or not self.expression.strip()):
            raise ValueError("a finding requires a byte_range or expression")
        if self.expression is not None and not self.expression.strip():
            raise ValueError("finding expression must not be blank")
        _validate_unit_interval(self.confidence, "confidence")
        _validate_unit_interval(self.sample_coverage, "sample coverage")

        components = dict(self.score_components)
        if not components:
            raise ValueError("a finding requires transparent score components")
        for name, score in components.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError("score component names must be non-empty strings")
            _validate_unit_interval(score, f"score component {name!r}")
        object.__setattr__(self, "score_components", components)

        supporting = tuple(self.supporting_evidence)
        if not supporting:
            raise ValueError("a finding requires supporting evidence")
        if any(not isinstance(item, Evidence) for item in supporting):
            raise TypeError("supporting_evidence entries must be Evidence objects")
        object.__setattr__(self, "supporting_evidence", supporting)

        contradicting = tuple(self.contradicting_evidence)
        if any(not isinstance(item, Evidence) for item in contradicting):
            raise TypeError("contradicting_evidence entries must be Evidence objects")
        object.__setattr__(self, "contradicting_evidence", contradicting)

        alternatives = tuple(self.alternative_hypotheses)
        if any(not isinstance(item, AlternativeHypothesis) for item in alternatives):
            raise TypeError("alternative_hypotheses entries must be AlternativeHypothesis objects")
        object.__setattr__(self, "alternative_hypotheses", alternatives)

        warnings = tuple(self.warnings)
        if any(not isinstance(item, str) or not item.strip() for item in warnings):
            raise ValueError("finding warnings must be non-empty strings")
        object.__setattr__(self, "warnings", warnings)

    @property
    def hypothesis(self) -> Any:
        """Compatibility alias for ``value_hypothesis``."""

        return self.value_hypothesis

    @classmethod
    def from_scores(
        cls,
        *,
        kind: str,
        value_hypothesis: Any,
        score_components: Mapping[str, float],
        supporting_evidence: Sequence[Evidence],
        sample_coverage: float,
        byte_range: ByteRange | None = None,
        expression: str | None = None,
        contradicting_evidence: Sequence[Evidence] = (),
        alternative_hypotheses: Sequence[AlternativeHypothesis] = (),
        warnings: Sequence[str] = (),
    ) -> Finding:
        return cls(
            kind=kind,
            value_hypothesis=value_hypothesis,
            confidence=confidence_from_scores(score_components),
            score_components=score_components,
            supporting_evidence=tuple(supporting_evidence),
            sample_coverage=sample_coverage,
            byte_range=byte_range,
            expression=expression,
            contradicting_evidence=tuple(contradicting_evidence),
            alternative_hypotheses=tuple(alternative_hypotheses),
            warnings=tuple(warnings),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "range": self.byte_range.to_dict() if self.byte_range is not None else None,
            "expression": self.expression,
            "value_hypothesis": _encode_value(self.value_hypothesis),
            "confidence": self.confidence,
            "confidence_semantics": "explainable_ranking_score_not_calibrated_probability",
            "score_components": dict(self.score_components),
            "supporting_evidence": [item.to_dict() for item in self.supporting_evidence],
            "contradicting_evidence": [item.to_dict() for item in self.contradicting_evidence],
            "alternative_hypotheses": [item.to_dict() for item in self.alternative_hypotheses],
            "sample_coverage": self.sample_coverage,
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> Finding:
        encoded_range = value.get("range")
        if encoded_range is None:
            byte_range = None
        elif isinstance(encoded_range, Mapping):
            byte_range = ByteRange(start=encoded_range["start"], end=encoded_range["end"])
        else:
            raise ValueError("finding range must be an object or null")
        return cls(
            kind=value["kind"],
            value_hypothesis=_decode_value(value.get("value_hypothesis")),
            confidence=value["confidence"],
            score_components=value["score_components"],
            supporting_evidence=tuple(
                Evidence.from_dict(item) for item in value["supporting_evidence"]
            ),
            sample_coverage=value["sample_coverage"],
            byte_range=byte_range,
            expression=value.get("expression"),
            contradicting_evidence=tuple(
                Evidence.from_dict(item) for item in value.get("contradicting_evidence", ())
            ),
            alternative_hypotheses=tuple(
                AlternativeHypothesis.from_dict(item)
                for item in value.get("alternative_hypotheses", ())
            ),
            warnings=tuple(value.get("warnings", ())),
        )


@dataclass(frozen=True, slots=True)
class InferenceResult:
    """Structured output from an inference pipeline run."""

    samples: tuple[Sample, ...]
    findings: tuple[Finding, ...]
    protocol_spec: ProtocolSpec | None = None
    warnings: tuple[str, ...] = ()
    metrics: Mapping[str, Any] = field(default_factory=dict)
    metadata: Mapping[str, Any] = field(default_factory=dict)
    framing_candidates: tuple[Mapping[str, Any], ...] = ()
    clusters: tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        samples = tuple(self.samples)
        if any(not isinstance(sample, Sample) for sample in samples):
            raise TypeError("InferenceResult samples must be Sample objects")
        object.__setattr__(self, "samples", samples)
        findings = tuple(self.findings)
        if any(not isinstance(finding, Finding) for finding in findings):
            raise TypeError("InferenceResult findings must be Finding objects")
        object.__setattr__(self, "findings", findings)
        if self.protocol_spec is not None and not isinstance(self.protocol_spec, ProtocolSpec):
            raise TypeError("protocol_spec must be a ProtocolSpec or None")
        warnings = _string_tuple(self.warnings, "InferenceResult warnings")
        object.__setattr__(self, "warnings", warnings)
        object.__setattr__(self, "metrics", _validated_mapping(self.metrics, "metrics"))
        object.__setattr__(self, "metadata", _validated_mapping(self.metadata, "metadata"))
        object.__setattr__(
            self,
            "framing_candidates",
            _mapping_tuple(self.framing_candidates, "framing_candidates"),
        )
        object.__setattr__(self, "clusters", _mapping_tuple(self.clusters, "clusters"))

    @property
    def spec(self) -> ProtocolSpec | None:
        """Concise compatibility alias for ``protocol_spec``."""

        return self.protocol_spec

    def to_dict(self, *, include_samples: bool = True) -> dict[str, Any]:
        """Return JSON-friendly inference output.

        Callers generating compact reports may set ``include_samples=False``;
        ``sample_count`` remains available without embedding raw traffic.
        """

        return {
            "sample_count": len(self.samples),
            "samples": [sample.to_dict() for sample in self.samples] if include_samples else None,
            "findings": [finding.to_dict() for finding in self.findings],
            "protocol_spec": self.protocol_spec.to_dict()
            if self.protocol_spec is not None
            else None,
            "warnings": list(self.warnings),
            "metrics": _encode_value(self.metrics),
            "metadata": _encode_value(self.metadata),
            "framing_candidates": _encode_value(self.framing_candidates),
            "clusters": _encode_value(self.clusters),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> InferenceResult:
        encoded_samples = value.get("samples")
        if encoded_samples is None:
            raise ValueError(
                "serialized InferenceResult omits samples and cannot be fully restored"
            )
        encoded_spec = value.get("protocol_spec")
        return cls(
            samples=tuple(Sample.from_dict(item) for item in encoded_samples),
            findings=tuple(Finding.from_dict(item) for item in value.get("findings", ())),
            protocol_spec=(
                ProtocolSpec.from_dict(encoded_spec) if encoded_spec is not None else None
            ),
            warnings=tuple(value.get("warnings", ())),
            metrics=_decode_value(value.get("metrics", {})),
            metadata=_decode_value(value.get("metadata", {})),
            framing_candidates=tuple(
                _decode_value(item) for item in value.get("framing_candidates", ())
            ),
            clusters=tuple(_decode_value(item) for item in value.get("clusters", ())),
        )


def _string_tuple(values: Sequence[str], name: str) -> tuple[str, ...]:
    result = tuple(values)
    if any(not isinstance(value, str) or not value.strip() for value in result):
        raise ValueError(f"{name} entries must be non-empty strings")
    return result


def _validated_mapping(values: Mapping[str, Any], name: str) -> dict[str, Any]:
    if not isinstance(values, Mapping):
        raise TypeError(f"InferenceResult {name} must be a mapping")
    result = dict(values)
    if any(not isinstance(key, str) or not key.strip() for key in result):
        raise ValueError(f"InferenceResult {name} keys must be non-empty strings")
    _encode_value(result)
    return result


def _mapping_tuple(values: Sequence[Mapping[str, Any]], name: str) -> tuple[Mapping[str, Any], ...]:
    result = tuple(values)
    if any(not isinstance(value, Mapping) for value in result):
        raise TypeError(f"InferenceResult {name} entries must be mappings")
    copied = tuple(_validated_mapping(value, name) for value in result)
    return copied
