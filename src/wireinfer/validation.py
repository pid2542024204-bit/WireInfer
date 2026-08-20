"""Conservative sample re-parsing and ProtocolSpec validation reports."""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from dataclasses import field as dataclass_field
from enum import StrEnum
from typing import Any, Final, Literal

from wireinfer.errors import ResourceLimitError
from wireinfer.inference.checksums import (
    ALGORITHMS,
    crc,
    fletcher16,
    sum8,
    twos_complement_sum8,
    xor8,
)
from wireinfer.models import (
    ByteOrder,
    ChecksumDefinition,
    FieldRole,
    FieldSpec,
    FramingKind,
    MessageTypeSpec,
    ProtocolSpec,
    RuleSeverity,
    Sample,
    ValidationRule,
)
from wireinfer.spec.validate import (
    _evaluate_covered_range,
    _evaluate_position,
    _evaluate_rule,
    _ExpressionError,
    assert_valid_protocol_spec,
)


class ValidationFailureKind(StrEnum):
    LENGTH = "length"
    MAGIC = "magic"
    CHECKSUM = "checksum"
    FIELD = "field"
    RULE = "rule"
    MESSAGE_TYPE = "message_type"
    RESOURCE = "resource"


@dataclass(frozen=True, slots=True)
class ValidationLimits:
    """Explicit bounds for an offline validation run."""

    max_samples: int = 100_000
    max_sample_size: int = 1_048_576
    max_total_bytes: int = 64 * 1024 * 1024

    def __post_init__(self) -> None:
        for name, value in (
            ("max_samples", self.max_samples),
            ("max_sample_size", self.max_sample_size),
            ("max_total_bytes", self.max_total_bytes),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")


def _json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if isinstance(value, StrEnum):
        return value.value
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_json_value(item) for item in value]
    return repr(value)


@dataclass(frozen=True, slots=True)
class ValidationFailure:
    kind: ValidationFailureKind
    message: str
    severity: RuleSeverity = RuleSeverity.ERROR
    field_name: str | None = None
    rule_kind: str | None = None
    expected: Any = None
    observed: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "kind", ValidationFailureKind(self.kind))
        object.__setattr__(self, "severity", RuleSeverity(self.severity))
        if not self.message.strip():
            raise ValueError("validation failure message must not be empty")

    @property
    def is_error(self) -> bool:
        return self.severity is RuleSeverity.ERROR

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "message": self.message,
            "severity": self.severity.value,
            "field_name": self.field_name,
            "rule_kind": self.rule_kind,
            "expected": _json_value(self.expected),
            "observed": _json_value(self.observed),
        }


@dataclass(frozen=True, slots=True)
class ParsedField:
    name: str
    role: FieldRole
    offset: int
    size: int
    raw: bytes
    value: Any

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role.value,
            "offset": self.offset,
            "size": self.size,
            "raw": self.raw.hex(),
            "value": _json_value(self.value),
        }


@dataclass(frozen=True, slots=True)
class SampleValidationResult:
    sample_index: int
    source: str
    message_type: str | None
    success: bool
    consumed_bytes: int
    unconsumed_bytes: int
    parsed_fields: tuple[ParsedField, ...] = ()
    failures: tuple[ValidationFailure, ...] = ()

    @property
    def failure_kinds(self) -> tuple[ValidationFailureKind, ...]:
        return tuple(dict.fromkeys(failure.kind for failure in self.failures))

    def to_dict(self) -> dict[str, Any]:
        return {
            "sample_index": self.sample_index,
            "source": self.source,
            "message_type": self.message_type,
            "success": self.success,
            "consumed_bytes": self.consumed_bytes,
            "unconsumed_bytes": self.unconsumed_bytes,
            "parsed_fields": [field.to_dict() for field in self.parsed_fields],
            "failures": [failure.to_dict() for failure in self.failures],
        }


@dataclass(frozen=True, slots=True)
class ValidationReport:
    schema_version: str
    protocol_name: str
    total_samples: int
    successful_samples: int
    total_bytes: int
    consumed_bytes: int
    unconsumed_bytes: int
    parse_success_rate: float
    length_failures: int
    magic_failures: int
    checksum_failures: int
    field_coverage: Mapping[str, float]
    outliers: tuple[int, ...]
    sample_results: tuple[SampleValidationResult, ...]
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "field_coverage", dict(self.field_coverage))

    @property
    def failed_samples(self) -> int:
        return self.total_samples - self.successful_samples

    @property
    def success_rate(self) -> float:
        """Compatibility alias for :attr:`parse_success_rate`."""

        return self.parse_success_rate

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "protocol_name": self.protocol_name,
            "total_samples": self.total_samples,
            "successful_samples": self.successful_samples,
            "failed_samples": self.failed_samples,
            "total_bytes": self.total_bytes,
            "consumed_bytes": self.consumed_bytes,
            "unconsumed_bytes": self.unconsumed_bytes,
            "parse_success_rate": self.parse_success_rate,
            "length_failures": self.length_failures,
            "magic_failures": self.magic_failures,
            "checksum_failures": self.checksum_failures,
            "field_coverage": dict(sorted(self.field_coverage.items())),
            "outliers": list(self.outliers),
            "sample_results": [result.to_dict() for result in self.sample_results],
            "warnings": list(self.warnings),
        }


@dataclass(slots=True)
class _ParseState:
    sample: Sample
    message_type: MessageTypeSpec
    values: dict[str, Any]
    parsed_fields: list[ParsedField] = dataclass_field(default_factory=list)
    failures: list[ValidationFailure] = dataclass_field(default_factory=list)
    occupied: bytearray = dataclass_field(init=False)

    def __post_init__(self) -> None:
        self.occupied = bytearray(len(self.sample.raw))


_ALGORITHM_BY_NAME: Final = {algorithm.name: algorithm for algorithm in ALGORITHMS}
_NUMERIC_ROLES: Final = {
    FieldRole.MESSAGE_TYPE,
    FieldRole.ENUM,
    FieldRole.FLAGS,
    FieldRole.LENGTH,
    FieldRole.COUNTER,
    FieldRole.INTEGER,
    FieldRole.TIMESTAMP,
    FieldRole.CHECKSUM,
}
_INTEGER_DATA_TYPES: Final = {
    "u1",
    "u2",
    "u4",
    "u8",
    "s1",
    "s2",
    "s4",
    "s8",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "int8",
    "int16",
    "int32",
    "int64",
}
_RAW_DATA_TYPES: Final = {"bytes", "raw", "bytearray"}


def _normalized_checksum_algorithm(value: str) -> str:
    return value.strip().lower().replace("-", "_")


def _normalize_samples(
    samples: Iterable[Sample | bytes | bytearray | memoryview], limits: ValidationLimits
) -> tuple[Sample, ...]:
    output: list[Sample] = []
    total_bytes = 0
    for position, item in enumerate(samples):
        if position >= limits.max_samples:
            raise ResourceLimitError(
                f"validation input exceeds max_samples={limits.max_samples}",
                hint="raise the limit only for trusted local input",
            )
        if isinstance(item, Sample):
            sample = item
        elif isinstance(item, (bytes, bytearray, memoryview)):
            raw = bytes(item)
            if not raw:
                raise ValueError(f"sample {position} is empty")
            sample = Sample(raw, "<memory>", position)
        else:
            raise TypeError(f"sample {position} must be Sample or bytes-like")
        if len(sample.raw) > limits.max_sample_size:
            raise ResourceLimitError(
                f"sample {sample.index} has {len(sample.raw)} bytes, above "
                f"max_sample_size={limits.max_sample_size}",
                source=sample.source,
            )
        total_bytes += len(sample.raw)
        if total_bytes > limits.max_total_bytes:
            raise ResourceLimitError(
                f"validation input exceeds max_total_bytes={limits.max_total_bytes}",
                hint="raise the limit only for trusted local input",
            )
        output.append(sample)
    return tuple(output)


def _matches(message: bytes, message_type: MessageTypeSpec) -> bool:
    for rule in message_type.match_rules:
        end = rule.offset + len(rule.value)
        if end > len(message):
            return False
        observed = message[rule.offset : end]
        if rule.mask is None:
            if observed != rule.value:
                return False
        elif any(
            (observed_byte & mask_byte) != (expected_byte & mask_byte)
            for observed_byte, expected_byte, mask_byte in zip(
                observed, rule.value, rule.mask, strict=True
            )
        ):
            return False
    return True


def _specificity(message_type: MessageTypeSpec) -> int:
    return sum(
        sum(mask_byte.bit_count() for mask_byte in rule.mask)
        if rule.mask is not None
        else len(rule.value) * 8
        for rule in message_type.match_rules
    )


def _select_message_type(
    spec: ProtocolSpec, message: bytes
) -> tuple[MessageTypeSpec | None, ValidationFailure | None]:
    candidates = [item for item in spec.message_types if _matches(message, item)]
    if not candidates:
        return None, ValidationFailure(
            ValidationFailureKind.MAGIC,
            "sample does not satisfy any message type match rules",
        )
    maximum_specificity = max(_specificity(item) for item in candidates)
    candidates = [item for item in candidates if _specificity(item) == maximum_specificity]
    if len(candidates) > 1:
        names = ", ".join(sorted(item.name for item in candidates))
        return None, ValidationFailure(
            ValidationFailureKind.MESSAGE_TYPE,
            f"sample ambiguously matches message types: {names}",
        )
    return candidates[0], None


def _effective_byte_order(
    field: FieldSpec, protocol_order: ByteOrder
) -> Literal["little", "big"] | None:
    order = field.byte_order
    if order is None or order is ByteOrder.UNKNOWN:
        order = protocol_order
    if order is ByteOrder.UNKNOWN:
        return None
    return "little" if order is ByteOrder.LITTLE else "big"


def _decode_field(field: FieldSpec, raw: bytes, protocol_order: ByteOrder) -> Any:
    data_type = field.data_type.lower().replace("-", "_")
    normalized_type = data_type.replace("_", "")
    if data_type in {"ascii", "string", "utf8", "utf_8"} or field.role is FieldRole.STRING:
        encoding = "ascii" if data_type == "ascii" else "utf-8"
        return raw.rstrip(b"\x00").decode(encoding, errors="strict")
    numeric = (
        (normalized_type not in _RAW_DATA_TYPES and field.role in _NUMERIC_ROLES)
        or normalized_type in _INTEGER_DATA_TYPES
        or isinstance(field.constant, int)
    )
    if numeric:
        signed = (
            field.signed if field.signed is not None else normalized_type.startswith(("int", "s"))
        )
        order = _effective_byte_order(field, protocol_order)
        if order is None and len(raw) > 1:
            raise ValueError("multi-byte numeric field has unknown byte order")
        return int.from_bytes(raw, order or "big", signed=signed)
    return raw


def _failure(
    kind: ValidationFailureKind,
    message: str,
    *,
    field_name: str | None = None,
    rule: ValidationRule | None = None,
    expected: Any = None,
    observed: Any = None,
) -> ValidationFailure:
    return ValidationFailure(
        kind,
        message,
        severity=rule.severity if rule is not None else RuleSeverity.ERROR,
        field_name=field_name,
        rule_kind=rule.kind if rule is not None else None,
        expected=expected,
        observed=observed,
    )


def _append_length_checks(spec: ProtocolSpec, state: _ParseState) -> None:
    message = state.sample.raw
    framing = spec.framing
    expected_fixed = state.message_type.fixed_size
    if expected_fixed is None and framing.kind is FramingKind.FIXED_LENGTH:
        expected_fixed = framing.fixed_size
    if expected_fixed is not None and len(message) != expected_fixed:
        state.failures.append(
            _failure(
                ValidationFailureKind.LENGTH,
                f"message has {len(message)} bytes; expected {expected_fixed}",
                expected=expected_fixed,
                observed=len(message),
            )
        )
    if framing.minimum_size is not None and len(message) < framing.minimum_size:
        state.failures.append(
            _failure(
                ValidationFailureKind.LENGTH,
                f"message is shorter than minimum_size={framing.minimum_size}",
                expected=f">={framing.minimum_size}",
                observed=len(message),
            )
        )
    if framing.maximum_size is not None and len(message) > framing.maximum_size:
        state.failures.append(
            _failure(
                ValidationFailureKind.LENGTH,
                f"message is longer than maximum_size={framing.maximum_size}",
                expected=f"<={framing.maximum_size}",
                observed=len(message),
            )
        )
    if framing.length_field_offset is None or framing.length_field_size is None:
        return
    start = framing.length_field_offset
    end = start + framing.length_field_size
    if end > len(message):
        state.failures.append(
            _failure(
                ValidationFailureKind.LENGTH,
                "message is truncated inside the framing length field",
            )
        )
        return
    order: Literal["little", "big"] = "little" if framing.byte_order is ByteOrder.LITTLE else "big"
    decoded = int.from_bytes(message[start:end], order, signed=False)
    expected = decoded + framing.length_adjustment
    if expected != len(message):
        state.failures.append(
            _failure(
                ValidationFailureKind.LENGTH,
                f"framing length field predicts {expected} bytes, observed {len(message)}",
                expected=expected,
                observed=len(message),
            )
        )


def _constant_matches(field: FieldSpec, parsed: ParsedField) -> bool:
    if field.constant is None:
        return True
    if isinstance(field.constant, bytes):
        return parsed.raw == field.constant
    if isinstance(field.constant, (list, tuple)) and all(
        isinstance(item, int) and not isinstance(item, bool) and 0 <= item <= 255
        for item in field.constant
    ):
        return parsed.raw == bytes(field.constant)
    return bool(parsed.value == field.constant)


def _apply_rules(
    state: _ParseState,
    rules: tuple[ValidationRule, ...],
    *,
    field_name: str | None = None,
    value: Any = None,
) -> None:
    environment = dict(state.values)
    environment.update(
        {
            "message": state.sample.raw,
            "message_length": len(state.sample.raw),
        }
    )
    if field_name is not None:
        environment["value"] = value
    for rule in rules:
        try:
            passed = _evaluate_rule(rule.expression, environment)
        except _ExpressionError as exc:
            state.failures.append(
                _failure(
                    ValidationFailureKind.RULE,
                    f"cannot evaluate validation rule {rule.kind!r}: {exc}",
                    field_name=field_name,
                    rule=rule,
                )
            )
            continue
        if not passed:
            state.failures.append(
                _failure(
                    ValidationFailureKind.RULE,
                    rule.description,
                    field_name=field_name,
                    rule=rule,
                    expected=True,
                    observed=False,
                )
            )


def _refresh_checksum_start(state: _ParseState) -> None:
    if "checksum_start" in state.values:
        return
    for field_spec in state.message_type.fields:
        if field_spec.role is not FieldRole.CHECKSUM:
            continue
        try:
            offset = _evaluate_position(field_spec.offset, state.values)
        except _ExpressionError:
            continue
        if offset >= 0:
            state.values["checksum_start"] = offset
            return


def _parse_fields(spec: ProtocolSpec, state: _ParseState) -> None:
    message = state.sample.raw
    state.values.update({"message_length": len(message)})
    static_checksum_offsets = [
        field.offset
        for field in state.message_type.fields
        if field.role is FieldRole.CHECKSUM and isinstance(field.offset, int)
    ]
    if static_checksum_offsets:
        state.values["checksum_start"] = min(static_checksum_offsets)
    for field_spec in state.message_type.fields:
        _refresh_checksum_start(state)
        try:
            offset = _evaluate_position(field_spec.offset, state.values)
            size = _evaluate_position(field_spec.size, state.values)
        except _ExpressionError as exc:
            state.failures.append(
                _failure(
                    ValidationFailureKind.FIELD,
                    f"cannot resolve field position: {exc}",
                    field_name=field_spec.name,
                )
            )
            continue
        if offset < 0 or size <= 0:
            state.failures.append(
                _failure(
                    ValidationFailureKind.FIELD,
                    f"resolved field range [{offset}:{offset + size}] is invalid",
                    field_name=field_spec.name,
                )
            )
            continue
        end = offset + size
        if end > len(message):
            state.failures.append(
                _failure(
                    ValidationFailureKind.LENGTH,
                    f"field {field_spec.name!r} extends beyond the message",
                    field_name=field_spec.name,
                    expected=f"at least {end} bytes",
                    observed=len(message),
                )
            )
            continue
        if any(state.occupied[offset:end]):
            state.failures.append(
                _failure(
                    ValidationFailureKind.FIELD,
                    f"field {field_spec.name!r} overlaps an earlier field",
                    field_name=field_spec.name,
                )
            )
            continue
        raw = message[offset:end]
        try:
            value = _decode_field(field_spec, raw, spec.byte_order)
        except (UnicodeDecodeError, ValueError) as exc:
            state.failures.append(
                _failure(
                    ValidationFailureKind.FIELD,
                    f"cannot decode field {field_spec.name!r}: {exc}",
                    field_name=field_spec.name,
                )
            )
            continue
        state.occupied[offset:end] = b"\x01" * size
        parsed = ParsedField(field_spec.name, field_spec.role, offset, size, raw, value)
        state.parsed_fields.append(parsed)
        state.values[field_spec.name] = value
        if field_spec.role is FieldRole.CHECKSUM:
            state.values["checksum_start"] = offset
        if not _constant_matches(field_spec, parsed):
            kind = (
                ValidationFailureKind.MAGIC
                if field_spec.role in {FieldRole.MAGIC, FieldRole.CONSTANT}
                else ValidationFailureKind.RULE
            )
            state.failures.append(
                _failure(
                    kind,
                    f"field {field_spec.name!r} does not match its constant",
                    field_name=field_spec.name,
                    expected=field_spec.constant,
                    observed=value,
                )
            )


def _calculate_checksum(definition: ChecksumDefinition, data: bytes) -> int:
    parameters = definition.parameters
    algorithm_name = _normalized_checksum_algorithm(definition.algorithm)
    initial = parameters.get("initial", 0)
    if not isinstance(initial, int) or isinstance(initial, bool):
        raise ValueError("initial must be an integer")
    if algorithm_name == "sum8":
        return (initial + sum8(data)) & 0xFF
    if algorithm_name == "xor8":
        return initial ^ xor8(data)
    if algorithm_name == "twos_complement_sum8":
        return (initial + twos_complement_sum8(data)) & 0xFF
    if algorithm_name == "fletcher16":
        return fletcher16(data)
    algorithm = _ALGORITHM_BY_NAME[algorithm_name]
    polynomial = parameters.get("polynomial", parameters.get("poly", algorithm.polynomial))
    init = parameters.get("init", algorithm.init)
    xorout = parameters.get("xorout", algorithm.xorout)
    reflect_input = parameters.get(
        "reflect_input", parameters.get("refin", algorithm.reflect_input)
    )
    if not all(
        isinstance(value, int) and not isinstance(value, bool)
        for value in (polynomial, init, xorout)
    ):
        raise ValueError("CRC polynomial, init, and xorout must be integers")
    if not isinstance(reflect_input, bool):
        raise ValueError("CRC reflect_input must be boolean")
    assert isinstance(polynomial, int)
    assert isinstance(init, int)
    assert isinstance(xorout, int)
    return crc(
        data,
        width=algorithm.width * 8,
        polynomial=polynomial,
        init=init,
        xorout=xorout,
        reflect_input=reflect_input,
    )


def _validate_checksums(spec: ProtocolSpec, state: _ParseState) -> None:
    parsed_by_name = {field.name: field for field in state.parsed_fields}
    declared_by_name = {field.name: field for field in state.message_type.fields}
    for definition in spec.checksum_definitions:
        checksum_field = parsed_by_name.get(definition.field_name)
        declared_field = declared_by_name.get(definition.field_name)
        if (
            checksum_field is None
            or declared_field is None
            or declared_field.checksum_ref != definition.name
        ):
            continue
        environment = dict(state.values)
        environment.update(
            {
                "message_length": len(state.sample.raw),
                "checksum_start": checksum_field.offset,
            }
        )
        try:
            start, end = _evaluate_covered_range(definition.covered_range, environment)
            if not 0 <= start <= end <= len(state.sample.raw):
                raise _ExpressionError(
                    f"resolved checksum range [{start}:{end}] is outside the message"
                )
            checksum_end = checksum_field.offset + checksum_field.size
            if start < checksum_end and end > checksum_field.offset:
                raise _ExpressionError("checksum covered_range includes the checksum field itself")
            expected = _calculate_checksum(definition, state.sample.raw[start:end])
        except (KeyError, ValueError, _ExpressionError) as exc:
            state.failures.append(
                _failure(
                    ValidationFailureKind.CHECKSUM,
                    f"cannot validate checksum {definition.name!r}: {exc}",
                    field_name=checksum_field.name,
                )
            )
            continue
        order: Literal["little", "big"] = (
            "little" if definition.stored_endian is ByteOrder.LITTLE else "big"
        )
        if definition.stored_endian is ByteOrder.UNKNOWN and checksum_field.size > 1:
            state.failures.append(
                _failure(
                    ValidationFailureKind.CHECKSUM,
                    f"checksum {definition.name!r} has unknown stored byte order",
                    field_name=checksum_field.name,
                )
            )
            continue
        observed = int.from_bytes(checksum_field.raw, order, signed=False)
        if expected != observed:
            state.failures.append(
                _failure(
                    ValidationFailureKind.CHECKSUM,
                    f"checksum {definition.name!r} does not match",
                    field_name=checksum_field.name,
                    expected=expected,
                    observed=observed,
                )
            )


def _finish_sample(spec: ProtocolSpec, state: _ParseState) -> SampleValidationResult:
    if state.message_type.size_expression is not None:
        try:
            expected_size = _evaluate_position(state.message_type.size_expression, state.values)
        except _ExpressionError as exc:
            state.failures.append(
                _failure(
                    ValidationFailureKind.LENGTH,
                    f"cannot evaluate message size expression: {exc}",
                )
            )
        else:
            if expected_size != len(state.sample.raw):
                state.failures.append(
                    _failure(
                        ValidationFailureKind.LENGTH,
                        f"message size expression predicts {expected_size} bytes, observed "
                        f"{len(state.sample.raw)}",
                        expected=expected_size,
                        observed=len(state.sample.raw),
                    )
                )
    parsed_by_name = {field.name: field for field in state.parsed_fields}
    for field_spec in state.message_type.fields:
        parsed = parsed_by_name.get(field_spec.name)
        if parsed is not None:
            _apply_rules(
                state,
                field_spec.validation_rules,
                field_name=field_spec.name,
                value=parsed.value,
            )
    _validate_checksums(spec, state)
    _apply_rules(state, spec.validation_rules)
    unconsumed = state.occupied.count(0)
    if unconsumed:
        state.failures.append(
            _failure(
                ValidationFailureKind.FIELD,
                f"{unconsumed} message byte(s) are not covered by any field",
                expected=0,
                observed=unconsumed,
            )
        )
    failures = tuple(state.failures)
    return SampleValidationResult(
        sample_index=state.sample.index,
        source=state.sample.source,
        message_type=state.message_type.name,
        success=not any(failure.is_error for failure in failures),
        consumed_bytes=len(state.sample.raw) - unconsumed,
        unconsumed_bytes=unconsumed,
        parsed_fields=tuple(state.parsed_fields),
        failures=failures,
    )


def _unmatched_result(sample: Sample, failure: ValidationFailure) -> SampleValidationResult:
    return SampleValidationResult(
        sample_index=sample.index,
        source=sample.source,
        message_type=None,
        success=False,
        consumed_bytes=0,
        unconsumed_bytes=len(sample.raw),
        failures=(failure,),
    )


def _has_failure(result: SampleValidationResult, kind: ValidationFailureKind) -> bool:
    return any(failure.kind is kind and failure.is_error for failure in result.failures)


def validate_samples(
    spec: ProtocolSpec,
    samples: Iterable[Sample | bytes | bytearray | memoryview],
    *,
    limits: ValidationLimits | None = None,
) -> ValidationReport:
    """Re-parse ``samples`` and return deterministic, per-sample diagnostics."""

    assert_valid_protocol_spec(spec)
    normalized = _normalize_samples(samples, limits or ValidationLimits())
    results: list[SampleValidationResult] = []
    applicable: dict[str, int] = {
        f"{message.name}.{field.name}": 0
        for message in spec.message_types
        for field in message.fields
    }
    covered: dict[str, int] = dict.fromkeys(applicable, 0)
    for sample in normalized:
        message_type, selection_failure = _select_message_type(spec, sample.raw)
        if message_type is None:
            assert selection_failure is not None
            results.append(_unmatched_result(sample, selection_failure))
            continue
        for field in message_type.fields:
            applicable[f"{message_type.name}.{field.name}"] += 1
        state = _ParseState(sample, message_type, {})
        _append_length_checks(spec, state)
        if spec.framing.sync_word is not None and not sample.raw.startswith(spec.framing.sync_word):
            state.failures.append(
                _failure(
                    ValidationFailureKind.MAGIC,
                    "sample does not start with the framing sync word",
                    expected=spec.framing.sync_word,
                    observed=sample.raw[: len(spec.framing.sync_word)],
                )
            )
        _parse_fields(spec, state)
        result = _finish_sample(spec, state)
        for parsed_field in result.parsed_fields:
            covered[f"{message_type.name}.{parsed_field.name}"] += 1
        results.append(result)

    total_samples = len(normalized)
    successful = sum(result.success for result in results)
    field_coverage = {
        name: round(covered[name] / count, 6) if count else 0.0
        for name, count in applicable.items()
    }
    total_bytes = sum(len(sample.raw) for sample in normalized)
    consumed_bytes = sum(result.consumed_bytes for result in results)
    unconsumed_bytes = sum(result.unconsumed_bytes for result in results)
    return ValidationReport(
        schema_version=spec.schema_version,
        protocol_name=spec.protocol_name,
        total_samples=total_samples,
        successful_samples=successful,
        total_bytes=total_bytes,
        consumed_bytes=consumed_bytes,
        unconsumed_bytes=unconsumed_bytes,
        parse_success_rate=round(successful / total_samples, 6) if total_samples else 0.0,
        length_failures=sum(
            _has_failure(result, ValidationFailureKind.LENGTH) for result in results
        ),
        magic_failures=sum(_has_failure(result, ValidationFailureKind.MAGIC) for result in results),
        checksum_failures=sum(
            _has_failure(result, ValidationFailureKind.CHECKSUM) for result in results
        ),
        field_coverage=field_coverage,
        outliers=tuple(result.sample_index for result in results if not result.success),
        sample_results=tuple(results),
    )


def validate_protocol_samples(
    spec: ProtocolSpec,
    samples: Iterable[Sample | bytes | bytearray | memoryview],
    *,
    limits: ValidationLimits | None = None,
) -> ValidationReport:
    """Descriptive alias for :func:`validate_samples`."""

    return validate_samples(spec, samples, limits=limits)


validate = validate_samples

__all__ = [
    "ParsedField",
    "SampleValidationResult",
    "ValidationFailure",
    "ValidationFailureKind",
    "ValidationLimits",
    "ValidationReport",
    "validate",
    "validate_protocol_samples",
    "validate_samples",
]
