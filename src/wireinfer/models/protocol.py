"""Versioned, JSON-friendly protocol specification models.

These dataclasses are intentionally dependency-free.  They provide a stable M1
contract while the stricter JSON-Schema validation and compatibility policy live
in the ``wireinfer.spec`` package.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum, StrEnum
from typing import Any

CURRENT_SCHEMA_VERSION = "1.0"


class ByteOrder(StrEnum):
    BIG = "big"
    LITTLE = "little"
    UNKNOWN = "unknown"


class FieldRole(StrEnum):
    CONSTANT = "constant"
    MAGIC = "magic"
    MESSAGE_TYPE = "message_type"
    ENUM = "enum"
    FLAGS = "flags"
    LENGTH = "length"
    COUNTER = "counter"
    INTEGER = "integer"
    TIMESTAMP = "timestamp"
    STRING = "string"
    PADDING = "padding"
    PAYLOAD = "payload"
    CHECKSUM = "checksum"
    UNKNOWN = "unknown"


class FramingKind(StrEnum):
    FIXED_LENGTH = "fixed_length"
    SYNC_WORD = "sync_word"
    LENGTH_PREFIXED = "length_prefixed"
    DATAGRAM = "datagram"
    STREAM = "stream"
    UNKNOWN = "unknown"


class RuleSeverity(StrEnum):
    ERROR = "error"
    WARNING = "warning"


def _non_empty(value: str, name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _unit_interval(value: float, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    converted = float(value)
    if not math.isfinite(converted) or not 0.0 <= converted <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return converted


def _string_tuple(values: Sequence[str], name: str) -> tuple[str, ...]:
    result = tuple(values)
    if any(not isinstance(value, str) or not value.strip() for value in result):
        raise ValueError(f"{name} entries must be non-empty strings")
    return result


def _encode_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"$bytes": value.hex()}
    if isinstance(value, Enum):
        return value.value
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("ProtocolSpec values cannot contain NaN or infinity")
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise TypeError("ProtocolSpec mapping keys must be strings")
        return {key: _encode_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_encode_value(item) for item in value]
    raise TypeError(f"ProtocolSpec contains unsupported value type {type(value).__name__}")


def _decode_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        if set(value) == {"$bytes"} and isinstance(value["$bytes"], str):
            try:
                return bytes.fromhex(value["$bytes"])
            except ValueError as exc:
                raise ValueError("invalid hexadecimal $bytes value") from exc
        return {str(key): _decode_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_decode_value(item) for item in value]
    return value


@dataclass(frozen=True, slots=True)
class ValidationRule:
    kind: str
    expression: str
    description: str
    severity: RuleSeverity = RuleSeverity.ERROR

    def __post_init__(self) -> None:
        _non_empty(self.kind, "validation rule kind")
        _non_empty(self.expression, "validation rule expression")
        _non_empty(self.description, "validation rule description")
        try:
            object.__setattr__(self, "severity", RuleSeverity(self.severity))
        except ValueError as exc:
            raise ValueError(f"unknown validation severity: {self.severity!r}") from exc

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "expression": self.expression,
            "description": self.description,
            "severity": self.severity.value,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ValidationRule:
        return cls(
            kind=value["kind"],
            expression=value["expression"],
            description=value["description"],
            severity=value.get("severity", RuleSeverity.ERROR.value),
        )


@dataclass(frozen=True, slots=True)
class MatchRule:
    """Match fixed bytes at a zero-based message offset."""

    offset: int
    value: bytes
    mask: bytes | None = None
    description: str = "fixed byte match"

    def __post_init__(self) -> None:
        if isinstance(self.offset, bool) or not isinstance(self.offset, int) or self.offset < 0:
            raise ValueError("match offset must be a non-negative integer")
        if not isinstance(self.value, bytes) or not self.value:
            raise ValueError("match value must be non-empty bytes")
        if self.mask is not None and (
            not isinstance(self.mask, bytes) or len(self.mask) != len(self.value)
        ):
            raise ValueError("match mask must be bytes with the same length as value")
        _non_empty(self.description, "match rule description")

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "value": self.value.hex(),
            "mask": self.mask.hex() if self.mask is not None else None,
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> MatchRule:
        try:
            encoded_mask = value.get("mask")
            return cls(
                offset=value["offset"],
                value=bytes.fromhex(value["value"]),
                mask=bytes.fromhex(encoded_mask) if encoded_mask is not None else None,
                description=value.get("description", "fixed byte match"),
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid match rule byte encoding: {exc}") from exc


@dataclass(frozen=True, slots=True)
class FramingSpec:
    kind: FramingKind = FramingKind.UNKNOWN
    transport: str | None = None
    fixed_size: int | None = None
    sync_word: bytes | None = None
    length_field_offset: int | None = None
    length_field_size: int | None = None
    byte_order: ByteOrder = ByteOrder.UNKNOWN
    length_adjustment: int = 0
    length_semantics: str | None = None
    minimum_size: int | None = None
    maximum_size: int | None = None
    confidence: float = 0.0
    evidence_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            object.__setattr__(self, "kind", FramingKind(self.kind))
            object.__setattr__(self, "byte_order", ByteOrder(self.byte_order))
        except ValueError as exc:
            raise ValueError(f"invalid framing enum value: {exc}") from exc
        if self.transport is not None:
            _non_empty(self.transport, "framing transport")
        for name, value, allow_zero in (
            ("fixed_size", self.fixed_size, False),
            ("length_field_offset", self.length_field_offset, True),
            ("minimum_size", self.minimum_size, False),
            ("maximum_size", self.maximum_size, False),
        ):
            if value is not None and (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < (0 if allow_zero else 1)
            ):
                raise ValueError(f"{name} has an invalid value")
        if self.length_field_size is not None and self.length_field_size not in {1, 2, 4}:
            raise ValueError("length_field_size must be 1, 2, or 4")
        if self.sync_word is not None and (
            not isinstance(self.sync_word, bytes) or not self.sync_word
        ):
            raise ValueError("sync_word must be non-empty bytes")
        if self.kind is FramingKind.FIXED_LENGTH and self.fixed_size is None:
            raise ValueError("fixed_length framing requires fixed_size")
        if self.kind is FramingKind.LENGTH_PREFIXED:
            if self.length_field_offset is None or self.length_field_size is None:
                raise ValueError("length_prefixed framing requires a length field offset and size")
            if self.byte_order is ByteOrder.UNKNOWN and self.length_field_size > 1:
                raise ValueError("multi-byte length fields require a known byte order")
        if (
            self.minimum_size is not None
            and self.maximum_size is not None
            and self.minimum_size > self.maximum_size
        ):
            raise ValueError("minimum_size cannot exceed maximum_size")
        object.__setattr__(
            self, "confidence", _unit_interval(self.confidence, "framing confidence")
        )
        object.__setattr__(
            self, "evidence_refs", _string_tuple(self.evidence_refs, "evidence_refs")
        )
        if self.length_semantics is not None:
            _non_empty(self.length_semantics, "length semantics")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "transport": self.transport,
            "fixed_size": self.fixed_size,
            "sync_word": self.sync_word.hex() if self.sync_word is not None else None,
            "length_field_offset": self.length_field_offset,
            "length_field_size": self.length_field_size,
            "byte_order": self.byte_order.value,
            "length_adjustment": self.length_adjustment,
            "length_semantics": self.length_semantics,
            "minimum_size": self.minimum_size,
            "maximum_size": self.maximum_size,
            "confidence": self.confidence,
            "evidence_refs": list(self.evidence_refs),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> FramingSpec:
        encoded_sync = value.get("sync_word")
        try:
            sync_word = bytes.fromhex(encoded_sync) if encoded_sync is not None else None
        except (TypeError, ValueError) as exc:
            raise ValueError(f"invalid framing sync_word: {exc}") from exc
        return cls(
            kind=value.get("kind", FramingKind.UNKNOWN.value),
            transport=value.get("transport"),
            fixed_size=value.get("fixed_size"),
            sync_word=sync_word,
            length_field_offset=value.get("length_field_offset"),
            length_field_size=value.get("length_field_size"),
            byte_order=value.get("byte_order", ByteOrder.UNKNOWN.value),
            length_adjustment=value.get("length_adjustment", 0),
            length_semantics=value.get("length_semantics"),
            minimum_size=value.get("minimum_size"),
            maximum_size=value.get("maximum_size"),
            confidence=value.get("confidence", 0.0),
            evidence_refs=tuple(value.get("evidence_refs", ())),
        )


@dataclass(frozen=True, slots=True)
class ChecksumDefinition:
    name: str
    algorithm: str
    field_name: str
    covered_range: str
    stored_endian: ByteOrder = ByteOrder.BIG
    parameters: Mapping[str, Any] = field(default_factory=dict)
    matched_samples: int = 0
    failed_samples: int = 0
    confidence: float = 0.0

    def __post_init__(self) -> None:
        for text, label in (
            (self.name, "checksum name"),
            (self.algorithm, "checksum algorithm"),
            (self.field_name, "checksum field_name"),
            (self.covered_range, "checksum covered_range"),
        ):
            _non_empty(text, label)
        try:
            object.__setattr__(self, "stored_endian", ByteOrder(self.stored_endian))
        except ValueError as exc:
            raise ValueError(f"invalid checksum byte order: {self.stored_endian!r}") from exc
        if not isinstance(self.parameters, Mapping):
            raise TypeError("checksum parameters must be a mapping")
        object.__setattr__(self, "parameters", dict(self.parameters))
        for counter_name, counter_value in (
            ("matched_samples", self.matched_samples),
            ("failed_samples", self.failed_samples),
        ):
            if (
                isinstance(counter_value, bool)
                or not isinstance(counter_value, int)
                or counter_value < 0
            ):
                raise ValueError(f"{counter_name} must be a non-negative integer")
        object.__setattr__(
            self, "confidence", _unit_interval(self.confidence, "checksum confidence")
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "algorithm": self.algorithm,
            "field_name": self.field_name,
            "covered_range": self.covered_range,
            "stored_endian": self.stored_endian.value,
            "parameters": _encode_value(self.parameters),
            "matched_samples": self.matched_samples,
            "failed_samples": self.failed_samples,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ChecksumDefinition:
        return cls(
            name=value["name"],
            algorithm=value["algorithm"],
            field_name=value["field_name"],
            covered_range=value["covered_range"],
            stored_endian=value.get("stored_endian", ByteOrder.BIG.value),
            parameters=_decode_value(value.get("parameters", {})),
            matched_samples=value.get("matched_samples", 0),
            failed_samples=value.get("failed_samples", 0),
            confidence=value.get("confidence", 0.0),
        )


OffsetOrExpression = int | str
SizeOrExpression = int | str


@dataclass(frozen=True, slots=True)
class FieldSpec:
    name: str
    role: FieldRole
    offset: OffsetOrExpression
    size: SizeOrExpression
    data_type: str = "bytes"
    byte_order: ByteOrder | None = None
    signed: bool | None = None
    constant: Any = None
    enum_values: Mapping[str, str] = field(default_factory=dict)
    validation_rules: tuple[ValidationRule, ...] = ()
    checksum_ref: str | None = None
    confidence: float = 0.0
    evidence_refs: tuple[str, ...] = ()
    alternatives: tuple[str, ...] = ()
    description: str | None = None

    def __post_init__(self) -> None:
        _non_empty(self.name, "field name")
        _non_empty(self.data_type, "field data_type")
        try:
            object.__setattr__(self, "role", FieldRole(self.role))
            if self.byte_order is not None:
                object.__setattr__(self, "byte_order", ByteOrder(self.byte_order))
        except ValueError as exc:
            raise ValueError(f"invalid field enum value: {exc}") from exc
        self._validate_position(self.offset, "offset", allow_zero=True)
        self._validate_position(self.size, "size", allow_zero=False)
        if self.signed is not None and not isinstance(self.signed, bool):
            raise TypeError("field signed must be bool or None")
        if not isinstance(self.enum_values, Mapping):
            raise TypeError("enum_values must be a mapping")
        enum_values = dict(self.enum_values)
        if any(
            not isinstance(key, str) or not isinstance(value, str)
            for key, value in enum_values.items()
        ):
            raise TypeError("enum_values keys and labels must be strings")
        object.__setattr__(self, "enum_values", enum_values)
        rules = tuple(self.validation_rules)
        if any(not isinstance(rule, ValidationRule) for rule in rules):
            raise TypeError("validation_rules entries must be ValidationRule objects")
        object.__setattr__(self, "validation_rules", rules)
        if self.checksum_ref is not None:
            _non_empty(self.checksum_ref, "checksum_ref")
        object.__setattr__(self, "confidence", _unit_interval(self.confidence, "field confidence"))
        object.__setattr__(
            self, "evidence_refs", _string_tuple(self.evidence_refs, "evidence_refs")
        )
        object.__setattr__(self, "alternatives", _string_tuple(self.alternatives, "alternatives"))
        if self.description is not None:
            _non_empty(self.description, "field description")

    @staticmethod
    def _validate_position(value: OffsetOrExpression, name: str, *, allow_zero: bool) -> None:
        if isinstance(value, bool):
            raise TypeError(f"field {name} must be an integer or expression")
        if isinstance(value, int):
            if value < (0 if allow_zero else 1):
                raise ValueError(f"field {name} has an invalid integer value")
            return
        if isinstance(value, str) and value.strip():
            return
        raise TypeError(f"field {name} must be an integer or non-empty expression")

    @property
    def end_offset(self) -> int | None:
        if isinstance(self.offset, int) and isinstance(self.size, int):
            return self.offset + self.size
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role.value,
            "offset": self.offset,
            "size": self.size,
            "data_type": self.data_type,
            "byte_order": self.byte_order.value if self.byte_order is not None else None,
            "signed": self.signed,
            "constant": _encode_value(self.constant),
            "enum_values": dict(self.enum_values),
            "validation_rules": [rule.to_dict() for rule in self.validation_rules],
            "checksum_ref": self.checksum_ref,
            "confidence": self.confidence,
            "evidence_refs": list(self.evidence_refs),
            "alternatives": list(self.alternatives),
            "description": self.description,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> FieldSpec:
        return cls(
            name=value["name"],
            role=value["role"],
            offset=value["offset"],
            size=value["size"],
            data_type=value.get("data_type", "bytes"),
            byte_order=value.get("byte_order"),
            signed=value.get("signed"),
            constant=_decode_value(value.get("constant")),
            enum_values=value.get("enum_values", {}),
            validation_rules=tuple(
                ValidationRule.from_dict(rule) for rule in value.get("validation_rules", ())
            ),
            checksum_ref=value.get("checksum_ref"),
            confidence=value.get("confidence", 0.0),
            evidence_refs=tuple(value.get("evidence_refs", ())),
            alternatives=tuple(value.get("alternatives", ())),
            description=value.get("description"),
        )


@dataclass(frozen=True, slots=True)
class MessageTypeSpec:
    name: str
    match_rules: tuple[MatchRule, ...]
    fields: tuple[FieldSpec, ...]
    fixed_size: int | None = None
    size_expression: str | None = None
    confidence: float = 0.0
    evidence_refs: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _non_empty(self.name, "message type name")
        rules = tuple(self.match_rules)
        if any(not isinstance(rule, MatchRule) for rule in rules):
            raise TypeError("match_rules entries must be MatchRule objects")
        object.__setattr__(self, "match_rules", rules)
        fields = tuple(self.fields)
        if not fields:
            raise ValueError("a message type requires fields, including explicit unknown regions")
        if any(not isinstance(item, FieldSpec) for item in fields):
            raise TypeError("fields entries must be FieldSpec objects")
        if len({item.name for item in fields}) != len(fields):
            raise ValueError("field names must be unique within a message type")
        object.__setattr__(self, "fields", fields)
        if self.fixed_size is not None and (
            isinstance(self.fixed_size, bool)
            or not isinstance(self.fixed_size, int)
            or self.fixed_size <= 0
        ):
            raise ValueError("message fixed_size must be a positive integer")
        if self.size_expression is not None:
            _non_empty(self.size_expression, "message size_expression")
        if self.fixed_size is not None and self.size_expression is not None:
            raise ValueError("message type cannot have both fixed_size and size_expression")
        object.__setattr__(
            self, "confidence", _unit_interval(self.confidence, "message confidence")
        )
        object.__setattr__(
            self, "evidence_refs", _string_tuple(self.evidence_refs, "evidence_refs")
        )
        object.__setattr__(self, "limitations", _string_tuple(self.limitations, "limitations"))
        self._validate_static_coverage()

    def _validate_static_coverage(self) -> None:
        """Reject gaps/overlaps whenever a fixed layout can be proven locally."""

        if self.fixed_size is None or not all(
            isinstance(item.offset, int) and isinstance(item.size, int) for item in self.fields
        ):
            return
        ordered = sorted(self.fields, key=lambda item: int(item.offset))
        cursor = 0
        for item in ordered:
            assert isinstance(item.offset, int)
            assert isinstance(item.size, int)
            if item.offset != cursor:
                relation = "overlap" if item.offset < cursor else "gap"
                raise ValueError(
                    f"fixed layout has a {relation} before field {item.name!r} at offset "
                    f"{item.offset}; "
                    "represent unexplained bytes with an explicit unknown field"
                )
            cursor += item.size
        if cursor != self.fixed_size:
            raise ValueError(
                f"fixed layout covers {cursor} bytes but fixed_size is {self.fixed_size}; "
                "represent uncovered bytes with an explicit unknown field"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "match_rules": [rule.to_dict() for rule in self.match_rules],
            "fields": [item.to_dict() for item in self.fields],
            "fixed_size": self.fixed_size,
            "size_expression": self.size_expression,
            "confidence": self.confidence,
            "evidence_refs": list(self.evidence_refs),
            "limitations": list(self.limitations),
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> MessageTypeSpec:
        return cls(
            name=value["name"],
            match_rules=tuple(MatchRule.from_dict(rule) for rule in value.get("match_rules", ())),
            fields=tuple(FieldSpec.from_dict(item) for item in value["fields"]),
            fixed_size=value.get("fixed_size"),
            size_expression=value.get("size_expression"),
            confidence=value.get("confidence", 0.0),
            evidence_refs=tuple(value.get("evidence_refs", ())),
            limitations=tuple(value.get("limitations", ())),
        )


@dataclass(frozen=True, slots=True)
class ProtocolSpec:
    protocol_name: str
    framing: FramingSpec
    message_types: tuple[MessageTypeSpec, ...]
    schema_version: str = CURRENT_SCHEMA_VERSION
    byte_order: ByteOrder = ByteOrder.UNKNOWN
    validation_rules: tuple[ValidationRule, ...] = ()
    checksum_definitions: tuple[ChecksumDefinition, ...] = ()
    confidence: float = 0.0
    evidence_references: Mapping[str, str] = field(default_factory=dict)
    generator_compatibility: Mapping[str, bool] = field(
        default_factory=lambda: {"python": False, "kaitai": False, "wireshark": False}
    )
    limitations: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _non_empty(self.protocol_name, "protocol_name")
        _non_empty(self.schema_version, "schema_version")
        if self.schema_version != CURRENT_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported schema_version {self.schema_version!r}; "
                f"this release supports {CURRENT_SCHEMA_VERSION!r}"
            )
        if not isinstance(self.framing, FramingSpec):
            raise TypeError("framing must be a FramingSpec")
        try:
            object.__setattr__(self, "byte_order", ByteOrder(self.byte_order))
        except ValueError as exc:
            raise ValueError(f"invalid protocol byte order: {self.byte_order!r}") from exc
        message_types = tuple(self.message_types)
        if not message_types:
            raise ValueError("ProtocolSpec requires at least one message type")
        if any(not isinstance(item, MessageTypeSpec) for item in message_types):
            raise TypeError("message_types entries must be MessageTypeSpec objects")
        if len({item.name for item in message_types}) != len(message_types):
            raise ValueError("message type names must be unique")
        object.__setattr__(self, "message_types", message_types)
        rules = tuple(self.validation_rules)
        if any(not isinstance(rule, ValidationRule) for rule in rules):
            raise TypeError("validation_rules entries must be ValidationRule objects")
        object.__setattr__(self, "validation_rules", rules)
        checksums = tuple(self.checksum_definitions)
        if any(not isinstance(item, ChecksumDefinition) for item in checksums):
            raise TypeError("checksum_definitions entries must be ChecksumDefinition objects")
        if len({item.name for item in checksums}) != len(checksums):
            raise ValueError("checksum definition names must be unique")
        object.__setattr__(self, "checksum_definitions", checksums)
        object.__setattr__(
            self, "confidence", _unit_interval(self.confidence, "protocol confidence")
        )
        if not isinstance(self.evidence_references, Mapping):
            raise TypeError("evidence_references must be a mapping")
        references = dict(self.evidence_references)
        if any(
            not isinstance(key, str)
            or not key.strip()
            or not isinstance(value, str)
            or not value.strip()
            for key, value in references.items()
        ):
            raise ValueError("evidence reference ids and descriptions must be non-empty strings")
        object.__setattr__(self, "evidence_references", references)
        if not isinstance(self.generator_compatibility, Mapping):
            raise TypeError("generator_compatibility must be a mapping")
        compatibility = dict(self.generator_compatibility)
        if any(
            not isinstance(key, str) or not key.strip() or not isinstance(value, bool)
            for key, value in compatibility.items()
        ):
            raise TypeError("generator compatibility must map non-empty target names to booleans")
        object.__setattr__(self, "generator_compatibility", compatibility)
        object.__setattr__(self, "limitations", _string_tuple(self.limitations, "limitations"))
        if not isinstance(self.metadata, Mapping):
            raise TypeError("metadata must be a mapping")
        object.__setattr__(self, "metadata", dict(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        """Return the stable, JSON-serializable ProtocolSpec representation."""

        return {
            "schema_version": self.schema_version,
            "protocol_name": self.protocol_name,
            "byte_order": self.byte_order.value,
            "framing": self.framing.to_dict(),
            "message_types": [item.to_dict() for item in self.message_types],
            "validation_rules": [rule.to_dict() for rule in self.validation_rules],
            "checksum_definitions": [item.to_dict() for item in self.checksum_definitions],
            "confidence": self.confidence,
            "evidence_references": dict(self.evidence_references),
            "generator_compatibility": dict(self.generator_compatibility),
            "limitations": list(self.limitations),
            "metadata": _encode_value(self.metadata),
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True, ensure_ascii=False) + "\n"

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> ProtocolSpec:
        try:
            return cls(
                schema_version=value["schema_version"],
                protocol_name=value["protocol_name"],
                byte_order=value.get("byte_order", ByteOrder.UNKNOWN.value),
                framing=FramingSpec.from_dict(value["framing"]),
                message_types=tuple(
                    MessageTypeSpec.from_dict(item) for item in value["message_types"]
                ),
                validation_rules=tuple(
                    ValidationRule.from_dict(rule) for rule in value.get("validation_rules", ())
                ),
                checksum_definitions=tuple(
                    ChecksumDefinition.from_dict(item)
                    for item in value.get("checksum_definitions", ())
                ),
                confidence=value.get("confidence", 0.0),
                evidence_references=value.get("evidence_references", {}),
                generator_compatibility=value.get("generator_compatibility", {}),
                limitations=tuple(value.get("limitations", ())),
                metadata=_decode_value(value.get("metadata", {})),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"invalid ProtocolSpec: {exc}") from exc

    @classmethod
    def from_json(cls, document: str | bytes) -> ProtocolSpec:
        try:
            value = json.loads(document)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError(f"invalid ProtocolSpec JSON: {exc}") from exc
        if not isinstance(value, Mapping):
            raise ValueError("invalid ProtocolSpec JSON: top-level value must be an object")
        return cls.from_dict(value)


# Short aliases are convenient for inference modules while serialized names stay
# explicit and stable.
Field = FieldSpec
MessageType = MessageTypeSpec
