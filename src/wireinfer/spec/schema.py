"""JSON Schema for the stable WireInfer ``ProtocolSpec`` document.

The schema is deliberately kept as ordinary Python data so installed wheels do
not need package-data lookup.  Callers receive a deep copy and therefore cannot
mutate the process-wide contract by accident.
"""

from __future__ import annotations

import copy
import json
from typing import Any

from wireinfer.models import CURRENT_SCHEMA_VERSION, ByteOrder, FieldRole, FramingKind

_NULLABLE_STRING: dict[str, Any] = {"type": ["string", "null"]}
_NULLABLE_POSITIVE_INTEGER: dict[str, Any] = {
    "type": ["integer", "null"],
    "minimum": 1,
}
_CONFIDENCE: dict[str, Any] = {"type": "number", "minimum": 0.0, "maximum": 1.0}
_HEX_BYTES: dict[str, Any] = {
    "type": "string",
    "pattern": "^(?:[0-9a-fA-F]{2})+$",
}


PROTOCOL_SPEC_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": f"https://wireinfer.dev/schema/protocol-spec-{CURRENT_SCHEMA_VERSION}.json",
    "title": "WireInfer ProtocolSpec",
    "description": (
        "Versioned, evidence-backed binary protocol specification. Static layouts "
        "must cover every byte; unresolved regions use the unknown field role."
    ),
    "type": "object",
    "additionalProperties": False,
    "required": ["schema_version", "protocol_name", "framing", "message_types"],
    "properties": {
        "schema_version": {"const": CURRENT_SCHEMA_VERSION},
        "protocol_name": {"type": "string", "minLength": 1},
        "byte_order": {"$ref": "#/$defs/byteOrder"},
        "framing": {"$ref": "#/$defs/framing"},
        "message_types": {
            "type": "array",
            "minItems": 1,
            "items": {"$ref": "#/$defs/messageType"},
        },
        "validation_rules": {
            "type": "array",
            "items": {"$ref": "#/$defs/validationRule"},
        },
        "checksum_definitions": {
            "type": "array",
            "items": {"$ref": "#/$defs/checksumDefinition"},
        },
        "confidence": _CONFIDENCE,
        "evidence_references": {
            "type": "object",
            "propertyNames": {"minLength": 1},
            "additionalProperties": {"type": "string", "minLength": 1},
        },
        "generator_compatibility": {
            "type": "object",
            "propertyNames": {"minLength": 1},
            "additionalProperties": {"type": "boolean"},
        },
        "limitations": {"$ref": "#/$defs/stringArray"},
        "metadata": {"$ref": "#/$defs/jsonObject"},
    },
    "$defs": {
        "byteOrder": {"enum": [member.value for member in ByteOrder]},
        "confidence": _CONFIDENCE,
        "hexBytes": _HEX_BYTES,
        "byteMarker": {
            "type": "object",
            "additionalProperties": False,
            "required": ["$bytes"],
            "properties": {
                "$bytes": {
                    "type": "string",
                    "pattern": "^(?:[0-9a-fA-F]{2})*$",
                }
            },
        },
        "stringArray": {
            "type": "array",
            "items": {"type": "string", "minLength": 1},
        },
        "integerOrExpression": {
            "oneOf": [
                {"type": "integer", "minimum": 0},
                {"type": "string", "minLength": 1, "maxLength": 256},
            ]
        },
        "positiveIntegerOrExpression": {
            "oneOf": [
                {"type": "integer", "minimum": 1},
                {"type": "string", "minLength": 1, "maxLength": 256},
            ]
        },
        "jsonValue": {
            "oneOf": [
                {"type": "null"},
                {"type": "boolean"},
                {"type": "number"},
                {"type": "string"},
                {"type": "array", "items": {"$ref": "#/$defs/jsonValue"}},
                {"$ref": "#/$defs/byteMarker"},
                {"$ref": "#/$defs/jsonObject"},
            ]
        },
        "jsonObject": {
            "type": "object",
            "not": {"required": ["$bytes"], "maxProperties": 1},
            "additionalProperties": {"$ref": "#/$defs/jsonValue"},
        },
        "validationRule": {
            "type": "object",
            "additionalProperties": False,
            "required": ["kind", "expression", "description"],
            "properties": {
                "kind": {"type": "string", "minLength": 1},
                "expression": {"type": "string", "minLength": 1, "maxLength": 1024},
                "description": {"type": "string", "minLength": 1},
                "severity": {"enum": ["error", "warning"]},
            },
        },
        "matchRule": {
            "type": "object",
            "additionalProperties": False,
            "required": ["offset", "value"],
            "properties": {
                "offset": {"type": "integer", "minimum": 0},
                "value": {"$ref": "#/$defs/hexBytes"},
                "mask": {"oneOf": [{"$ref": "#/$defs/hexBytes"}, {"type": "null"}]},
                "description": {"type": "string", "minLength": 1},
            },
        },
        "framing": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "kind": {"enum": [member.value for member in FramingKind]},
                "transport": _NULLABLE_STRING,
                "fixed_size": _NULLABLE_POSITIVE_INTEGER,
                "sync_word": {"oneOf": [{"$ref": "#/$defs/hexBytes"}, {"type": "null"}]},
                "length_field_offset": {
                    "type": ["integer", "null"],
                    "minimum": 0,
                },
                "length_field_size": {"oneOf": [{"enum": [1, 2, 4]}, {"type": "null"}]},
                "byte_order": {"$ref": "#/$defs/byteOrder"},
                "length_adjustment": {"type": "integer"},
                "length_semantics": _NULLABLE_STRING,
                "minimum_size": _NULLABLE_POSITIVE_INTEGER,
                "maximum_size": _NULLABLE_POSITIVE_INTEGER,
                "confidence": {"$ref": "#/$defs/confidence"},
                "evidence_refs": {"$ref": "#/$defs/stringArray"},
            },
            "allOf": [
                {
                    "if": {
                        "required": ["kind"],
                        "properties": {"kind": {"const": "fixed_length"}},
                    },
                    "then": {
                        "required": ["fixed_size"],
                        "properties": {"fixed_size": {"type": "integer", "minimum": 1}},
                    },
                },
                {
                    "if": {
                        "required": ["kind"],
                        "properties": {"kind": {"const": "length_prefixed"}},
                    },
                    "then": {
                        "required": ["length_field_offset", "length_field_size"],
                        "properties": {
                            "length_field_offset": {"type": "integer", "minimum": 0},
                            "length_field_size": {"enum": [1, 2, 4]},
                        },
                    },
                },
                {
                    "if": {
                        "required": ["kind", "length_field_size"],
                        "properties": {
                            "kind": {"const": "length_prefixed"},
                            "length_field_size": {"enum": [2, 4]},
                        },
                    },
                    "then": {
                        "required": ["byte_order"],
                        "properties": {"byte_order": {"enum": ["big", "little"]}},
                    },
                },
            ],
        },
        "checksumDefinition": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "algorithm", "field_name", "covered_range"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "algorithm": {"type": "string", "minLength": 1},
                "field_name": {"type": "string", "minLength": 1},
                "covered_range": {"type": "string", "minLength": 3, "maxLength": 256},
                "stored_endian": {"$ref": "#/$defs/byteOrder"},
                "parameters": {"$ref": "#/$defs/jsonObject"},
                "matched_samples": {"type": "integer", "minimum": 0},
                "failed_samples": {"type": "integer", "minimum": 0},
                "confidence": {"$ref": "#/$defs/confidence"},
            },
        },
        "field": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "role", "offset", "size"],
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "role": {"enum": [member.value for member in FieldRole]},
                "offset": {"$ref": "#/$defs/integerOrExpression"},
                "size": {"$ref": "#/$defs/positiveIntegerOrExpression"},
                "data_type": {"type": "string", "minLength": 1},
                "byte_order": {"oneOf": [{"$ref": "#/$defs/byteOrder"}, {"type": "null"}]},
                "signed": {"type": ["boolean", "null"]},
                "constant": {"$ref": "#/$defs/jsonValue"},
                "enum_values": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "validation_rules": {
                    "type": "array",
                    "items": {"$ref": "#/$defs/validationRule"},
                },
                "checksum_ref": {"type": ["string", "null"], "minLength": 1},
                "confidence": {"$ref": "#/$defs/confidence"},
                "evidence_refs": {"$ref": "#/$defs/stringArray"},
                "alternatives": {"$ref": "#/$defs/stringArray"},
                "description": _NULLABLE_STRING,
            },
        },
        "messageType": {
            "type": "object",
            "additionalProperties": False,
            "required": ["name", "fields"],
            "not": {
                "required": ["fixed_size", "size_expression"],
                "properties": {
                    "fixed_size": {"type": "integer"},
                    "size_expression": {"type": "string"},
                },
            },
            "properties": {
                "name": {"type": "string", "minLength": 1},
                "match_rules": {
                    "type": "array",
                    "items": {"$ref": "#/$defs/matchRule"},
                },
                "fields": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"$ref": "#/$defs/field"},
                },
                "fixed_size": _NULLABLE_POSITIVE_INTEGER,
                "size_expression": _NULLABLE_STRING,
                "confidence": {"$ref": "#/$defs/confidence"},
                "evidence_refs": {"$ref": "#/$defs/stringArray"},
                "limitations": {"$ref": "#/$defs/stringArray"},
            },
        },
    },
}


def protocol_spec_schema(version: str = CURRENT_SCHEMA_VERSION) -> dict[str, Any]:
    """Return an isolated copy of the JSON Schema for ``version``.

    Unknown versions are rejected rather than being interpreted as the current
    schema, which prevents silent compatibility mistakes.
    """

    if version != CURRENT_SCHEMA_VERSION:
        raise ValueError(
            f"unsupported schema_version {version!r}; "
            f"this release supports {CURRENT_SCHEMA_VERSION!r}"
        )
    return copy.deepcopy(PROTOCOL_SPEC_SCHEMA)


def protocol_spec_schema_json(
    version: str = CURRENT_SCHEMA_VERSION, *, indent: int | None = 2
) -> str:
    """Serialize the JSON Schema deterministically with a trailing newline."""

    return (
        json.dumps(
            protocol_spec_schema(version),
            ensure_ascii=False,
            indent=indent,
            separators=(",", ":") if indent is None else None,
            sort_keys=True,
        )
        + "\n"
    )
