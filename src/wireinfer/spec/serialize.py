"""Deterministic and strict ProtocolSpec JSON serialization."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from wireinfer.errors import SpecValidationError
from wireinfer.models import CURRENT_SCHEMA_VERSION, ProtocolSpec
from wireinfer.spec.validate import assert_valid_protocol_spec

DEFAULT_MAX_SPEC_BYTES: Final = 8 * 1024 * 1024
_HEX_BYTES: Final = re.compile(r"^(?:[0-9a-fA-F]{2})*$")

_MEMBERS: Final[dict[str, frozenset[str]]] = {
    "protocol": frozenset(
        {
            "schema_version",
            "protocol_name",
            "byte_order",
            "framing",
            "message_types",
            "validation_rules",
            "checksum_definitions",
            "confidence",
            "evidence_references",
            "generator_compatibility",
            "limitations",
            "metadata",
        }
    ),
    "framing": frozenset(
        {
            "kind",
            "transport",
            "fixed_size",
            "sync_word",
            "length_field_offset",
            "length_field_size",
            "byte_order",
            "length_adjustment",
            "length_semantics",
            "minimum_size",
            "maximum_size",
            "confidence",
            "evidence_refs",
        }
    ),
    "message_type": frozenset(
        {
            "name",
            "match_rules",
            "fields",
            "fixed_size",
            "size_expression",
            "confidence",
            "evidence_refs",
            "limitations",
        }
    ),
    "match_rule": frozenset({"offset", "value", "mask", "description"}),
    "field": frozenset(
        {
            "name",
            "role",
            "offset",
            "size",
            "data_type",
            "byte_order",
            "signed",
            "constant",
            "enum_values",
            "validation_rules",
            "checksum_ref",
            "confidence",
            "evidence_refs",
            "alternatives",
            "description",
        }
    ),
    "validation_rule": frozenset({"kind", "expression", "description", "severity"}),
    "checksum": frozenset(
        {
            "name",
            "algorithm",
            "field_name",
            "covered_range",
            "stored_endian",
            "parameters",
            "matched_samples",
            "failed_samples",
            "confidence",
        }
    ),
}


def _duplicate_rejecting_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    output: dict[str, Any] = {}
    for key, value in pairs:
        if key in output:
            raise SpecValidationError(f"ProtocolSpec JSON contains duplicate member {key!r}")
        output[key] = value
    return output


def _reject_json_constant(value: str) -> None:
    raise SpecValidationError(f"ProtocolSpec JSON contains non-finite number {value}")


def _object(value: Any) -> Mapping[str, Any] | None:
    if isinstance(value, Mapping):
        return value
    return None


def _check_members(value: Any, kind: str, path: str) -> None:
    document = _object(value)
    if document is None:
        return
    unknown = sorted(set(document) - _MEMBERS[kind])
    if unknown:
        names = ", ".join(repr(name) for name in unknown)
        raise SpecValidationError(f"{path} contains unknown member(s): {names}")


def _check_hex_bytes(value: Any, path: str, *, allow_empty: bool) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        raise SpecValidationError(f"{path} must be a hexadecimal string")
    if (not value and not allow_empty) or _HEX_BYTES.fullmatch(value) is None:
        raise SpecValidationError(
            f"{path} must be an even-length hexadecimal string without separators"
        )


def _check_byte_markers(value: Any) -> None:
    pending: list[tuple[Any, str]] = [(value, "ProtocolSpec")]
    while pending:
        item, path = pending.pop()
        if isinstance(item, Mapping):
            if set(item) == {"$bytes"}:
                _check_hex_bytes(item["$bytes"], f"{path}.$bytes", allow_empty=True)
                continue
            pending.extend((nested, f"{path}.{key}") for key, nested in item.items())
        elif isinstance(item, list):
            pending.extend((nested, f"{path}[{index}]") for index, nested in enumerate(item))


def _check_strict_members(document: Mapping[str, Any]) -> None:
    _check_members(document, "protocol", "ProtocolSpec")
    framing = document.get("framing")
    _check_members(framing, "framing", "ProtocolSpec.framing")
    if isinstance(framing, Mapping):
        _check_hex_bytes(
            framing.get("sync_word"),
            "ProtocolSpec.framing.sync_word",
            allow_empty=False,
        )
    message_types = document.get("message_types")
    if isinstance(message_types, list):
        for message_index, message in enumerate(message_types):
            message_path = f"ProtocolSpec.message_types[{message_index}]"
            _check_members(message, "message_type", message_path)
            if not isinstance(message, Mapping):
                continue
            match_rules = message.get("match_rules")
            if isinstance(match_rules, list):
                for rule_index, rule in enumerate(match_rules):
                    rule_path = f"{message_path}.match_rules[{rule_index}]"
                    _check_members(
                        rule,
                        "match_rule",
                        rule_path,
                    )
                    if isinstance(rule, Mapping):
                        _check_hex_bytes(rule.get("value"), f"{rule_path}.value", allow_empty=False)
                        _check_hex_bytes(rule.get("mask"), f"{rule_path}.mask", allow_empty=False)
            fields = message.get("fields")
            if isinstance(fields, list):
                for field_index, field in enumerate(fields):
                    field_path = f"{message_path}.fields[{field_index}]"
                    _check_members(field, "field", field_path)
                    if not isinstance(field, Mapping):
                        continue
                    field_rules = field.get("validation_rules")
                    if isinstance(field_rules, list):
                        for rule_index, rule in enumerate(field_rules):
                            _check_members(
                                rule,
                                "validation_rule",
                                f"{field_path}.validation_rules[{rule_index}]",
                            )
    validation_rules = document.get("validation_rules")
    if isinstance(validation_rules, list):
        for rule_index, rule in enumerate(validation_rules):
            _check_members(
                rule,
                "validation_rule",
                f"ProtocolSpec.validation_rules[{rule_index}]",
            )
    checksums = document.get("checksum_definitions")
    if isinstance(checksums, list):
        for checksum_index, checksum in enumerate(checksums):
            _check_members(
                checksum,
                "checksum",
                f"ProtocolSpec.checksum_definitions[{checksum_index}]",
            )
    _check_byte_markers(document)


def dumps_spec(spec: ProtocolSpec, *, indent: int | None = 2) -> str:
    """Return deterministic UTF-8 JSON text ending in exactly one newline."""

    assert_valid_protocol_spec(spec)
    return (
        json.dumps(
            spec.to_dict(),
            ensure_ascii=False,
            indent=indent,
            separators=(",", ":") if indent is None else None,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    )


def loads_spec(
    document: str | bytes | bytearray,
    *,
    max_document_bytes: int = DEFAULT_MAX_SPEC_BYTES,
) -> ProtocolSpec:
    """Load one current-version ProtocolSpec using a strict JSON policy."""

    if isinstance(max_document_bytes, bool) or max_document_bytes <= 0:
        raise ValueError("max_document_bytes must be a positive integer")
    if isinstance(document, str):
        encoded_size = len(document.encode("utf-8"))
        text = document
    elif isinstance(document, (bytes, bytearray)):
        encoded_size = len(document)
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise SpecValidationError(f"ProtocolSpec is not valid UTF-8: {exc}") from exc
    else:
        raise TypeError("document must be str, bytes, or bytearray")
    if encoded_size > max_document_bytes:
        raise SpecValidationError(
            f"ProtocolSpec has {encoded_size} bytes, above max_document_bytes={max_document_bytes}"
        )
    try:
        value = json.loads(
            text,
            object_pairs_hook=_duplicate_rejecting_object,
            parse_constant=_reject_json_constant,
        )
    except SpecValidationError:
        raise
    except RecursionError as exc:
        raise SpecValidationError("ProtocolSpec JSON nesting is too deep") from exc
    except json.JSONDecodeError as exc:
        raise SpecValidationError(
            f"invalid ProtocolSpec JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"
        ) from exc
    if not isinstance(value, Mapping):
        raise SpecValidationError("invalid ProtocolSpec JSON: top-level value must be an object")
    version = value.get("schema_version")
    if not isinstance(version, str):
        raise SpecValidationError("ProtocolSpec.schema_version must be a string")
    if version != CURRENT_SCHEMA_VERSION:
        raise SpecValidationError(
            f"unsupported schema_version {version!r}; "
            f"this release supports {CURRENT_SCHEMA_VERSION!r}"
        )
    _check_strict_members(value)
    try:
        spec = ProtocolSpec.from_dict(value)
    except (AttributeError, TypeError, ValueError) as exc:
        raise SpecValidationError(f"invalid ProtocolSpec: {exc}") from exc
    return assert_valid_protocol_spec(spec)


def dump_spec(
    spec: ProtocolSpec,
    destination: str | os.PathLike[str],
    *,
    indent: int | None = 2,
) -> Path:
    """Write deterministic JSON to ``destination`` and return its path."""

    path = Path(destination)
    path.write_text(dumps_spec(spec, indent=indent), encoding="utf-8", newline="\n")
    return path


def load_spec(
    source: str | os.PathLike[str],
    *,
    max_document_bytes: int = DEFAULT_MAX_SPEC_BYTES,
) -> ProtocolSpec:
    """Read and strictly validate a ProtocolSpec JSON file."""

    path = Path(source)
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise SpecValidationError(f"cannot read ProtocolSpec {path}: {exc}") from exc
    if size > max_document_bytes:
        raise SpecValidationError(
            f"ProtocolSpec {path} has {size} bytes, above max_document_bytes={max_document_bytes}"
        )
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise SpecValidationError(f"cannot read ProtocolSpec {path}: {exc}") from exc
    return loads_spec(data, max_document_bytes=max_document_bytes)


__all__ = [
    "DEFAULT_MAX_SPEC_BYTES",
    "dump_spec",
    "dumps_spec",
    "load_spec",
    "loads_spec",
]
