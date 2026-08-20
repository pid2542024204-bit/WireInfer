from __future__ import annotations

import json

import pytest

from wireinfer.errors import SpecValidationError
from wireinfer.models import (
    CURRENT_SCHEMA_VERSION,
    ByteOrder,
    ChecksumDefinition,
    FieldRole,
    FieldSpec,
    FramingKind,
    FramingSpec,
    MatchRule,
    MessageTypeSpec,
    ProtocolSpec,
    ValidationRule,
)
from wireinfer.spec import (
    assert_valid_protocol_spec,
    dump_spec,
    dumps_spec,
    inspect_protocol_spec,
    load_spec,
    loads_spec,
    protocol_spec_schema,
    protocol_spec_schema_json,
)
from wireinfer.spec.validate import (
    _evaluate_covered_range,
    _evaluate_position,
    _evaluate_rule,
    _ExpressionError,
)


def _spec(*, checksum_ref: str | None = "frame_sum") -> ProtocolSpec:
    return ProtocolSpec(
        protocol_name="SpecTest",
        framing=FramingSpec(
            FramingKind.FIXED_LENGTH,
            fixed_size=4,
            sync_word=b"\xaa",
            minimum_size=4,
            maximum_size=4,
            evidence_refs=("framing",),
        ),
        byte_order=ByteOrder.BIG,
        message_types=(
            MessageTypeSpec(
                "status",
                (MatchRule(0, b"\xaa"), MatchRule(1, b"\x01")),
                (
                    FieldSpec(
                        "magic",
                        FieldRole.MAGIC,
                        0,
                        1,
                        constant=b"\xaa",
                        evidence_refs=("magic",),
                    ),
                    FieldSpec("kind", FieldRole.MESSAGE_TYPE, 1, 1, data_type="uint8"),
                    FieldSpec("payload", FieldRole.UNKNOWN, 2, 1),
                    FieldSpec(
                        "checksum",
                        FieldRole.CHECKSUM,
                        3,
                        1,
                        data_type="uint8",
                        checksum_ref=checksum_ref,
                    ),
                ),
                fixed_size=4,
            ),
        ),
        validation_rules=(
            ValidationRule("minimum_length", "len(message) >= 4", "message is truncated"),
        ),
        checksum_definitions=(
            ChecksumDefinition(
                "frame_sum",
                "sum8",
                "checksum",
                "[0:checksum_start]",
                parameters={"initial": 0},
            ),
        ),
        evidence_references={"framing": "four-byte frames", "magic": "stable prefix"},
    )


def test_versioned_schema_is_deterministic_and_isolated() -> None:
    schema = protocol_spec_schema()
    assert schema["$schema"].endswith("2020-12/schema")
    assert schema["properties"]["schema_version"] == {"const": CURRENT_SCHEMA_VERSION}
    assert schema["additionalProperties"] is False
    schema["title"] = "mutated"
    assert protocol_spec_schema()["title"] == "WireInfer ProtocolSpec"
    assert protocol_spec_schema_json() == protocol_spec_schema_json()
    assert json.loads(protocol_spec_schema_json())["$id"].endswith("1.0.json")
    with pytest.raises(ValueError, match="unsupported schema_version"):
        protocol_spec_schema("999.0")


def test_schema_required_members_match_the_compact_reader_contract() -> None:
    compact = {
        "schema_version": CURRENT_SCHEMA_VERSION,
        "protocol_name": "compact",
        "framing": {"kind": "fixed_length", "fixed_size": 1},
        "message_types": [
            {
                "name": "message",
                "fields": [{"name": "raw", "role": "unknown", "offset": 0, "size": 1}],
                "fixed_size": 1,
            }
        ],
    }
    restored = loads_spec(json.dumps(compact))
    assert restored.protocol_name == "compact"
    assert dumps_spec(restored).endswith("\n")
    schema = protocol_spec_schema()
    assert schema["$defs"]["field"]["required"] == ["name", "role", "offset", "size"]
    assert schema["$defs"]["validationRule"]["required"] == [
        "kind",
        "expression",
        "description",
    ]


def test_deterministic_round_trip_and_file_helpers(tmp_path) -> None:
    spec = _spec()
    first = dumps_spec(spec)
    second = dumps_spec(spec)
    assert first == second
    assert first.endswith("\n")
    assert loads_spec(first) == spec
    path = dump_spec(spec, tmp_path / "spec.json")
    assert path.read_text(encoding="utf-8") == first
    assert load_spec(path) == spec


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda document: document.update(schema_version="999.0"), "unsupported schema_version"),
        (lambda document: document.update(typo=True), "unknown member"),
        (
            lambda document: document["message_types"][0].update(typo=True),
            "unknown member",
        ),
    ],
)
def test_strict_loader_rejects_unknown_versions_and_members(mutate, message: str) -> None:
    document = _spec().to_dict()
    mutate(document)
    with pytest.raises(SpecValidationError, match=message):
        loads_spec(json.dumps(document))


def test_strict_loader_rejects_duplicate_keys_nonfinite_numbers_and_size_limit() -> None:
    with pytest.raises(SpecValidationError, match="duplicate member"):
        loads_spec('{"schema_version":"1.0","schema_version":"1.0"}')
    with pytest.raises(SpecValidationError, match="non-finite"):
        loads_spec('{"schema_version":"1.0","confidence":NaN}')
    with pytest.raises(SpecValidationError, match="max_document_bytes"):
        loads_spec(dumps_spec(_spec()), max_document_bytes=8)


def test_strict_loader_normalizes_expected_input_types_and_wraps_parse_errors(tmp_path) -> None:
    encoded = dumps_spec(_spec(), indent=None).encode()
    assert loads_spec(bytearray(encoded)) == _spec()
    with pytest.raises(ValueError, match="positive integer"):
        loads_spec(encoded, max_document_bytes=0)
    with pytest.raises(TypeError, match="str, bytes, or bytearray"):
        loads_spec(123)  # type: ignore[arg-type]
    with pytest.raises(SpecValidationError, match="valid UTF-8"):
        loads_spec(b"\xff")
    with pytest.raises(SpecValidationError, match="line 1"):
        loads_spec("{")
    with pytest.raises(SpecValidationError, match="top-level"):
        loads_spec("[]")
    with pytest.raises(SpecValidationError, match="schema_version must be a string"):
        loads_spec('{"schema_version":1}')
    malformed = _spec().to_dict()
    malformed["framing"] = []
    with pytest.raises(SpecValidationError, match="invalid ProtocolSpec"):
        loads_spec(json.dumps(malformed))
    with pytest.raises(SpecValidationError, match="cannot read ProtocolSpec"):
        load_spec(tmp_path / "missing.json")
    oversized = tmp_path / "large.json"
    oversized.write_bytes(encoded)
    with pytest.raises(SpecValidationError, match="max_document_bytes"):
        load_spec(oversized, max_document_bytes=4)


def test_strict_loader_rejects_non_schema_hexadecimal_encodings() -> None:
    document = _spec().to_dict()
    document["message_types"][0]["match_rules"][0]["value"] = "aa bb"
    with pytest.raises(SpecValidationError, match="without separators"):
        loads_spec(json.dumps(document))
    document = _spec().to_dict()
    document["metadata"] = {"marker": {"$bytes": "xyz"}}
    with pytest.raises(SpecValidationError, match="without separators"):
        loads_spec(json.dumps(document))


def test_static_validation_reports_checksum_and_evidence_references() -> None:
    invalid = _spec(checksum_ref="missing")
    issues = inspect_protocol_spec(invalid)
    assert {issue.code for issue in issues} >= {
        "unknown_checksum_reference",
        "unreferenced_checksum_definition",
    }
    with pytest.raises(SpecValidationError, match="missing"):
        assert_valid_protocol_spec(invalid)


def test_static_validation_conservatively_rejects_dynamic_code() -> None:
    spec = ProtocolSpec(
        "unsafe",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
                    FieldSpec(
                        "payload",
                        FieldRole.PAYLOAD,
                        1,
                        "__import__('os').system('id')",
                    ),
                ),
                size_expression="1 + length",
            ),
        ),
    )
    issues = inspect_protocol_spec(spec)
    assert any(issue.code == "invalid_expression" for issue in issues)
    with pytest.raises(SpecValidationError, match="unsupported position expression"):
        assert_valid_protocol_spec(spec)

    misplaced_value = ProtocolSpec(
        "misplaced-value",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message", (), (FieldSpec("raw", FieldRole.UNKNOWN, 0, 1),), fixed_size=1
            ),
        ),
        validation_rules=(ValidationRule("bad", "value == 1", "no field value here"),),
    )
    assert "invalid_expression" in {issue.code for issue in inspect_protocol_spec(misplaced_value)}


def test_static_validation_accepts_safe_dynamic_references() -> None:
    spec = ProtocolSpec(
        "dynamic",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
                    FieldSpec("payload", FieldRole.PAYLOAD, 1, "length"),
                ),
                size_expression="1 + length",
            ),
        ),
    )
    assert assert_valid_protocol_spec(spec) is spec


def test_static_validation_reports_wire_representation_and_framing_errors() -> None:
    spec = ProtocolSpec(
        "representation-errors",
        FramingSpec(
            FramingKind.DATAGRAM,
            length_semantics="run arbitrary code",
            evidence_refs=("missing-evidence",),
        ),
        (
            MessageTypeSpec(
                "message",
                (MatchRule(20, b"\xaa"),),
                (
                    FieldSpec("magic", FieldRole.MAGIC, 0, 1),
                    FieldSpec("number", FieldRole.INTEGER, 1, 2, data_type="uint32"),
                    FieldSpec("text", FieldRole.CONSTANT, 3, 1, constant="xx"),
                    FieldSpec("large", FieldRole.CONSTANT, 4, 1, constant=300),
                ),
                fixed_size=5,
            ),
        ),
    )
    codes = {issue.code for issue in inspect_protocol_spec(spec)}
    assert codes >= {
        "unknown_evidence_reference",
        "match_rule_out_of_bounds",
        "missing_constant",
        "numeric_width_mismatch",
        "unknown_numeric_byte_order",
        "constant_size_mismatch",
        "constant_overflow",
        "unsupported_length_semantics",
    }


def test_unresolved_numeric_endian_is_serializable_as_an_explicit_warning() -> None:
    spec = ProtocolSpec(
        "unresolved-endian",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=2),
        (
            MessageTypeSpec(
                "message",
                (),
                (FieldSpec("candidate", FieldRole.INTEGER, 0, 2, data_type="uint16"),),
                fixed_size=2,
            ),
        ),
    )
    issues = inspect_protocol_spec(spec)
    issue = next(item for item in issues if item.code == "unknown_numeric_byte_order")
    assert issue.severity == "warning"
    assert assert_valid_protocol_spec(spec) is spec
    assert loads_spec(dumps_spec(spec)) == spec


def test_static_validation_reports_checksum_definition_errors() -> None:
    spec = ProtocolSpec(
        "checksum-errors",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("body", FieldRole.UNKNOWN, 0, 1),
                    FieldSpec(
                        "checksum",
                        FieldRole.CHECKSUM,
                        1,
                        2,
                        checksum_ref="crc",
                    ),
                ),
            ),
        ),
        byte_order=ByteOrder.BIG,
        checksum_definitions=(
            ChecksumDefinition(
                "crc",
                "crc16_ccitt_false",
                "checksum",
                "not-a-range",
                stored_endian=ByteOrder.UNKNOWN,
                parameters={"polynomial": 1, "poly": 2, "init": 100_000},
            ),
            ChecksumDefinition("orphan", "unknown", "missing", "0:1"),
        ),
    )
    codes = {issue.code for issue in inspect_protocol_spec(spec)}
    assert codes >= {
        "conflicting_checksum_parameters",
        "checksum_parameter_out_of_range",
        "invalid_covered_range",
        "unknown_checksum_byte_order",
        "unsupported_checksum_algorithm",
        "unreferenced_checksum_definition",
        "unknown_checksum_field",
    }


def test_static_validation_rejects_unresolvable_checksum_start() -> None:
    missing = ProtocolSpec(
        "missing-checksum",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
                    FieldSpec("payload", FieldRole.PAYLOAD, 1, "checksum_start"),
                ),
            ),
        ),
    )
    assert "missing_checksum_start" in {issue.code for issue in inspect_protocol_spec(missing)}

    circular = ProtocolSpec(
        "circular-checksum",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("body", FieldRole.UNKNOWN, 0, 1),
                    FieldSpec(
                        "checksum",
                        FieldRole.CHECKSUM,
                        "checksum_start",
                        1,
                        checksum_ref="sum",
                    ),
                ),
            ),
        ),
        checksum_definitions=(ChecksumDefinition("sum", "sum8", "checksum", "0:checksum_start"),),
    )
    assert "circular_checksum_start" in {issue.code for issue in inspect_protocol_spec(circular)}


def test_position_expression_interpreter_supports_only_bounded_integer_grammar() -> None:
    assert _evaluate_position("base + 2 * count - -1", {"base": 2, "count": 3}) == 9
    assert _evaluate_position("+base", {"base": 2}) == 2
    assert _evaluate_covered_range("[base:message_length]", {"base": 1, "message_length": 4}) == (
        1,
        4,
    )
    for expression, values in (
        ("missing + 1", {}),
        ("payload + 1", {"payload": b"bytes"}),
        ("left * right", {"left": 2, "right": 3}),
        ("len(message)", {"message": b"x"}),
        (str(1 << 129), {}),
        ("huge * 2", {"huge": 1 << 127}),
    ):
        with pytest.raises(_ExpressionError):
            _evaluate_position(expression, values)
    with pytest.raises(_ExpressionError, match="boolean"):
        _evaluate_position(True, {})
    with pytest.raises(_ExpressionError, match="endpoints"):
        _evaluate_covered_range("0:", {})


@pytest.mark.parametrize(
    "expression",
    [
        "value in [1, 2] and value not in (3, 4)",
        "value in {1, 2} and not False",
        "0 < value <= 2",
        "(value + 2 - 2) == value",
        "(value * 2 % 3) == 2",
        "(value & 1) == 1 and (value | 2) == 3",
        "(value ^ 2) == 3 and (value << 1) == 2 and (value >> 1) == 0",
        "~value == -2 and +value == 1 and -value == -1",
        "len(message) == message_length",
    ],
)
def test_rule_expression_interpreter_handles_whitelisted_operations(expression: str) -> None:
    assert _evaluate_rule(
        expression,
        {"value": 1, "message": b"abc", "message_length": 3},
    )


@pytest.mark.parametrize(
    "expression",
    [
        "value",
        "unknown == 1",
        "float(1) == 1",
        "message[0] == 1",
        "value is 1",
        "left * right == 1",
        "1.5 == 1.5",
        "1 << 1000 == 0",
        "'x' + 1 == 'x1'",
        "1 % 0 == 0",
    ],
)
def test_rule_expression_interpreter_rejects_unsafe_or_unbounded_forms(
    expression: str,
) -> None:
    with pytest.raises(_ExpressionError):
        _evaluate_rule(
            expression,
            {
                "value": 1,
                "left": 1,
                "right": 1,
                "message": b"abc",
                "message_length": 3,
            },
        )
