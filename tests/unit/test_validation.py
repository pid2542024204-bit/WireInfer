from __future__ import annotations

import json
from collections.abc import Callable

import pytest

from wireinfer import infer
from wireinfer.errors import ResourceLimitError
from wireinfer.inference.checksums import ALGORITHMS
from wireinfer.models import (
    ByteOrder,
    ChecksumDefinition,
    FieldRole,
    FieldSpec,
    FramingKind,
    FramingSpec,
    MatchRule,
    MessageTypeSpec,
    ProtocolSpec,
    RuleSeverity,
    Sample,
    ValidationRule,
)
from wireinfer.spec import dumps_spec, loads_spec
from wireinfer.synthetic import (
    GeneratedDataset,
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)
from wireinfer.validation import (
    ValidationFailureKind,
    ValidationLimits,
    validate_samples,
)


def _fixed_spec() -> ProtocolSpec:
    return ProtocolSpec(
        "ValidationTest",
        FramingSpec(
            FramingKind.FIXED_LENGTH,
            fixed_size=4,
            sync_word=b"\xaa",
            minimum_size=4,
            maximum_size=4,
        ),
        (
            MessageTypeSpec(
                "status",
                (MatchRule(0, b"\xaa"), MatchRule(1, b"\x01")),
                (
                    FieldSpec("magic", FieldRole.MAGIC, 0, 1, constant=b"\xaa"),
                    FieldSpec("kind", FieldRole.MESSAGE_TYPE, 1, 1, data_type="uint8"),
                    FieldSpec(
                        "payload",
                        FieldRole.INTEGER,
                        2,
                        1,
                        data_type="uint8",
                        validation_rules=(
                            ValidationRule("range", "value < 10", "payload must be below ten"),
                        ),
                    ),
                    FieldSpec(
                        "checksum",
                        FieldRole.CHECKSUM,
                        3,
                        1,
                        data_type="uint8",
                        checksum_ref="frame_sum",
                    ),
                ),
                fixed_size=4,
            ),
        ),
        byte_order=ByteOrder.BIG,
        validation_rules=(
            ValidationRule("minimum_length", "len(message) >= 4", "truncated message"),
        ),
        checksum_definitions=(
            ChecksumDefinition("frame_sum", "sum8", "checksum", "[0:checksum_start]"),
        ),
    )


def test_validation_report_counts_real_failure_categories_and_coverage() -> None:
    samples = (
        Sample(b"\xaa\x01\x05\xb0", "samples.hex", 10),
        Sample(b"\xaa\x01\x06\xb2", "samples.hex", 11),  # bad checksum
        Sample(b"\xab\x01\x05\xb1", "samples.hex", 12),  # bad magic/type match
        Sample(b"\xaa\x01\x05", "samples.hex", 13),  # truncated
    )
    report = validate_samples(_fixed_spec(), samples)
    assert report.total_samples == 4
    assert report.successful_samples == 1
    assert report.parse_success_rate == 0.25
    assert report.length_failures == 1
    assert report.magic_failures == 1
    assert report.checksum_failures == 1
    assert report.unconsumed_bytes == 4
    assert report.field_coverage["status.magic"] == 1.0
    assert report.field_coverage["status.checksum"] == 0.666667
    assert report.outliers == (11, 12, 13)
    assert report.sample_results[0].success
    assert report.sample_results[1].failure_kinds == (ValidationFailureKind.CHECKSUM,)
    json.dumps(report.to_dict())


def test_validation_rules_are_interpreted_without_eval() -> None:
    report = validate_samples(_fixed_spec(), [b"\xaa\x01\x0a\xb5"])
    assert not report.sample_results[0].success
    failure = next(
        failure
        for failure in report.sample_results[0].failures
        if failure.kind is ValidationFailureKind.RULE
    )
    assert failure.field_name == "payload"
    assert failure.rule_kind == "range"


def _dynamic_spec() -> ProtocolSpec:
    return ProtocolSpec(
        "DynamicValidation",
        FramingSpec(FramingKind.DATAGRAM, sync_word=b"\xd5"),
        (
            MessageTypeSpec(
                "data",
                (MatchRule(0, b"\xd5"),),
                (
                    FieldSpec("magic", FieldRole.MAGIC, 0, 1, constant=b"\xd5"),
                    FieldSpec("length", FieldRole.LENGTH, 1, 1, data_type="uint8"),
                    FieldSpec(
                        "payload",
                        FieldRole.PAYLOAD,
                        2,
                        "length",
                        validation_rules=(
                            ValidationRule(
                                "later_reference",
                                "checksum >= 0",
                                "later checksum must be decoded",
                            ),
                        ),
                    ),
                    FieldSpec(
                        "checksum",
                        FieldRole.CHECKSUM,
                        "2 + length",
                        1,
                        data_type="uint8",
                        checksum_ref="sum",
                    ),
                ),
                size_expression="3 + length",
            ),
        ),
        checksum_definitions=(ChecksumDefinition("sum", "sum8", "checksum", "0:checksum_start"),),
    )


def test_dynamic_fields_and_size_expression_cover_every_byte() -> None:
    prefix = b"\xd5\x03abc"
    sample = prefix + bytes([sum(prefix) & 0xFF])
    report = validate_samples(_dynamic_spec(), [sample])
    assert report.parse_success_rate == 1.0
    assert report.unconsumed_bytes == 0
    result = report.sample_results[0]
    assert [(field.name, field.offset, field.size) for field in result.parsed_fields] == [
        ("magic", 0, 1),
        ("length", 1, 1),
        ("payload", 2, 3),
        ("checksum", 5, 1),
    ]
    assert result.parsed_fields[2].value == b"abc"


def test_empty_validation_is_structured_and_deterministic() -> None:
    report = validate_samples(_fixed_spec(), [])
    assert report.total_samples == 0
    assert report.parse_success_rate == 0.0
    assert report.outliers == ()
    assert all(coverage == 0.0 for coverage in report.field_coverage.values())


def test_validation_limits_are_enforced_before_unbounded_work() -> None:
    with pytest.raises(ResourceLimitError, match="max_samples"):
        validate_samples(
            _fixed_spec(),
            [b"\xaa\x01\x05\xb0", b"\xaa\x01\x05\xb0"],
            limits=ValidationLimits(max_samples=1),
        )
    with pytest.raises(ResourceLimitError, match="max_sample_size"):
        validate_samples(
            _fixed_spec(),
            [b"\xaa\x01\x05\xb0"],
            limits=ValidationLimits(max_sample_size=3),
        )


def _checksum_spec(
    algorithm: str,
    width: int,
    *,
    parameters: dict[str, int | bool] | None = None,
    covered_range: str = "0:checksum_start",
) -> ProtocolSpec:
    return ProtocolSpec(
        f"Checksum-{algorithm}",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=3 + width),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("body", FieldRole.UNKNOWN, 0, 3),
                    FieldSpec(
                        "checksum",
                        FieldRole.CHECKSUM,
                        3,
                        width,
                        checksum_ref="checksum",
                    ),
                ),
                fixed_size=3 + width,
            ),
        ),
        byte_order=ByteOrder.BIG,
        checksum_definitions=(
            ChecksumDefinition(
                "checksum",
                algorithm,
                "checksum",
                covered_range,
                parameters=parameters or {},
            ),
        ),
    )


@pytest.mark.parametrize("algorithm", ALGORITHMS, ids=lambda algorithm: algorithm.name)
def test_validation_supports_every_bounded_checksum_algorithm(algorithm) -> None:
    body = b"\x12\x34\x56"
    stored = algorithm.calculate(body).to_bytes(algorithm.width, "big")
    report = validate_samples(_checksum_spec(algorithm.name, algorithm.width), [body + stored])
    assert report.parse_success_rate == 1.0


def test_validation_accepts_checksum_name_and_parameter_aliases() -> None:
    body = b"\x12\x34\x56"
    twos = (-sum(body) & 0xFF).to_bytes(1, "big")
    assert (
        validate_samples(
            _checksum_spec("twos-complement-sum8", 1), [body + twos]
        ).parse_success_rate
        == 1.0
    )
    crc8 = next(algorithm for algorithm in ALGORITHMS if algorithm.name == "crc8")
    stored = crc8.calculate(body).to_bytes(1, "big")
    report = validate_samples(
        _checksum_spec(
            "crc8",
            1,
            parameters={"poly": 0x07, "init": 0, "xorout": 0, "refin": False},
        ),
        [body + stored],
    )
    assert report.parse_success_rate == 1.0


@pytest.mark.parametrize("covered_range", ["0:message_length", "0:message_length + 1"])
def test_checksum_ranges_cannot_include_or_extend_past_storage(covered_range: str) -> None:
    body = b"\x12\x34\x56"
    frame = body + bytes([sum(body) & 0xFF])
    report = validate_samples(
        _checksum_spec("sum8", 1, covered_range=covered_range),
        [frame],
    )
    assert report.checksum_failures == 1
    assert "cannot validate checksum" in report.sample_results[0].failures[0].message


def test_masked_dispatch_prefers_the_most_specific_match_and_reports_ambiguity() -> None:
    def message_type(name: str, value: bytes, mask: bytes) -> MessageTypeSpec:
        return MessageTypeSpec(
            name,
            (MatchRule(0, value, mask),),
            (FieldSpec("raw", FieldRole.UNKNOWN, 0, 1),),
            fixed_size=1,
        )

    spec = ProtocolSpec(
        "masked",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=1),
        (
            message_type("broad", b"\xa0", b"\xf0"),
            message_type("specific", b"\xa5", b"\xff"),
        ),
    )
    report = validate_samples(spec, [b"\xa5"])
    assert report.sample_results[0].message_type == "specific"

    ambiguous = ProtocolSpec(
        "ambiguous",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=1),
        (
            MessageTypeSpec(
                "first", (), (FieldSpec("raw", FieldRole.UNKNOWN, 0, 1),), fixed_size=1
            ),
            MessageTypeSpec(
                "second", (), (FieldSpec("raw", FieldRole.UNKNOWN, 0, 1),), fixed_size=1
            ),
        ),
    )
    result = validate_samples(ambiguous, [b"\x00"]).sample_results[0]
    assert result.message_type is None
    assert result.failure_kinds == (ValidationFailureKind.MESSAGE_TYPE,)


def test_sync_word_and_warning_rules_are_reported_without_dynamic_execution() -> None:
    spec = ProtocolSpec(
        "sync",
        FramingSpec(FramingKind.DATAGRAM, sync_word=b"\xaa"),
        (
            MessageTypeSpec(
                "message", (), (FieldSpec("raw", FieldRole.UNKNOWN, 0, 1),), fixed_size=1
            ),
        ),
        validation_rules=(
            ValidationRule(
                "advisory",
                "False",
                "advisory failed",
                severity=RuleSeverity.WARNING,
            ),
        ),
    )
    good = validate_samples(spec, [b"\xaa"]).sample_results[0]
    assert good.success
    assert good.failures[0].severity is RuleSeverity.WARNING
    bad = validate_samples(spec, [b"\xbb"]).sample_results[0]
    assert not bad.success
    assert ValidationFailureKind.MAGIC in bad.failure_kinds


def test_length_prefixed_framing_and_runtime_dynamic_overlap_are_explainable() -> None:
    length_spec = ProtocolSpec(
        "length",
        FramingSpec(
            FramingKind.LENGTH_PREFIXED,
            length_field_offset=0,
            length_field_size=1,
            length_adjustment=0,
            minimum_size=2,
            maximum_size=4,
        ),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
                    FieldSpec("payload", FieldRole.PAYLOAD, 1, "length - 1"),
                ),
                size_expression="length",
            ),
        ),
    )
    assert validate_samples(length_spec, [b"\x03ab"]).parse_success_rate == 1.0
    assert validate_samples(length_spec, [b"\x04ab"]).length_failures == 1

    overlap_spec = ProtocolSpec(
        "overlap",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
                    FieldSpec("payload", FieldRole.PAYLOAD, "length", 1),
                ),
            ),
        ),
    )
    result = validate_samples(overlap_spec, [b"\x00"]).sample_results[0]
    assert not result.success
    assert ValidationFailureKind.FIELD in result.failure_kinds


def test_validation_rejects_bad_sample_types_and_total_resource_usage() -> None:
    with pytest.raises(ValueError, match="positive integer"):
        ValidationLimits(max_samples=0)
    with pytest.raises(ValueError, match="empty"):
        validate_samples(_fixed_spec(), [b""])
    with pytest.raises(TypeError, match="bytes-like"):
        validate_samples(_fixed_spec(), [object()])  # type: ignore[list-item]
    with pytest.raises(ResourceLimitError, match="max_total_bytes"):
        validate_samples(
            _fixed_spec(),
            [memoryview(b"\xaa\x01\x05\xb0"), bytearray(b"\xaa\x01\x05\xb0")],
            limits=ValidationLimits(max_total_bytes=7),
        )


def test_validation_never_guesses_an_unresolved_multibyte_endian() -> None:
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
    result = validate_samples(spec, [b"\x01\x02"]).sample_results[0]
    assert not result.success
    assert result.parsed_fields == ()
    assert "unknown byte order" in result.failures[0].message

    checksum_spec = ProtocolSpec(
        "unresolved-checksum-endian",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=3),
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
                        checksum_ref="sum",
                    ),
                ),
                fixed_size=3,
            ),
        ),
        byte_order=ByteOrder.BIG,
        checksum_definitions=(
            ChecksumDefinition(
                "sum",
                "fletcher16",
                "checksum",
                "0:checksum_start",
                stored_endian=ByteOrder.UNKNOWN,
            ),
        ),
    )
    report = validate_samples(checksum_spec, [b"\x01\x00\x00"])
    assert report.checksum_failures == 1
    assert "unknown stored byte order" in report.sample_results[0].failures[0].message


def test_explicit_raw_numeric_hypothesis_remains_parseable_without_endian() -> None:
    spec = ProtocolSpec(
        "raw-numeric-hypothesis",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=2),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec(
                        "candidate",
                        FieldRole.INTEGER,
                        0,
                        2,
                        data_type="raw",
                    ),
                ),
                fixed_size=2,
            ),
        ),
    )

    report = validate_samples(spec, [b"\x01\x02"])

    assert report.parse_success_rate == 1.0
    assert report.sample_results[0].parsed_fields[0].value == b"\x01\x02"
    assert report.unconsumed_bytes == 0


@pytest.mark.parametrize(
    "factory",
    [
        generate_fixed_telemetry,
        generate_variable_sensor_frame,
        generate_mixed_message_protocol,
    ],
    ids=("fixed", "variable", "mixed"),
)
@pytest.mark.parametrize("seed", [0, 2, 7])
def test_inferred_specs_round_trip_and_reparse_all_valid_samples(
    factory: Callable[..., GeneratedDataset], seed: int
) -> None:
    dataset = factory(seed=seed, count=24)
    result = infer(dataset.messages)
    assert result.protocol_spec is not None
    restored = loads_spec(dumps_spec(result.protocol_spec))

    report = validate_samples(restored, dataset.messages)

    assert report.total_samples == len(dataset.messages)
    assert report.parse_success_rate == 1.0
    assert report.unconsumed_bytes == 0
    assert report.length_failures == 0
    assert report.magic_failures == 0
    assert report.checksum_failures == 0
    assert report.outliers == ()
