from __future__ import annotations

import ast
from pathlib import Path

import pytest

from wireinfer.codegen import (
    GenerationTarget,
    check_capabilities,
    generate_all,
    generate_kaitai,
    generate_python,
    generate_wireshark,
)
from wireinfer.errors import GenerationError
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
)


def _fixed_spec() -> ProtocolSpec:
    fields = (
        FieldSpec("magic", FieldRole.MAGIC, 0, 1, constant=b"\xaa"),
        FieldSpec("message_type", FieldRole.MESSAGE_TYPE, 1, 1, data_type="uint8"),
        FieldSpec("unknown", FieldRole.UNKNOWN, 2, 1),
        FieldSpec(
            "checksum",
            FieldRole.CHECKSUM,
            3,
            1,
            data_type="uint8",
            checksum_ref="frame_sum",
        ),
    )
    return ProtocolSpec(
        protocol_name='Demo "protocol"',
        byte_order=ByteOrder.BIG,
        framing=FramingSpec(
            FramingKind.FIXED_LENGTH,
            fixed_size=4,
            sync_word=b"\xaa",
            minimum_size=4,
            maximum_size=4,
            transport="udp",
        ),
        message_types=(
            MessageTypeSpec(
                "status",
                (MatchRule(1, b"\x01"),),
                fields,
                fixed_size=4,
            ),
        ),
        checksum_definitions=(
            ChecksumDefinition(
                "frame_sum",
                "sum8",
                "checksum",
                "[0:checksum_start]",
            ),
        ),
    )


def _dynamic_crc_spec() -> ProtocolSpec:
    fields = (
        FieldSpec("magic", FieldRole.MAGIC, 0, 2, constant=b"\xaa\x55"),
        FieldSpec("length", FieldRole.LENGTH, 2, 1, data_type="uint8"),
        FieldSpec("unknown", FieldRole.UNKNOWN, 3, "message_length - 5"),
        FieldSpec(
            "checksum",
            FieldRole.CHECKSUM,
            "message_length - 2",
            2,
            data_type="uint16",
            checksum_ref="crc",
        ),
    )
    return ProtocolSpec(
        "Dynamic CRC",
        FramingSpec(
            FramingKind.LENGTH_PREFIXED,
            sync_word=b"\xaa\x55",
            length_field_offset=2,
            length_field_size=1,
            byte_order=ByteOrder.BIG,
            minimum_size=5,
            maximum_size=255,
            length_semantics="total_frame_length",
            transport="tcp",
        ),
        (MessageTypeSpec("frame", (), fields, size_expression="length"),),
        byte_order=ByteOrder.BIG,
        checksum_definitions=(
            ChecksumDefinition(
                "crc",
                "crc16_modbus",
                "checksum",
                "0:checksum_start",
                stored_endian=ByteOrder.LITTLE,
                parameters={
                    "polynomial": 0x8005,
                    "init": 0xFFFF,
                    "xorout": 0,
                    "reflect_input": True,
                },
            ),
        ),
    )


def test_python_source_is_self_contained_and_syntax_checked(tmp_path: Path) -> None:
    artifact = generate_python(_fixed_spec(), tmp_path)
    source = artifact.path.read_text(encoding="utf-8")

    ast.parse(source)
    assert artifact.path.name == "parser.py"
    assert "from wireinfer" not in source
    assert "eval(" not in source
    assert "@dataclass(frozen=True, slots=True)" in source
    assert "class TruncatedMessageError" in source
    assert "_validate_coverage" in source
    assert "GENERATOR_WARNINGS" in source


def test_kaitai_emits_constants_lengths_unknown_bytes_and_honest_warning(
    tmp_path: Path,
) -> None:
    artifact = generate_kaitai(_dynamic_crc_spec(), tmp_path)
    source = artifact.path.read_text(encoding="utf-8")

    assert "meta:" in source
    assert "endian: be" in source
    assert "contents: [0xaa, 0x55]" in source
    assert "size: (_io.size - 5)" in source
    assert "type: u2le" in source
    assert "Unresolved bytes preserved verbatim" in source
    assert "# WARNING:" in source
    assert "does not verify crc16_modbus" in source
    assert artifact.warnings


def test_wireshark_emits_ports_bounds_reassembly_unknown_and_checksum(
    tmp_path: Path,
) -> None:
    artifact = generate_wireshark(_dynamic_crc_spec(), tmp_path)
    source = artifact.path.read_text(encoding="utf-8")

    assert "Proto(" in source
    assert "ProtoField.bytes" in source
    assert "ProtoField.bool" in source
    assert ".prefs.udp_port" in source
    assert ".prefs.tcp_port" in source
    assert "pinfo.desegment_len" in source
    assert "valid_range" in source
    assert "validate_coverage" in source
    assert "crc16_modbus" in source
    assert ":le_uint()" in source
    assert "tree:add_le" in source


def test_unsupported_expression_is_rejected_before_output(tmp_path: Path) -> None:
    spec = ProtocolSpec(
        "unsupported",
        FramingSpec(FramingKind.DATAGRAM),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("length", FieldRole.LENGTH, 0, 1, data_type="uint8"),
                    FieldSpec("unknown", FieldRole.UNKNOWN, 1, "len(message)"),
                ),
                size_expression="message_length",
            ),
        ),
    )
    report = check_capabilities(spec, GenerationTarget.PYTHON)

    assert not report.supported
    assert any("only integers" in error for error in report.errors)
    with pytest.raises(GenerationError, match="cannot generate python"):
        generate_python(spec, tmp_path / "not-created")
    assert not (tmp_path / "not-created").exists()


def test_kaitai_rejects_masked_match_instead_of_claiming_success(
    tmp_path: Path,
) -> None:
    base = _fixed_spec()
    message = base.message_types[0]
    masked = MessageTypeSpec(
        message.name,
        (MatchRule(1, b"\x01", mask=b"\x0f"),),
        message.fields,
        fixed_size=message.fixed_size,
    )
    spec = ProtocolSpec(
        base.protocol_name,
        base.framing,
        (masked,),
        byte_order=base.byte_order,
        checksum_definitions=base.checksum_definitions,
    )

    report = check_capabilities(spec, "kaitai")
    assert not report.supported
    assert any("masked match" in error for error in report.errors)
    with pytest.raises(GenerationError, match="kaitai-mask"):
        generate_kaitai(spec, tmp_path / "not-created")
    assert not (tmp_path / "not-created").exists()


def test_generate_all_preflights_targets_before_creating_partial_output(
    tmp_path: Path,
) -> None:
    base = _fixed_spec()
    message = base.message_types[0]
    spec = ProtocolSpec(
        base.protocol_name,
        base.framing,
        (
            MessageTypeSpec(
                message.name,
                (MatchRule(1, b"\x01", mask=b"\x0f"),),
                message.fields,
                fixed_size=message.fixed_size,
            ),
        ),
        byte_order=base.byte_order,
        checksum_definitions=base.checksum_definitions,
    )

    with pytest.raises(GenerationError):
        generate_all(spec, tmp_path / "generated")
    assert not (tmp_path / "generated").exists()


def test_unresolved_integer_endian_is_preserved_as_bytes_with_warning(
    tmp_path: Path,
) -> None:
    spec = ProtocolSpec(
        "raw integer",
        FramingSpec(FramingKind.FIXED_LENGTH, fixed_size=3),
        (
            MessageTypeSpec(
                "message",
                (),
                (
                    FieldSpec("magic", FieldRole.MAGIC, 0, 1, constant=b"\xaa"),
                    FieldSpec(
                        "measurement",
                        FieldRole.INTEGER,
                        1,
                        2,
                        data_type="bytes",
                    ),
                ),
                fixed_size=3,
            ),
        ),
        byte_order=ByteOrder.UNKNOWN,
    )

    report = check_capabilities(spec, "python")
    assert report.supported
    assert any("preserves raw bytes" in warning for warning in report.warnings)
    source = generate_python(spec, tmp_path).path.read_text(encoding="utf-8")
    assert "measurement: bytes" in source
    assert "_value_measurement = _chunk_measurement" in source
