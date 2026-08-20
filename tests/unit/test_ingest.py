from __future__ import annotations

import socket
import struct
from dataclasses import replace

import pytest

from wireinfer.ingest import (
    InputFormat,
    InputFormatError,
    InputLimitError,
    InputLimits,
    UnsupportedCaptureError,
    detect_input_format,
    load_input,
    parse_binary,
    parse_hex_lines,
    parse_json_lines,
    parse_pcap,
    read_pcap,
)


def _ipv4_packet(payload: bytes, *, protocol: int, source: str, destination: str) -> bytes:
    total_length = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        1,
        0,
        64,
        protocol,
        0,
        socket.inet_aton(source),
        socket.inet_aton(destination),
    )
    return header + payload


def _ethernet(payload: bytes, ether_type: int = 0x0800) -> bytes:
    return b"\x00" * 6 + b"\x01" * 6 + struct.pack("!H", ether_type) + payload


def _udp_frame(
    payload: bytes,
    *,
    source: str = "192.0.2.1",
    destination: str = "198.51.100.2",
    source_port: int = 1200,
    destination_port: int = 3400,
) -> bytes:
    udp = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
    return _ethernet(_ipv4_packet(udp, protocol=17, source=source, destination=destination))


def _tcp_frame(
    payload: bytes,
    *,
    sequence: int,
    source: str = "192.0.2.1",
    destination: str = "198.51.100.2",
    source_port: int = 1200,
    destination_port: int = 3400,
) -> bytes:
    offset_and_flags = (5 << 12) | 0x018
    tcp = (
        struct.pack(
            "!HHIIHHHH",
            source_port,
            destination_port,
            sequence,
            0,
            offset_and_flags,
            8192,
            0,
            0,
        )
        + payload
    )
    return _ethernet(_ipv4_packet(tcp, protocol=6, source=source, destination=destination))


def _pcap(
    frames: list[bytes],
    *,
    endian: str = "<",
    nanoseconds: bool = False,
    link_type: int = 1,
) -> bytes:
    if (endian, nanoseconds) == ("<", False):
        magic = b"\xd4\xc3\xb2\xa1"
    elif (endian, nanoseconds) == (">", False):
        magic = b"\xa1\xb2\xc3\xd4"
    elif (endian, nanoseconds) == ("<", True):
        magic = b"\x4d\x3c\xb2\xa1"
    else:
        magic = b"\xa1\xb2\x3c\x4d"
    document = bytearray(magic)
    document.extend(struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, link_type))
    for index, frame in enumerate(frames):
        fraction = 500_000_000 if nanoseconds else 500_000
        document.extend(struct.pack(endian + "IIII", 100 + index, fraction, len(frame), len(frame)))
        document.extend(frame)
    return bytes(document)


def test_hex_lines_normalize_separators_comments_and_indices() -> None:
    samples = parse_hex_lines(["# ignored", "", "AA:55 0c # inline", "01\t02"])
    assert [sample.raw for sample in samples] == [b"\xaa\x55\x0c", b"\x01\x02"]
    assert [sample.index for sample in samples] == [0, 1]
    assert [sample.metadata["line"] for sample in samples] == [3, 4]


@pytest.mark.parametrize(
    ("line", "message"),
    [
        ("aa5", "odd number"),
        ("aa-55", "invalid hexadecimal character"),
        (":: :", "empty after removing separators"),
    ],
)
def test_hex_lines_report_specific_line_errors(line: str, message: str) -> None:
    with pytest.raises(InputFormatError, match=message) as caught:
        parse_hex_lines(["aa", line], source="capture.hex")
    assert "capture.hex:2" in str(caught.value)


def test_hex_lines_reject_empty_and_sample_count_limit() -> None:
    with pytest.raises(InputFormatError, match="contains no messages"):
        parse_hex_lines(["", "# only a comment"])
    with pytest.raises(InputLimitError, match="max_samples=1"):
        parse_hex_lines(["00", "01"], limits=InputLimits(max_samples=1))


def test_hex_lines_reject_line_and_decoded_message_limits() -> None:
    with pytest.raises(InputLimitError, match="max_line_chars=3"):
        parse_hex_lines(["00 11"], limits=InputLimits(max_line_chars=3))
    with pytest.raises(InputLimitError, match="max_sample_bytes=1"):
        parse_hex_lines(["0011"], limits=InputLimits(max_sample_bytes=1))


def test_json_lines_preserve_optional_fields_metadata_and_extras() -> None:
    samples = parse_json_lines(
        [
            '{"data":"aa:55 01","timestamp":1720000000.125,'
            '"direction":"tx","flow":"device-1","metadata":{"tag":"test"},"channel":3}'
        ]
    )
    sample = samples[0]
    assert sample.raw == b"\xaa\x55\x01"
    assert sample.timestamp == 1720000000.125
    assert sample.direction == "tx"
    assert sample.flow == "device-1"
    assert sample.metadata == {"tag": "test", "line": 1, "extra_fields": {"channel": 3}}


@pytest.mark.parametrize(
    ("record", "message"),
    [
        ("not-json", "invalid JSON"),
        ("[]", "must be an object"),
        ("{}", "missing required field 'data'"),
        ('{"data":1}', "must be a hexadecimal string"),
        ('{"data":""}', "message data is empty"),
        ('{"data":"00","timestamp":true}', "timestamp.*finite number"),
        ('{"data":"00","timestamp":NaN}', "non-standard JSON numeric constant"),
        ('{"data":"00","direction":""}', "direction.*non-empty string"),
        ('{"data":"00","metadata":[]}', "metadata.*object"),
    ],
)
def test_json_lines_reject_malformed_records_with_context(record: str, message: str) -> None:
    with pytest.raises(InputFormatError, match=message) as caught:
        parse_json_lines(["", record], source="messages.jsonl")
    assert "messages.jsonl:2" in str(caught.value)


def test_json_lines_turn_excessive_nesting_into_an_actionable_error() -> None:
    nested = "[" * 2_000 + "0" + "]" * 2_000
    with pytest.raises(InputLimitError, match="max_json_depth=64"):
        parse_json_lines([nested], source="deep.jsonl")


def test_binary_retains_unresolved_stream_and_validates_fixed_hint() -> None:
    unresolved = parse_binary(b"abcdefgh")
    assert len(unresolved) == 1
    assert unresolved[0].raw == b"abcdefgh"
    assert unresolved[0].stream_offset == 0
    assert unresolved[0].metadata["framing"] == "unresolved"

    framed = parse_binary(b"abcdefg", frame_size=3, allow_trailing=True)
    assert [sample.raw for sample in framed] == [b"abc", b"def", b"g"]
    assert [sample.stream_offset for sample in framed] == [0, 3, 6]
    assert framed[-1].metadata["truncated"] is True
    with pytest.raises(InputFormatError, match="trailing byte"):
        parse_binary(b"abcdefg", frame_size=3)


def test_binary_rejects_empty_and_resource_excess() -> None:
    with pytest.raises(InputFormatError, match="empty"):
        parse_binary(b"")
    with pytest.raises(InputLimitError, match="max_raw_stream_bytes=3"):
        parse_binary(b"1234", limits=InputLimits(max_raw_stream_bytes=3))
    with pytest.raises(InputLimitError, match="max_sample_bytes=2"):
        parse_binary(b"1234", frame_size=3, limits=InputLimits(max_sample_bytes=2))


@pytest.mark.parametrize(
    ("endian", "nanoseconds"), [("<", False), (">", False), ("<", True), (">", True)]
)
def test_pcap_extracts_udp_for_all_classic_magic_variants(endian: str, nanoseconds: bool) -> None:
    result = parse_pcap(_pcap([_udp_frame(b"payload")], endian=endian, nanoseconds=nanoseconds))
    assert len(result) == 1
    sample = result[0]
    assert sample.raw == b"payload"
    assert sample.timestamp == 100.5
    assert sample.metadata["transport"] == "udp"
    assert sample.flow.startswith("udp:")
    assert sample.direction == "192.0.2.1:1200->198.51.100.2:3400"


def test_pcap_reassembles_out_of_order_tcp_and_reports_retransmission() -> None:
    frames = [
        _tcp_frame(b"World", sequence=105),
        _tcp_frame(b"Hello", sequence=100),
        _tcp_frame(b"Hello", sequence=100),
    ]
    result = parse_pcap(_pcap(frames))
    assert [sample.raw for sample in result] == [b"HelloWorld"]
    assert result[0].stream_offset == 100
    assert result[0].metadata["segment_count"] == 3
    assert result[0].metadata["framing"] == "unresolved"
    assert any("out-of-order" in warning for warning in result.warnings)
    assert any("retransmitted" in warning for warning in result.warnings)
    stream_warnings = result[0].metadata["reassembly_warnings"]
    assert any("retransmitted" in warning for warning in stream_warnings)


def test_pcap_splits_tcp_gaps_without_fabricating_bytes() -> None:
    result = parse_pcap(_pcap([_tcp_frame(b"abc", sequence=10), _tcp_frame(b"xyz", sequence=20)]))
    assert [sample.raw for sample in result] == [b"abc", b"xyz"]
    assert [sample.stream_offset for sample in result] == [10, 20]
    assert any("missing TCP range of 7 byte" in warning for warning in result.warnings)


def test_pcap_keeps_conflicting_tcp_overlap_as_separate_samples() -> None:
    result = parse_pcap(_pcap([_tcp_frame(b"abcdef", sequence=10), _tcp_frame(b"ZZ", sequence=12)]))
    assert [sample.raw for sample in result] == [b"abcdef", b"ZZ"]
    assert any("conflicting TCP overlap" in warning for warning in result.warnings)


def test_pcap_preserves_bidirectional_flow_identity() -> None:
    result = parse_pcap(
        _pcap(
            [
                _tcp_frame(b"request", sequence=1),
                _tcp_frame(
                    b"response",
                    sequence=50,
                    source="198.51.100.2",
                    destination="192.0.2.1",
                    source_port=3400,
                    destination_port=1200,
                ),
            ]
        )
    )
    assert {sample.raw for sample in result} == {b"request", b"response"}
    assert len({sample.flow for sample in result}) == 1
    assert len({sample.direction for sample in result}) == 2


def test_pcap_reports_unsupported_or_truncated_inputs() -> None:
    with pytest.raises(UnsupportedCaptureError, match="PCAPNG"):
        parse_pcap(b"\x0a\x0d\x0d\x0a" + b"\x00" * 20)
    with pytest.raises(UnsupportedCaptureError, match="link type 101"):
        parse_pcap(_pcap([], link_type=101))
    valid = _pcap([_udp_frame(b"x")])
    with pytest.raises(InputFormatError, match="truncated captured packet"):
        parse_pcap(valid[:-1])
    with pytest.raises(InputFormatError, match=r"unrecognized.*magic"):
        parse_pcap(b"bad!" + b"\x00" * 20)


def test_pcap_limits_packet_count_flow_count_and_stream_bytes() -> None:
    two_udp = _pcap([_udp_frame(b"a"), _udp_frame(b"b")])
    with pytest.raises(InputLimitError, match="max_pcap_packets=1"):
        parse_pcap(two_udp, limits=InputLimits(max_pcap_packets=1))

    two_flows = _pcap([_udp_frame(b"a"), _udp_frame(b"b", source_port=9999)])
    with pytest.raises(InputLimitError, match="max_flows=1"):
        parse_pcap(two_flows, limits=InputLimits(max_flows=1))

    tcp = _pcap([_tcp_frame(b"abcd", sequence=1)])
    with pytest.raises(InputLimitError, match="max_tcp_stream_bytes=3"):
        parse_pcap(tcp, limits=InputLimits(max_tcp_stream_bytes=3))


def test_pcap_skips_fragmented_ipv4_with_warning_then_fails_if_no_payload() -> None:
    frame = bytearray(_udp_frame(b"data"))
    # Ethernet is 14 bytes; IPv4 flags/fragment offset lives at IP offset 6.
    struct.pack_into("!H", frame, 14 + 6, 0x2000)
    with pytest.raises(InputFormatError, match="contains no messages"):
        parse_pcap(_pcap([bytes(frame)]))


def test_file_dispatch_detects_formats_and_retains_pcap_warnings(tmp_path) -> None:
    hex_path = tmp_path / "samples.hex"
    hex_path.write_text("aa55\n", encoding="utf-8")
    assert detect_input_format(hex_path) is InputFormat.HEX_LINES
    assert load_input(hex_path)[0].raw == b"\xaa\x55"

    pcap_path = tmp_path / "capture.unknown"
    pcap_path.write_bytes(_pcap([_tcp_frame(b"a", sequence=1), _tcp_frame(b"c", sequence=3)]))
    assert detect_input_format(pcap_path) is InputFormat.PCAP
    result = read_pcap(pcap_path)
    assert [sample.raw for sample in result] == [b"a", b"c"]
    assert any("missing TCP range" in warning for warning in result.warnings)


def test_file_reading_rejects_invalid_utf8_and_file_size(tmp_path) -> None:
    path = tmp_path / "bad.hex"
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(InputFormatError, match="not valid UTF-8"):
        load_input(path, input_format="hex-lines")

    path.write_bytes(b"0011")
    with pytest.raises(InputLimitError, match="max_file_bytes=3"):
        load_input(path, input_format="hex-lines", limits=InputLimits(max_file_bytes=3))


def test_input_limits_are_immutable_and_positive() -> None:
    defaults = InputLimits()
    assert replace(defaults, max_samples=5).max_samples == 5
    with pytest.raises(ValueError, match="max_samples"):
        InputLimits(max_samples=0)
