from __future__ import annotations

from itertools import pairwise

import pytest

from wireinfer.alignment import progressive_align
from wireinfer.inference.boundaries import complete_field_ranges, propose_boundaries
from wireinfer.inference.checksums import (
    crc,
    detect_checksums,
    fletcher16,
    sum8,
    twos_complement_sum8,
    xor8,
)
from wireinfer.inference.constants import detect_constants
from wireinfer.inference.counters import detect_counters
from wireinfer.inference.entropy import adjacent_covariance, column_profiles, shannon_entropy
from wireinfer.inference.enums import detect_enums
from wireinfer.inference.integers import detect_integers
from wireinfer.inference.lengths import detect_length_fields
from wireinfer.inference.padding import detect_padding
from wireinfer.inference.strings import detect_strings
from wireinfer.inference.timestamps import detect_timestamps


def _sensor_messages(count: int = 12) -> list[bytes]:
    names = (b"FAN", b"PMP", b"VAL")
    output = []
    for index in range(count):
        payload = bytes((0x90 + index,)) * (index % 3)
        body = (
            b"\xaa\x55"
            + b"\x00"
            + bytes((index % 3 + 1, index))
            + (1000 + index * 7).to_bytes(2, "big")
            + names[index % 3]
            + payload
        )
        body = body[:2] + bytes((len(body) + 1,)) + body[3:]
        output.append(body + bytes((xor8(body),)))
    return output


def test_checksum_reference_vectors() -> None:
    data = b"123456789"

    assert sum8(data) == 221
    assert xor8(data) == 49
    assert twos_complement_sum8(data) == 35
    assert fletcher16(data) == 0x1EDE
    assert (
        crc(
            data,
            width=8,
            polynomial=0x07,
            init=0,
            xorout=0,
            reflect_input=False,
        )
        == 0xF4
    )
    assert (
        crc(
            data,
            width=8,
            polynomial=0x31,
            init=0,
            xorout=0,
            reflect_input=True,
        )
        == 0xA1
    )
    assert (
        crc(
            data,
            width=16,
            polynomial=0x1021,
            init=0xFFFF,
            xorout=0,
            reflect_input=False,
        )
        == 0x29B1
    )
    assert (
        crc(
            data,
            width=16,
            polynomial=0x8005,
            init=0,
            xorout=0,
            reflect_input=True,
        )
        == 0xBB3D
    )
    assert (
        crc(
            data,
            width=16,
            polynomial=0x8005,
            init=0xFFFF,
            xorout=0,
            reflect_input=True,
        )
        == 0x4B37
    )


def test_entropy_profiles_measure_stability_variation_and_covariance() -> None:
    messages = _sensor_messages()
    profiles = column_profiles(messages)

    assert shannon_entropy(b"\x00" * 8) == 0.0
    assert shannon_entropy(bytes(range(8))) == 3.0
    assert profiles[0].majority_ratio == 1.0
    assert profiles[4].distinct_values == len(messages)
    assert 0.0 <= adjacent_covariance(messages, 4) <= 1.0


def test_semantic_detectors_recover_supported_sensor_fields() -> None:
    messages = _sensor_messages()

    constants = detect_constants(messages)
    lengths = detect_length_fields(messages)
    counters = detect_counters(messages)
    enums = detect_enums(messages, cluster_labels=[index % 3 for index in range(len(messages))])
    strings = detect_strings(messages)
    checksums = detect_checksums(messages)

    assert any(item.role == "magic" and (item.start, item.end) == (0, 2) for item in constants)
    assert any(
        item.start == 2
        and item.hypothesis["relation"] == "total_frame_length"
        and item.hypothesis["adjustment"] == 0
        for item in lengths
    )
    assert any(item.start == 4 and item.hypothesis["step"] == 1 for item in counters)
    assert any(item.start == 3 and item.role == "message_type" for item in enums)
    assert any(item.start <= 7 and item.end >= 10 for item in strings)
    assert any(
        item.hypothesis["algorithm"] == "xor8"
        and item.hypothesis["covered_range"]["start"] == 0
        and not item.hypothesis["failed_samples"]
        for item in checksums
    )


def test_corrupted_checksum_is_reported_not_discarded() -> None:
    messages = _sensor_messages()
    damaged = bytearray(messages[5])
    damaged[-1] ^= 0x80
    messages[5] = bytes(damaged)

    match = next(
        item
        for item in detect_checksums(messages)
        if item.hypothesis["algorithm"] == "xor8" and item.hypothesis["covered_range"]["start"] == 0
    )

    assert match.hypothesis["failed_samples"] == [5]
    assert match.coverage == 1.0
    assert "1 damaged" in match.warnings[0]


def test_padding_timestamp_and_integer_candidates_remain_explicit_hypotheses() -> None:
    base_timestamp = 1_900_000_000
    messages = [
        b"\x42\x01"
        + (base_timestamp + index).to_bytes(4, "big")
        + bytes((index,))
        + b"\x00\x00\x00"
        for index in range(8)
    ]

    padding = detect_padding(messages)
    timestamps = detect_timestamps(messages)
    integers = detect_integers(messages, [(1, 2), (2, 6), (6, 7)])

    assert any((item.start, item.end) == (7, 10) and item.role == "padding" for item in padding)
    timestamp = next(
        item
        for item in timestamps
        if (item.start, item.end) == (2, 6) and item.hypothesis["format"] == "unix_seconds"
    )
    assert timestamp.warnings
    assert any(item.start == 6 and item.hypothesis["unsigned"]["maximum"] == 7 for item in integers)


def test_boundaries_cover_every_byte_once_without_overlap() -> None:
    messages = _sensor_messages()
    semantic = (
        *detect_constants(messages),
        *detect_length_fields(messages),
        *detect_checksums(messages),
    )
    boundaries = propose_boundaries(messages, semantic)
    ranges = complete_field_ranges(max(map(len, messages)), boundaries)

    assert ranges[0][0] == 0
    assert ranges[-1][1] == max(map(len, messages))
    assert all(left_end == right_start for (_, left_end), (right_start, _) in pairwise(ranges))
    assert sum(end - start for start, end in ranges) == max(map(len, messages))


def test_boundaries_project_alignment_entropy_and_gap_evidence() -> None:
    messages = [b"\xaa" + bytes((index,)) + b"\x55" + b"x" * (index % 3) for index in range(12)]
    alignment = progressive_align(messages)

    boundaries = propose_boundaries(messages, alignment=alignment)

    signals = {signal for boundary in boundaries for signal in boundary.signals}
    assert "alignment gap-ratio transition" in signals
    assert any(signal.startswith("aligned-column entropy") for signal in signals)
    with pytest.raises(ValueError, match="one row for every sample"):
        propose_boundaries(messages[:-1], alignment=alignment)
