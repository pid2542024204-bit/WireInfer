"""Deterministic randomized implementations of the three supported protocol families."""

from __future__ import annotations

import random
from collections.abc import Callable

from wireinfer.config import ByteOrderName
from wireinfer.inference.checksums import ALGORITHMS
from wireinfer.synthetic.definitions import GeneratedDataset, GroundTruthField, SyntheticProtocol


def _algorithm(name: str) -> Callable[[bytes], int]:
    selected = next(item for item in ALGORITHMS if item.name == name)
    return selected.calculate


def _magic(randomizer: random.Random) -> bytes:
    width = randomizer.randint(1, 3)
    # Avoid 0x00/0xff-only magic because those are indistinguishable from common padding.
    return bytes(randomizer.randint(1, 254) for _ in range(width))


def _join_messages(messages: list[bytes]) -> tuple[bytes, tuple[tuple[int, int], ...]]:
    stream = bytearray()
    ranges: list[tuple[int, int]] = []
    for message in messages:
        start = len(stream)
        stream.extend(message)
        ranges.append((start, len(stream)))
    return bytes(stream), tuple(ranges)


def generate_fixed_telemetry(seed: int = 0, count: int = 64) -> GeneratedDataset:
    """Generate fixed frames with magic, type, counter, integer, payload, and 8-bit check."""

    if count < 4:
        raise ValueError("fixed telemetry requires at least four samples")
    randomizer = random.Random(seed)
    magic = _magic(randomizer)
    byte_order: ByteOrderName = randomizer.choice(("big", "little"))
    counter_width = randomizer.choice((1, 2))
    payload_width = randomizer.randint(2, 8)
    checksum_name = randomizer.choice(("xor8", "crc8", "crc8_maxim"))
    calculate = _algorithm(checksum_name)
    counter_start = randomizer.randrange(1 << (8 * counter_width))
    type_values = randomizer.sample(range(1, 240), 2)
    messages: list[bytes] = []
    message_types: list[int] = []
    for index in range(count):
        message_type = type_values[index % 2]
        counter = (counter_start + index) % (1 << (8 * counter_width))
        reading = randomizer.randint(0, 60_000)
        payload = randomizer.randbytes(payload_width)
        body = (
            magic
            + bytes((message_type,))
            + counter.to_bytes(counter_width, byte_order)
            + reading.to_bytes(2, byte_order)
            + payload
        )
        messages.append(body + bytes((calculate(body),)))
        message_types.append(message_type)
    type_offset = len(magic)
    counter_offset = type_offset + 1
    integer_offset = counter_offset + counter_width
    payload_offset = integer_offset + 2
    checksum_offset = payload_offset + payload_width
    fields = (
        GroundTruthField("magic", "magic", 0, len(magic), metadata={"value": magic.hex()}),
        GroundTruthField("message_type", "message_type", type_offset, 1),
        GroundTruthField("counter", "counter", counter_offset, counter_width, byte_order),
        GroundTruthField("value", "integer", integer_offset, 2, byte_order),
        GroundTruthField("payload", "payload", payload_offset, payload_width),
        GroundTruthField(
            "checksum",
            "checksum",
            checksum_offset,
            1,
            metadata={"algorithm": checksum_name},
        ),
    )
    protocol = SyntheticProtocol(
        family="FixedTelemetry",
        name=f"fixed_telemetry_{seed}",
        magic=magic,
        byte_order=byte_order,
        framing={"kind": "fixed_length", "frame_size": len(messages[0])},
        message_fields={value: fields for value in type_values},
        checksum_algorithm=checksum_name,
        seed=seed,
    )
    stream, ranges = _join_messages(messages)
    return GeneratedDataset(
        protocol=protocol,
        messages=tuple(messages),
        message_types=tuple(message_types),
        valid=(True,) * count,
        stream=stream,
        stream_ranges=ranges,
    )


def generate_variable_sensor_frame(seed: int = 0, count: int = 64) -> GeneratedDataset:
    """Generate sync/length frames with counters, ASCII labels, payloads, and CRC-16."""

    if count < 4:
        raise ValueError("variable sensor frames require at least four samples")
    randomizer = random.Random(seed)
    magic = _magic(randomizer)
    byte_order: ByteOrderName = randomizer.choice(("big", "little"))
    length_width = randomizer.choice((1, 2))
    counter_width = randomizer.choice((1, 2))
    checksum_name = randomizer.choice(("crc16_ccitt_false", "crc16_modbus"))
    calculate = _algorithm(checksum_name)
    stored_endian: ByteOrderName = randomizer.choice(("big", "little"))
    counter_start = randomizer.randrange(1 << (8 * counter_width))
    labels = (b"TEMP", b"PRES", b"FLOW")
    message_type = randomizer.randint(1, 239)
    messages: list[bytes] = []
    for index in range(count):
        counter = (counter_start + index) % (1 << (8 * counter_width))
        payload = randomizer.randbytes(randomizer.randint(1, 12))
        prefix = (
            magic
            + bytes(length_width)
            + bytes((message_type,))
            + counter.to_bytes(counter_width, byte_order)
            + labels[index % len(labels)]
        )
        total_length = len(prefix) + len(payload) + 2
        if total_length >= 1 << (8 * length_width):
            raise AssertionError("generator selected an insufficient length width")
        body = (
            magic
            + total_length.to_bytes(length_width, byte_order)
            + bytes((message_type,))
            + counter.to_bytes(counter_width, byte_order)
            + labels[index % len(labels)]
            + payload
        )
        checksum = calculate(body).to_bytes(2, stored_endian)
        messages.append(body + checksum)
    length_offset = len(magic)
    type_offset = length_offset + length_width
    counter_offset = type_offset + 1
    string_offset = counter_offset + counter_width
    payload_offset = string_offset + 4
    fields = (
        GroundTruthField("magic", "magic", 0, len(magic), metadata={"value": magic.hex()}),
        GroundTruthField("length", "length", length_offset, length_width, byte_order),
        GroundTruthField("message_type", "message_type", type_offset, 1),
        GroundTruthField("counter", "counter", counter_offset, counter_width, byte_order),
        GroundTruthField("label", "string", string_offset, 4),
        GroundTruthField("payload", "payload", payload_offset, "message_length - 2"),
        GroundTruthField(
            "checksum",
            "checksum",
            "message_length - 2",
            2,
            stored_endian,
            {"algorithm": checksum_name},
        ),
    )
    protocol = SyntheticProtocol(
        family="VariableSensorFrame",
        name=f"variable_sensor_{seed}",
        magic=magic,
        byte_order=byte_order,
        framing={
            "kind": "length_prefixed",
            "length_field_offset": length_offset,
            "length_field_size": length_width,
            "length_adjustment": 0,
            "stored_endian": byte_order,
        },
        message_fields={message_type: fields},
        checksum_algorithm=checksum_name,
        seed=seed,
    )
    stream, ranges = _join_messages(messages)
    return GeneratedDataset(
        protocol=protocol,
        messages=tuple(messages),
        message_types=(message_type,) * count,
        valid=(True,) * count,
        stream=stream,
        stream_ranges=ranges,
    )


def generate_mixed_message_protocol(seed: int = 0, count: int = 72) -> GeneratedDataset:
    """Generate three interleaved types with distinct structures and shared framing."""

    if count < 9:
        raise ValueError("mixed protocols require at least nine samples")
    randomizer = random.Random(seed)
    magic = _magic(randomizer)
    byte_order: ByteOrderName = randomizer.choice(("big", "little"))
    checksum_name = randomizer.choice(("xor8", "crc8"))
    calculate = _algorithm(checksum_name)
    type_values = tuple(randomizer.sample(range(1, 240), 3))
    counter_start = randomizer.randrange(256)
    messages: list[bytes] = []
    message_types: list[int] = []
    for index in range(count):
        kind_index = index % 3
        message_type = type_values[kind_index]
        counter = (counter_start + index) % 256
        if kind_index == 0:
            payload = randomizer.randint(0, 65_535).to_bytes(2, byte_order) + b"\x00\x00"
        elif kind_index == 1:
            word = randomizer.choice((b"OPEN", b"CLOS", b"IDLE"))
            payload = word + randomizer.randbytes(2)
        else:
            enum = randomizer.choice((1, 2, 4))
            payload = bytes((enum,)) + randomizer.randrange(1 << 32).to_bytes(4, byte_order)
            payload += randomizer.randbytes(randomizer.randint(1, 4))
        total_length = len(magic) + 1 + 1 + 1 + len(payload) + 1
        body = magic + bytes((total_length, message_type, counter)) + payload
        messages.append(body + bytes((calculate(body),)))
        message_types.append(message_type)
    prefix_fields = (
        GroundTruthField("magic", "magic", 0, len(magic), metadata={"value": magic.hex()}),
        GroundTruthField("length", "length", len(magic), 1, "big"),
        GroundTruthField("message_type", "message_type", len(magic) + 1, 1),
        GroundTruthField("counter", "counter", len(magic) + 2, 1, "big"),
    )
    payload_offset = len(magic) + 3
    type_fields = {
        type_values[0]: (
            *prefix_fields,
            GroundTruthField("value", "integer", payload_offset, 2, byte_order),
            GroundTruthField("padding", "padding", payload_offset + 2, 2),
            GroundTruthField(
                "checksum", "checksum", payload_offset + 4, 1, metadata={"algorithm": checksum_name}
            ),
        ),
        type_values[1]: (
            *prefix_fields,
            GroundTruthField("state", "string", payload_offset, 4),
            GroundTruthField("payload", "payload", payload_offset + 4, 2),
            GroundTruthField(
                "checksum", "checksum", payload_offset + 6, 1, metadata={"algorithm": checksum_name}
            ),
        ),
        type_values[2]: (
            *prefix_fields,
            GroundTruthField("mode", "enum", payload_offset, 1),
            GroundTruthField("value", "integer", payload_offset + 1, 4, byte_order),
            GroundTruthField("payload", "payload", payload_offset + 5, "message_length - 1"),
            GroundTruthField(
                "checksum",
                "checksum",
                "message_length - 1",
                1,
                metadata={"algorithm": checksum_name},
            ),
        ),
    }
    protocol = SyntheticProtocol(
        family="MixedMessageProtocol",
        name=f"mixed_messages_{seed}",
        magic=magic,
        byte_order=byte_order,
        framing={
            "kind": "length_prefixed",
            "length_field_offset": len(magic),
            "length_field_size": 1,
            "length_adjustment": 0,
            "stored_endian": "big",
        },
        message_fields=type_fields,
        checksum_algorithm=checksum_name,
        seed=seed,
    )
    stream, ranges = _join_messages(messages)
    return GeneratedDataset(
        protocol=protocol,
        messages=tuple(messages),
        message_types=tuple(message_types),
        valid=(True,) * count,
        stream=stream,
        stream_ranges=ranges,
    )
