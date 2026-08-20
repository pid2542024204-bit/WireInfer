from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from wireinfer.inference.checksums import ALGORITHMS
from wireinfer.synthetic.corruption import (
    corrupt_messages,
    drop_and_duplicate,
    insert_stream_noise,
    insert_stream_noise_ratio,
)
from wireinfer.synthetic.generator import (
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)


@given(seed=st.integers(min_value=0, max_value=2**32 - 1))
@settings(max_examples=20, deadline=None)
@pytest.mark.parametrize(
    "generator",
    [
        generate_fixed_telemetry,
        generate_variable_sensor_frame,
        generate_mixed_message_protocol,
    ],
)
def test_randomized_protocols_are_deterministic_and_checksums_are_real(
    generator, seed: int
) -> None:
    first = generator(seed=seed, count=12)
    second = generator(seed=seed, count=12)

    assert first == second
    assert first.stream == b"".join(first.messages)
    algorithm = next(item for item in ALGORITHMS if item.name == first.protocol.checksum_algorithm)
    for message in first.messages:
        width = algorithm.width
        stored_endian = "big"
        checksum_field = first.protocol.message_fields[first.message_types[0]][-1]
        if checksum_field.byte_order is not None:
            stored_endian = checksum_field.byte_order
        assert int.from_bytes(message[-width:], stored_endian) == algorithm.calculate(
            message[:-width]
        )


def test_noise_corruption_loss_and_duplication_update_truth() -> None:
    original = generate_mixed_message_protocol(seed=71, count=30)
    noisy = insert_stream_noise(original, seed=72, probability=1.0, max_run=2)
    ratio_noisy = insert_stream_noise_ratio(original, seed=72, byte_ratio=0.01)
    corrupted = corrupt_messages(original, seed=73, probability=0.5)
    reordered = drop_and_duplicate(
        original,
        seed=74,
        drop_probability=0.2,
        duplicate_probability=0.4,
    )

    assert len(noisy.stream) > len(original.stream)
    assert len(ratio_noisy.stream) - len(original.stream) == int(len(original.stream) * 0.01)
    assert all(
        noisy.stream[start:end] == message
        for message, (start, end) in zip(noisy.messages, noisy.stream_ranges, strict=True)
    )
    assert any(not flag for flag in corrupted.valid)
    assert len(reordered.messages) != len(original.messages)
    assert reordered.warnings


@pytest.mark.parametrize(
    ("byte_ratio", "max_run"),
    [(-0.1, 1), (1.1, 1), (0.01, 0), (1.0, 1)],
)
def test_byte_ratio_noise_rejects_invalid_settings(byte_ratio: float, max_run: int) -> None:
    original = generate_fixed_telemetry(seed=75, count=12)

    with pytest.raises(ValueError, match="byte-level noise"):
        insert_stream_noise_ratio(
            original,
            seed=76,
            byte_ratio=byte_ratio,
            max_run=max_run,
        )
