from __future__ import annotations

import pytest

from wireinfer.framing import infer_framing
from wireinfer.synthetic.corruption import insert_stream_noise
from wireinfer.synthetic.generator import (
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)


def _metrics(dataset) -> tuple[float, float]:
    candidate = infer_framing(dataset.stream)[0]
    predicted = {(frame.start, frame.end) for frame in candidate.frames}
    truth = set(dataset.stream_ranges)
    matched = len(predicted & truth)
    return matched / len(predicted), matched / len(truth)


@pytest.mark.parametrize(
    "generator",
    [
        generate_fixed_telemetry,
        generate_variable_sensor_frame,
        generate_mixed_message_protocol,
    ],
)
@pytest.mark.parametrize("seed", range(5))
def test_randomized_clean_framing_exceeds_release_threshold(generator, seed: int) -> None:
    dataset = generator(seed=seed, count=30)

    precision, recall = _metrics(dataset)

    assert precision >= 0.98
    assert recall >= 0.98


@pytest.mark.parametrize(
    "generator",
    [
        generate_fixed_telemetry,
        generate_variable_sensor_frame,
        generate_mixed_message_protocol,
    ],
)
@pytest.mark.parametrize("seed", range(5))
def test_randomized_noisy_framing_recovers_valid_frames(generator, seed: int) -> None:
    clean = generator(seed=seed, count=30)
    noisy = insert_stream_noise(
        clean,
        seed=10_000 + seed,
        probability=0.12,
        max_run=1,
    )

    precision, recall = _metrics(noisy)

    assert precision >= 0.90
    assert recall >= 0.90
