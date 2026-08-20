"""Randomized synthetic protocol families with machine-readable ground truth."""

from wireinfer.synthetic.corruption import (
    corrupt_messages,
    drop_and_duplicate,
    insert_stream_noise,
    insert_stream_noise_ratio,
)
from wireinfer.synthetic.definitions import (
    GeneratedDataset,
    GroundTruthField,
    SyntheticProtocol,
)
from wireinfer.synthetic.generator import (
    generate_fixed_telemetry,
    generate_mixed_message_protocol,
    generate_variable_sensor_frame,
)

__all__ = [
    "GeneratedDataset",
    "GroundTruthField",
    "SyntheticProtocol",
    "corrupt_messages",
    "drop_and_duplicate",
    "generate_fixed_telemetry",
    "generate_mixed_message_protocol",
    "generate_variable_sensor_frame",
    "insert_stream_noise",
    "insert_stream_noise_ratio",
]
