"""Deterministic noise, loss, duplication, truncation, and checksum corruption."""

from __future__ import annotations

import random

from wireinfer.synthetic.definitions import GeneratedDataset


def insert_stream_noise(
    dataset: GeneratedDataset,
    *,
    seed: int,
    probability: float = 0.01,
    max_run: int = 2,
) -> GeneratedDataset:
    """Insert non-magic noise between frames while updating exact truth ranges."""

    if not 0.0 <= probability <= 1.0 or max_run <= 0:
        raise ValueError("invalid noise settings")
    randomizer = random.Random(seed)
    stream = bytearray()
    ranges: list[tuple[int, int]] = []
    inserted = 0
    for index, message in enumerate(dataset.messages):
        if index and randomizer.random() < probability:
            width = randomizer.randint(1, max_run)
            for _ in range(width):
                value = randomizer.randrange(256)
                while bytes((value,)) == dataset.protocol.magic[:1]:
                    value = randomizer.randrange(256)
                stream.append(value)
            inserted += width
        start = len(stream)
        stream.extend(message)
        ranges.append((start, len(stream)))
    warnings = dataset.warnings
    if inserted:
        warnings += (f"inserted {inserted} inter-frame noise byte(s)",)
    return GeneratedDataset(
        protocol=dataset.protocol,
        messages=dataset.messages,
        message_types=dataset.message_types,
        valid=dataset.valid,
        stream=bytes(stream),
        stream_ranges=tuple(ranges),
        warnings=warnings,
    )


def insert_stream_noise_ratio(
    dataset: GeneratedDataset,
    *,
    seed: int,
    byte_ratio: float = 0.01,
    max_run: int = 1,
) -> GeneratedDataset:
    """Insert a deterministic byte budget between frames.

    Unlike :func:`insert_stream_noise`, whose probability is per frame
    boundary, this helper targets a byte-level ratio. It is useful for
    quantitative acceptance runs where the realized corruption rate must be
    reported rather than inferred from a Bernoulli parameter.
    """

    if not 0.0 <= byte_ratio <= 1.0 or max_run <= 0:
        raise ValueError("invalid byte-level noise settings")
    boundary_count = max(len(dataset.messages) - 1, 0)
    target_bytes = max(1, int(len(dataset.stream) * byte_ratio)) if byte_ratio > 0.0 else 0
    if target_bytes > boundary_count * max_run:
        raise ValueError(
            "requested byte-level noise exceeds the available inter-frame run capacity"
        )
    randomizer = random.Random(seed)
    boundaries = list(range(1, len(dataset.messages)))
    widths = {boundary: 0 for boundary in boundaries}
    remaining = target_bytes
    while remaining:
        randomizer.shuffle(boundaries)
        for boundary in boundaries:
            if remaining == 0:
                break
            if widths[boundary] >= max_run:
                continue
            widths[boundary] += 1
            remaining -= 1

    stream = bytearray()
    ranges: list[tuple[int, int]] = []
    for index, message in enumerate(dataset.messages):
        for _ in range(widths.get(index, 0)):
            value = randomizer.randrange(256)
            while bytes((value,)) == dataset.protocol.magic[:1]:
                value = randomizer.randrange(256)
            stream.append(value)
        start = len(stream)
        stream.extend(message)
        ranges.append((start, len(stream)))
    warnings = dataset.warnings
    if target_bytes:
        realized = target_bytes / len(dataset.stream)
        warnings += (
            f"inserted {target_bytes} inter-frame noise byte(s) "
            f"({realized:.4%} of clean stream bytes)",
        )
    return GeneratedDataset(
        protocol=dataset.protocol,
        messages=dataset.messages,
        message_types=dataset.message_types,
        valid=dataset.valid,
        stream=bytes(stream),
        stream_ranges=tuple(ranges),
        warnings=warnings,
    )


def corrupt_messages(
    dataset: GeneratedDataset,
    *,
    seed: int,
    probability: float = 0.01,
) -> GeneratedDataset:
    """Flip a bounded payload/checksum bit and retain validity ground truth."""

    if not 0.0 <= probability <= 1.0:
        raise ValueError("corruption probability must be between 0 and 1")
    randomizer = random.Random(seed)
    messages: list[bytes] = []
    valid = list(dataset.valid)
    changed = 0
    for index, original in enumerate(dataset.messages):
        if randomizer.random() >= probability:
            messages.append(original)
            continue
        corrupted = bytearray(original)
        offset = randomizer.randrange(max(len(dataset.protocol.magic), 1), len(corrupted))
        corrupted[offset] ^= 1 << randomizer.randrange(8)
        messages.append(bytes(corrupted))
        valid[index] = False
        changed += 1
    stream = b"".join(messages)
    ranges: list[tuple[int, int]] = []
    cursor = 0
    for encoded in messages:
        ranges.append((cursor, cursor + len(encoded)))
        cursor += len(encoded)
    warnings = dataset.warnings
    if changed:
        warnings += (f"corrupted {changed} message(s)",)
    return GeneratedDataset(
        protocol=dataset.protocol,
        messages=tuple(messages),
        message_types=dataset.message_types,
        valid=tuple(valid),
        stream=stream,
        stream_ranges=tuple(ranges),
        warnings=warnings,
    )


def drop_and_duplicate(
    dataset: GeneratedDataset,
    *,
    seed: int,
    drop_probability: float = 0.01,
    duplicate_probability: float = 0.01,
) -> GeneratedDataset:
    """Model missing and repeated observations without relying on fixture names."""

    if not 0.0 <= drop_probability <= 1.0 or not 0.0 <= duplicate_probability <= 1.0:
        raise ValueError("drop and duplicate probabilities must be between 0 and 1")
    randomizer = random.Random(seed)
    messages: list[bytes] = []
    types: list[int] = []
    valid: list[bool] = []
    dropped = 0
    duplicated = 0
    for message, message_type, is_valid in zip(
        dataset.messages, dataset.message_types, dataset.valid, strict=True
    ):
        if randomizer.random() < drop_probability:
            dropped += 1
            continue
        messages.append(message)
        types.append(message_type)
        valid.append(is_valid)
        if randomizer.random() < duplicate_probability:
            messages.append(message)
            types.append(message_type)
            valid.append(is_valid)
            duplicated += 1
    if not messages:
        raise ValueError("corruption settings removed every sample")
    stream = b"".join(messages)
    ranges: list[tuple[int, int]] = []
    cursor = 0
    for message in messages:
        ranges.append((cursor, cursor + len(message)))
        cursor += len(message)
    warnings = (
        *dataset.warnings,
        f"dropped {dropped} message(s) and duplicated {duplicated} message(s)",
    )
    return GeneratedDataset(
        protocol=dataset.protocol,
        messages=tuple(messages),
        message_types=tuple(types),
        valid=tuple(valid),
        stream=stream,
        stream_ranges=tuple(ranges),
        warnings=warnings,
    )
