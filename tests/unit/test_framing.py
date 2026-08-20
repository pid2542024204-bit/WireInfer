from __future__ import annotations

import pytest

from wireinfer.config import InferenceConfig
from wireinfer.errors import InferenceError, ResourceLimitError
from wireinfer.framing import infer_framing
from wireinfer.framing.fixed import infer_fixed_lengths
from wireinfer.framing.length_field import infer_length_fields
from wireinfer.framing.syncword import discover_sync_words, infer_sync_words


def _fixed_frames(count: int = 8) -> list[bytes]:
    return [b"\xaa\x55" + bytes((index, index ^ 0x5A, 0x00, 0x00)) for index in range(count)]


def _variable_frames(count: int = 8) -> list[bytes]:
    frames = []
    for index in range(count):
        payload = bytes((index,)) * (2 + index % 4)
        total = 2 + 1 + 1 + len(payload) + 1
        body = b"\xd3\x91" + bytes((total, index)) + payload
        frames.append(body + bytes((sum(body) & 0xFF,)))
    return frames


def test_fixed_length_candidate_recovers_true_boundaries() -> None:
    frames = _fixed_frames()
    stream = b"".join(frames)

    candidates = infer_fixed_lengths(stream)
    matching = [item for item in candidates if item.parameters["frame_length"] == len(frames[0])]

    assert matching
    assert matching[0].extract(stream) == tuple(frames)
    assert matching[0].score_components["common_prefix_width"] == 2.0


def test_sync_word_candidate_retains_leading_noise() -> None:
    frames = _variable_frames()
    stream = b"noise" + b"".join(frames)

    words = discover_sync_words(stream)
    candidates = infer_sync_words(stream)

    assert any(word.value == b"\xd3\x91" for word in words)
    match = next(item for item in candidates if item.parameters["sync_word"] == "d391")
    assert match.extract(stream) == tuple(frames)
    assert [(item.start, item.end) for item in match.unexplained] == [(0, 5)]


def test_length_field_search_finds_big_endian_total_length() -> None:
    frames = _variable_frames()
    stream = b"".join(frames)

    candidates = infer_length_fields(stream)
    match = next(
        item
        for item in candidates
        if item.parameters["field_offset"] == 2
        and item.parameters["field_width"] == 1
        and item.parameters["length_adjustment"] == 0
        and item.parameters["sync_word"] == "d391"
    )

    assert match.extract(stream) == tuple(frames)
    assert match.score_components["valid_frame_ratio"] == 1.0


def test_length_field_payload_plus_constant_and_little_endian() -> None:
    frames = []
    for index, payload_size in enumerate((2, 5, 3, 7, 4)):
        payload = bytes((index + 1,)) * payload_size
        frames.append(b"\xfa\xce" + payload_size.to_bytes(2, "little") + payload + b"\x00")
    stream = b"".join(frames)

    candidates = infer_length_fields(stream)
    match = next(
        item
        for item in candidates
        if item.parameters["field_offset"] == 2
        and item.parameters["field_width"] == 2
        and item.parameters["endian"] == "little"
        and item.parameters["length_adjustment"] == 5
        and item.parameters["sync_word"] == "face"
    )

    assert match.extract(stream) == tuple(frames)


def test_corrupt_length_is_rejected_and_later_sync_frames_recovered() -> None:
    frames = _variable_frames()
    damaged = bytearray(frames[3])
    damaged[2] = 250
    stream = b"".join((*frames[:3], bytes(damaged), *frames[4:]))

    candidates = infer_length_fields(stream)
    match = next(
        item
        for item in candidates
        if item.parameters["field_offset"] == 2
        and item.parameters["field_width"] == 1
        and item.parameters["length_adjustment"] == 0
        and item.parameters["sync_word"] == "d391"
    )

    assert len(match.frames) == len(frames) - 1
    assert match.score_components["valid_frame_ratio"] < 1.0
    assert any("rejected 1" in warning for warning in match.warnings)


def test_engine_is_ranked_deterministic_and_honors_limits() -> None:
    stream = b"".join(_variable_frames())
    config = InferenceConfig(max_framing_candidates=7)

    first = infer_framing(stream, config)
    second = infer_framing(stream, config)

    assert first == second
    assert 1 < len(first) <= 7
    assert [item.score for item in first] == sorted((item.score for item in first), reverse=True)
    with pytest.raises(ResourceLimitError, match="max_total_bytes"):
        infer_framing(stream, InferenceConfig(max_total_bytes=4))


def test_empty_stream_has_actionable_error() -> None:
    with pytest.raises(InferenceError, match="empty byte stream"):
        infer_framing(b"")
