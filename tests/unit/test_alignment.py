from __future__ import annotations

import random
from dataclasses import dataclass

import pytest

from wireinfer.alignment import (
    AlignmentLimitError,
    AlignmentScoring,
    needleman_wunsch,
    progressive_align,
)


@dataclass
class SampleLike:
    raw: bytes


def test_needleman_wunsch_is_byte_exact_and_deterministic() -> None:
    expected_a = (0x41, None, 0x42, 0x00)
    expected_b = (0x41, 0x58, 0x42, 0x00)

    first = needleman_wunsch(b"AB\x00", b"AXB\x00")
    second = needleman_wunsch(b"AB\x00", b"AXB\x00")

    assert first == second
    assert first.aligned_a == expected_a
    assert first.aligned_b == expected_b
    assert first.operations == ("=", "I", "=", "=")
    assert first.score == 4.0
    assert first.matches == 3
    assert first.gaps == 1
    assert first.identity == 1.0


def test_needleman_wunsch_accepts_sample_raw_and_configurable_scores() -> None:
    result = needleman_wunsch(
        SampleLike(b"\x01\x02"),
        SampleLike(b"\x01\x03"),
        scoring=AlignmentScoring(match=3, mismatch=-4, gap=-5),
    )

    assert result.aligned_a == (1, 2)
    assert result.aligned_b == (1, 3)
    assert result.score == -1.0
    assert result.mismatches == 1
    assert result.normalized_distance == 0.5


def test_pairwise_cell_budget_is_checked_before_alignment() -> None:
    with pytest.raises(AlignmentLimitError, match="16 cells"):
        needleman_wunsch(b"abc", b"xyz", max_cells=15)


def test_progressive_alignment_samples_then_maps_all_rows() -> None:
    messages = [SampleLike(b"ABC"), SampleLike(b"AXBC"), SampleLike(b"AB")]

    result = progressive_align(messages, sample_size=2)

    assert result.representative_index == 0
    assert result.sampled_indices == (0, 2)
    assert result.mapped_indices == (1,)
    assert result.was_sampled
    assert result.sample_count == 3
    assert {len(row) for row in result.rows} == {4}
    assert result.rows == (
        (0x41, None, 0x42, 0x43),
        (0x41, 0x58, 0x42, 0x43),
        (0x41, None, 0x42, None),
    )
    assert len(result.gap_fractions) == result.column_count
    assert result.to_dict()["mapped_indices"] == [1]


def test_progressive_alignment_is_deterministic_with_explicit_representative() -> None:
    messages = [b"\xaa\x01x", b"\xaa\x01xy", b"\xaa\x01"]

    first = progressive_align(messages, representative_index=1)
    second = progressive_align(messages, representative_index=1)

    assert first == second
    assert first.representative_index == 1
    assert {len(row) for row in first.rows} == {4}


def test_progressive_alignment_enforces_length_and_total_cell_guards() -> None:
    with pytest.raises(AlignmentLimitError, match="length ratio"):
        progressive_align([b"", b"abc"], max_length_ratio=2)

    with pytest.raises(AlignmentLimitError, match="max_total_cells"):
        progressive_align(
            [b"abcd", b"abce", b"abcf"],
            max_total_cells=30,
        )


def test_progressive_empty_input_is_structured() -> None:
    result = progressive_align([])

    assert result.rows == ()
    assert result.consensus == ()
    assert result.representative_index is None


def test_randomized_alignment_preserves_every_input_byte() -> None:
    rng = random.Random(0xA11C)
    for _ in range(50):
        first = bytes(rng.randrange(256) for _ in range(rng.randrange(13)))
        second = bytes(rng.randrange(256) for _ in range(rng.randrange(13)))

        result = needleman_wunsch(first, second)

        assert bytes(value for value in result.aligned_a if value is not None) == first
        assert bytes(value for value in result.aligned_b if value is not None) == second
        assert result == needleman_wunsch(first, second)


def test_randomized_progressive_rows_round_trip_original_samples() -> None:
    rng = random.Random(0xC37E)
    messages = tuple(
        bytes(rng.randrange(256) for _ in range(rng.randrange(3, 9))) for _ in range(12)
    )

    result = progressive_align(messages, sample_size=5)

    assert result.mapped_indices
    for message, row in zip(messages, result.rows, strict=True):
        assert bytes(value for value in row if value is not None) == message
