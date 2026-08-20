"""Bounded common checksum and CRC detection."""

from __future__ import annotations

from dataclasses import dataclass

from wireinfer.config import ByteOrderName
from wireinfer.inference.common import SemanticCandidate, bounded_score, normalize_samples


def sum8(data: bytes) -> int:
    return sum(data) & 0xFF


def xor8(data: bytes) -> int:
    value = 0
    for byte in data:
        value ^= byte
    return value


def twos_complement_sum8(data: bytes) -> int:
    return (-sum(data)) & 0xFF


def fletcher16(data: bytes) -> int:
    first = 0
    second = 0
    for byte in data:
        first = (first + byte) % 255
        second = (second + first) % 255
    return (second << 8) | first


def _reflect(value: int, width: int) -> int:
    output = 0
    for _ in range(width):
        output = (output << 1) | (value & 1)
        value >>= 1
    return output


def crc(
    data: bytes,
    *,
    width: int,
    polynomial: int,
    init: int,
    xorout: int,
    reflect_input: bool,
) -> int:
    """Compute a finite, explicitly parameterized 8- or 16-bit CRC."""

    if width not in {8, 16}:
        raise ValueError("CRC width must be 8 or 16")
    mask = (1 << width) - 1
    register = init & mask
    if reflect_input:
        reflected_polynomial = _reflect(polynomial, width)
        for byte in data:
            register ^= byte
            for _ in range(8):
                register = (register >> 1) ^ reflected_polynomial if register & 1 else register >> 1
    else:
        high_bit = 1 << (width - 1)
        for byte in data:
            register ^= byte << (width - 8)
            for _ in range(8):
                register = (
                    ((register << 1) ^ polynomial) & mask
                    if register & high_bit
                    else (register << 1) & mask
                )
    return (register ^ xorout) & mask


@dataclass(frozen=True, slots=True)
class ChecksumAlgorithm:
    name: str
    width: int
    polynomial: int | None = None
    init: int | None = None
    xorout: int | None = None
    reflect_input: bool | None = None

    def calculate(self, data: bytes) -> int:
        if self.name == "sum8":
            return sum8(data)
        if self.name == "xor8":
            return xor8(data)
        if self.name == "twos_complement_sum8":
            return twos_complement_sum8(data)
        if self.name == "fletcher16":
            return fletcher16(data)
        if (
            self.polynomial is None
            or self.init is None
            or self.xorout is None
            or self.reflect_input is None
        ):
            raise ValueError(f"CRC algorithm {self.name} has incomplete parameters")
        return crc(
            data,
            width=self.width * 8,
            polynomial=self.polynomial,
            init=self.init,
            xorout=self.xorout,
            reflect_input=self.reflect_input,
        )

    def parameters(self) -> dict[str, int | bool]:
        if self.polynomial is None:
            return {}
        assert self.init is not None
        assert self.xorout is not None
        assert self.reflect_input is not None
        return {
            "polynomial": self.polynomial,
            "init": self.init,
            "xorout": self.xorout,
            "reflect_input": self.reflect_input,
        }


ALGORITHMS: tuple[ChecksumAlgorithm, ...] = (
    ChecksumAlgorithm("sum8", 1),
    ChecksumAlgorithm("xor8", 1),
    ChecksumAlgorithm("twos_complement_sum8", 1),
    ChecksumAlgorithm("crc8", 1, 0x07, 0x00, 0x00, False),
    ChecksumAlgorithm("crc8_maxim", 1, 0x31, 0x00, 0x00, True),
    ChecksumAlgorithm("crc8_sae_j1850", 1, 0x1D, 0xFF, 0xFF, False),
    ChecksumAlgorithm("crc8_autosar", 1, 0x2F, 0xFF, 0xFF, False),
    ChecksumAlgorithm("fletcher16", 2),
    ChecksumAlgorithm("crc16_ccitt_false", 2, 0x1021, 0xFFFF, 0x0000, False),
    ChecksumAlgorithm("crc16_ibm", 2, 0x8005, 0x0000, 0x0000, True),
    ChecksumAlgorithm("crc16_modbus", 2, 0x8005, 0xFFFF, 0x0000, True),
)


def detect_checksums(
    samples: object,
    *,
    max_start_offset: int = 4,
    minimum_match_ratio: float = 0.75,
    max_candidates: int = 16,
) -> tuple[SemanticCandidate, ...]:
    """Test a finite algorithm/range/endian matrix against trailing fields."""

    messages = normalize_samples(samples)
    if len(messages) < 3:
        return ()
    output: list[SemanticCandidate] = []
    for algorithm in ALGORITHMS:
        width = algorithm.width
        if any(len(message) <= width for message in messages):
            continue
        stored_endians: tuple[ByteOrderName, ...] = ("big",) if width == 1 else ("big", "little")
        maximum_start = min(max_start_offset, min(map(len, messages)) - width - 1)
        for start_offset in range(maximum_start + 1):
            calculated = [algorithm.calculate(message[start_offset:-width]) for message in messages]
            for stored_endian in stored_endians:
                stored = [
                    int.from_bytes(message[-width:], stored_endian, signed=False)
                    for message in messages
                ]
                matched = [
                    index
                    for index, (expected, observed) in enumerate(
                        zip(calculated, stored, strict=True)
                    )
                    if expected == observed
                ]
                ratio = len(matched) / len(messages)
                if ratio < minimum_match_ratio:
                    continue
                failed = [index for index in range(len(messages)) if index not in set(matched)]
                sample_support = min(len(messages) / 8.0, 1.0)
                varying_checksum = min(len(set(stored)) / min(len(stored), 4), 1.0)
                bounded_search = 1.0
                components = {
                    "matched_samples": ratio,
                    "sample_count_support": sample_support,
                    "checksum_variation": varying_checksum,
                    "bounded_known_algorithm": bounded_search,
                }
                confidence = bounded_score(
                    components,
                    {
                        "matched_samples": 0.6,
                        "sample_count_support": 0.15,
                        "checksum_variation": 0.15,
                        "bounded_known_algorithm": 0.1,
                    },
                )
                minimum_size = min(map(len, messages))
                output.append(
                    SemanticCandidate(
                        role="checksum",
                        start=minimum_size - width,
                        end=minimum_size,
                        confidence=confidence,
                        score_components=components,
                        hypothesis={
                            "algorithm": algorithm.name,
                            "parameters": algorithm.parameters(),
                            "covered_range": {"start": start_offset, "end": "checksum_start"},
                            "stored_endian": stored_endian,
                            "matched_samples": matched,
                            "failed_samples": failed,
                            "dynamic_offset": -width,
                        },
                        evidence=(
                            f"stored value matches {algorithm.name} in "
                            f"{len(matched)}/{len(messages)} samples",
                            f"checksum covers bytes [{start_offset}, message_length-{width})",
                        ),
                        coverage=1.0,
                        alternatives=(
                            {"role": "integer", "reason": "short checksums can match by chance"},
                        ),
                        warnings=(f"{len(failed)} damaged or contradictory sample(s)",)
                        if failed
                        else (),
                    )
                )
    output.sort(
        key=lambda item: (
            item.confidence,
            item.hypothesis["covered_range"]["start"] == 0,
            item.width,
            str(item.hypothesis["algorithm"]),
        ),
        reverse=True,
    )
    unique: list[SemanticCandidate] = []
    identities: set[tuple[object, ...]] = set()
    for candidate in output:
        identity = (
            candidate.hypothesis["algorithm"],
            candidate.hypothesis["stored_endian"],
            candidate.hypothesis["covered_range"]["start"],
            candidate.start,
            candidate.end,
        )
        if identity not in identities:
            unique.append(candidate)
            identities.add(identity)
        if len(unique) >= max_candidates:
            break
    return tuple(unique)
