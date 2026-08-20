"""Pure-standard-library classic PCAP reader for Ethernet IPv4 UDP/TCP.

The TCP implementation is intentionally conservative: it removes byte-identical
retransmissions, reorders sequence-numbered segments offline, and splits output at
gaps or conflicting overlaps.  It never fabricates bytes to make a stream appear
contiguous.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wireinfer.models import Sample

from .common import (
    DEFAULT_LIMITS,
    IngestResult,
    InputFormatError,
    InputLimitError,
    InputLimits,
    SampleAccumulator,
    UnsupportedCaptureError,
    read_limited_file,
    require_samples,
)

_MAGIC_FORMATS: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_DLT_EN10MB = 1
_ETHERTYPE_IPV4 = 0x0800
_VLAN_ETHERTYPES = frozenset({0x8100, 0x88A8, 0x9100})
_IPPROTO_TCP = 6
_IPPROTO_UDP = 17
_MAX_REPORTED_WARNINGS = 1_000


@dataclass(frozen=True, slots=True)
class _CapturedPacket:
    index: int
    timestamp: float
    data: bytes
    original_length: int


@dataclass(frozen=True, slots=True)
class _TcpSegment:
    sequence: int
    payload: bytes
    timestamp: float
    packet_index: int
    flags: int


@dataclass(frozen=True, slots=True)
class _TransportPayload:
    protocol: str
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    payload: bytes
    tcp_sequence: int | None = None
    tcp_flags: int | None = None


class _Warnings:
    def __init__(self) -> None:
        self.items: list[str] = []
        self.suppressed = 0

    def add(self, message: str) -> None:
        if len(self.items) < _MAX_REPORTED_WARNINGS:
            self.items.append(message)
        else:
            self.suppressed += 1

    def finish(self) -> tuple[str, ...]:
        if self.suppressed:
            self.items.append(
                f"{self.suppressed} additional capture warnings were suppressed after "
                f"{_MAX_REPORTED_WARNINGS} entries"
            )
        return tuple(self.items)


def _capture_packets(
    data: bytes,
    *,
    source: str,
    limits: InputLimits,
    warnings: _Warnings,
) -> list[_CapturedPacket]:
    if len(data) < 4:
        raise InputFormatError(
            "capture is shorter than the four-byte PCAP magic",
            source=source,
            hint="Provide a complete classic PCAP file",
        )
    if data[:4] == _PCAPNG_MAGIC:
        raise UnsupportedCaptureError(
            "PCAPNG is not supported in WireInfer v0.1.0",
            source=source,
            hint="Export the capture as classic PCAP before analysis",
        )
    encoding = _MAGIC_FORMATS.get(data[:4])
    if encoding is None:
        raise InputFormatError(
            f"unrecognized classic PCAP magic 0x{data[:4].hex()}",
            source=source,
            hint="Select the correct input format or provide a classic PCAP file",
        )
    if len(data) < 24:
        raise InputFormatError(
            f"truncated PCAP global header: expected 24 bytes, found {len(data)}",
            source=source,
            hint="Re-export or recopy the capture",
        )
    endian, timestamp_units = encoding
    try:
        major, minor, _timezone, _sigfigs, snaplen, link_type = struct.unpack_from(
            endian + "HHiIII", data, 4
        )
    except struct.error as exc:
        raise InputFormatError("invalid PCAP global header", source=source) from exc
    if major != 2:
        raise UnsupportedCaptureError(
            f"unsupported PCAP version {major}.{minor}",
            source=source,
            hint="Export as classic PCAP version 2.4",
        )
    if minor != 4:
        warnings.add(f"PCAP declares unusual version {major}.{minor}; parsing as classic PCAP")
    if snaplen == 0:
        raise InputFormatError(
            "PCAP snaplen is zero",
            source=source,
            hint="Provide a capture with packet data",
        )
    if link_type != _DLT_EN10MB:
        raise UnsupportedCaptureError(
            f"unsupported PCAP link type {link_type}; only Ethernet (DLT_EN10MB=1) is supported",
            source=source,
            hint="Export packets with Ethernet link-layer headers",
        )

    packets: list[_CapturedPacket] = []
    offset = 24
    while offset < len(data):
        packet_number = len(packets) + 1
        if len(packets) >= limits.max_pcap_packets:
            raise InputLimitError(
                f"packet count exceeds max_pcap_packets={limits.max_pcap_packets}",
                source=source,
                packet=packet_number,
                hint="Use a smaller capture or explicitly raise the packet limit",
            )
        remaining = len(data) - offset
        if remaining < 16:
            raise InputFormatError(
                f"truncated PCAP packet header: {remaining} trailing byte(s)",
                source=source,
                packet=packet_number,
                hint="Re-export or recopy the capture",
            )
        seconds, fraction, included_length, original_length = struct.unpack_from(
            endian + "IIII", data, offset
        )
        offset += 16
        if included_length > limits.max_pcap_packet_bytes:
            raise InputLimitError(
                f"captured packet length {included_length} exceeds "
                f"max_pcap_packet_bytes={limits.max_pcap_packet_bytes}",
                source=source,
                packet=packet_number,
                hint="Use a capture with a bounded snapshot length",
            )
        if included_length > len(data) - offset:
            raise InputFormatError(
                f"truncated captured packet: header declares {included_length} bytes but only "
                f"{len(data) - offset} remain",
                source=source,
                packet=packet_number,
                hint="Re-export or recopy the capture",
            )
        if included_length > snaplen:
            warnings.add(
                f"packet {packet_number}: included length {included_length} exceeds global "
                f"snaplen {snaplen}"
            )
        if original_length < included_length:
            warnings.add(
                f"packet {packet_number}: original length {original_length} is smaller than "
                "captured length "
                f"{included_length}"
            )
        if fraction >= timestamp_units:
            warnings.add(
                f"packet {packet_number}: timestamp fraction {fraction} exceeds its declared "
                "unit range"
            )
        packet_data = data[offset : offset + included_length]
        offset += included_length
        packets.append(
            _CapturedPacket(
                index=packet_number,
                timestamp=float(seconds) + float(fraction) / timestamp_units,
                data=packet_data,
                original_length=original_length,
            )
        )
    return packets


def _parse_ethernet_ipv4(
    packet: _CapturedPacket,
    *,
    warnings: _Warnings,
) -> _TransportPayload | None:
    frame = packet.data
    if len(frame) < 14:
        warnings.add(f"packet {packet.index}: truncated Ethernet header; packet skipped")
        return None
    ether_type = struct.unpack_from("!H", frame, 12)[0]
    offset = 14
    vlan_depth = 0
    while ether_type in _VLAN_ETHERTYPES:
        if len(frame) < offset + 4:
            warnings.add(f"packet {packet.index}: truncated VLAN header; packet skipped")
            return None
        ether_type = struct.unpack_from("!H", frame, offset + 2)[0]
        offset += 4
        vlan_depth += 1
        if vlan_depth > 4:
            warnings.add(f"packet {packet.index}: excessive nested VLAN tags; packet skipped")
            return None
    if ether_type != _ETHERTYPE_IPV4:
        return None
    ip_data = frame[offset:]
    if len(ip_data) < 20:
        warnings.add(f"packet {packet.index}: truncated IPv4 header; packet skipped")
        return None
    version = ip_data[0] >> 4
    header_length = (ip_data[0] & 0x0F) * 4
    if version != 4 or header_length < 20:
        warnings.add(
            f"packet {packet.index}: invalid IPv4 version or header length; packet skipped"
        )
        return None
    if len(ip_data) < header_length:
        warnings.add(f"packet {packet.index}: truncated IPv4 options; packet skipped")
        return None
    total_length = struct.unpack_from("!H", ip_data, 2)[0]
    if total_length < header_length:
        warnings.add(
            f"packet {packet.index}: IPv4 total length is smaller than its header; packet skipped"
        )
        return None
    if total_length > len(ip_data):
        warnings.add(
            f"packet {packet.index}: IPv4 payload was capture-truncated "
            f"({len(ip_data)}/{total_length} bytes); "
            "packet skipped"
        )
        return None
    fragment = struct.unpack_from("!H", ip_data, 6)[0]
    if fragment & 0x3FFF:
        warnings.add(
            f"packet {packet.index}: fragmented IPv4 datagram is not reassembled; packet skipped"
        )
        return None
    protocol = ip_data[9]
    if protocol not in {_IPPROTO_TCP, _IPPROTO_UDP}:
        return None
    source_ip = str(ipaddress.ip_address(ip_data[12:16]))
    destination_ip = str(ipaddress.ip_address(ip_data[16:20]))
    transport = ip_data[header_length:total_length]
    if protocol == _IPPROTO_UDP:
        if len(transport) < 8:
            warnings.add(f"packet {packet.index}: truncated UDP header; packet skipped")
            return None
        source_port, destination_port, udp_length = struct.unpack_from("!HHH", transport, 0)
        if udp_length < 8:
            warnings.add(f"packet {packet.index}: invalid UDP length {udp_length}; packet skipped")
            return None
        if udp_length > len(transport):
            warnings.add(
                f"packet {packet.index}: truncated UDP datagram "
                f"({len(transport)}/{udp_length} bytes); "
                "packet skipped"
            )
            return None
        return _TransportPayload(
            protocol="udp",
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            payload=transport[8:udp_length],
        )

    if len(transport) < 20:
        warnings.add(f"packet {packet.index}: truncated TCP header; packet skipped")
        return None
    source_port, destination_port = struct.unpack_from("!HH", transport, 0)
    sequence = struct.unpack_from("!I", transport, 4)[0]
    header_length = (transport[12] >> 4) * 4
    if header_length < 20 or header_length > len(transport):
        warnings.add(f"packet {packet.index}: invalid or truncated TCP header; packet skipped")
        return None
    return _TransportPayload(
        protocol="tcp",
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        payload=transport[header_length:],
        tcp_sequence=sequence,
        tcp_flags=transport[13],
    )


def _endpoint(ip: str, port: int) -> str:
    return f"{ip}:{port}"


def _flow_and_direction(payload: _TransportPayload) -> tuple[str, str]:
    source_endpoint = _endpoint(payload.source_ip, payload.source_port)
    destination_endpoint = _endpoint(payload.destination_ip, payload.destination_port)
    first, second = sorted((source_endpoint, destination_endpoint))
    flow = f"{payload.protocol}:{first}<->{second}"
    direction = f"{source_endpoint}->{destination_endpoint}"
    return flow, direction


def _relative_sequence(sequence: int, base: int) -> int:
    difference = (sequence - base) & 0xFFFFFFFF
    return difference if difference < 0x80000000 else difference - 0x100000000


@dataclass(slots=True)
class _StreamRun:
    start_coordinate: int
    start_sequence: int
    data: bytearray
    first_timestamp: float
    first_packet: int
    last_packet: int
    segment_count: int
    warnings: list[str]


def _reassemble_direction(
    segments: list[_TcpSegment],
    *,
    flow: str,
    direction: str,
    warnings: _Warnings,
) -> list[_StreamRun]:
    base = segments[0].sequence
    positioned = [(_relative_sequence(segment.sequence, base), segment) for segment in segments]
    if any(positioned[index][0] < positioned[index - 1][0] for index in range(1, len(positioned))):
        message = f"TCP {flow} {direction}: out-of-order segments were reordered by sequence number"
        warnings.add(message)
        direction_warning = "out-of-order segments reordered"
    else:
        direction_warning = ""
    positioned.sort(key=lambda item: (item[0], item[1].packet_index))
    runs: list[_StreamRun] = []
    current: _StreamRun | None = None

    def start_run(
        coordinate: int, segment: _TcpSegment, initial_warning: str | None = None
    ) -> _StreamRun:
        run_warnings = [direction_warning] if direction_warning else []
        if initial_warning:
            run_warnings.append(initial_warning)
        return _StreamRun(
            start_coordinate=coordinate,
            start_sequence=segment.sequence,
            data=bytearray(segment.payload),
            first_timestamp=segment.timestamp,
            first_packet=segment.packet_index,
            last_packet=segment.packet_index,
            segment_count=1,
            warnings=run_warnings,
        )

    for coordinate, segment in positioned:
        if current is None:
            current = start_run(coordinate, segment)
            continue
        current_end = current.start_coordinate + len(current.data)
        if coordinate > current_end:
            gap_size = coordinate - current_end
            gap_warning = f"missing TCP range of {gap_size} byte(s); stream split conservatively"
            current.warnings.append(gap_warning)
            warnings.add(f"TCP {flow} {direction}: {gap_warning}")
            runs.append(current)
            current = start_run(coordinate, segment, gap_warning)
            continue
        relative = coordinate - current.start_coordinate
        if relative < 0:
            # Sorting makes this possible only for pathological wrap ambiguity.
            ambiguity = "ambiguous TCP sequence wrap; stream split conservatively"
            current.warnings.append(ambiguity)
            warnings.add(f"TCP {flow} {direction}: {ambiguity}")
            runs.append(current)
            current = start_run(coordinate, segment, ambiguity)
            continue
        overlap_length = min(max(current_end - coordinate, 0), len(segment.payload))
        if overlap_length:
            existing = bytes(current.data[relative : relative + overlap_length])
            incoming = segment.payload[:overlap_length]
            if existing != incoming:
                conflict = (
                    f"conflicting TCP overlap at sequence {segment.sequence}; alternatives kept "
                    "as separate streams"
                )
                current.warnings.append(conflict)
                warnings.add(f"TCP {flow} {direction}: {conflict}")
                runs.append(current)
                current = start_run(coordinate, segment, conflict)
                continue
            retransmission = (
                f"ignored {overlap_length} retransmitted byte(s) at sequence {segment.sequence}"
            )
            if retransmission not in current.warnings:
                current.warnings.append(retransmission)
            warnings.add(f"TCP {flow} {direction}: {retransmission}")
        tail = segment.payload[overlap_length:]
        if tail:
            current.data.extend(tail)
        current.first_timestamp = min(current.first_timestamp, segment.timestamp)
        current.last_packet = max(current.last_packet, segment.packet_index)
        current.segment_count += 1
    if current is not None:
        runs.append(current)
    return runs


def parse_pcap(
    data: bytes,
    *,
    source: str = "<memory>",
    limits: InputLimits = DEFAULT_LIMITS,
    include_udp: bool = True,
    include_tcp: bool = True,
) -> IngestResult:
    """Parse classic PCAP bytes into UDP messages and contiguous TCP streams."""

    if not isinstance(data, bytes):
        raise TypeError("PCAP input must be bytes")
    if not include_udp and not include_tcp:
        raise ValueError("at least one of include_udp or include_tcp must be true")
    if len(data) > limits.max_file_bytes:
        raise InputLimitError(
            f"capture size {len(data)} bytes exceeds max_file_bytes={limits.max_file_bytes}",
            source=source,
            hint="Use a smaller capture or explicitly raise the file limit",
        )
    warnings = _Warnings()
    packets = _capture_packets(data, source=source, limits=limits, warnings=warnings)
    accumulator = SampleAccumulator(source=source, limits=limits)
    tcp_segments: dict[tuple[str, int, str, int], list[_TcpSegment]] = defaultdict(list)
    canonical_flows: set[str] = set()
    captured_tcp_bytes: dict[tuple[str, int, str, int], int] = defaultdict(int)

    for packet in packets:
        payload = _parse_ethernet_ipv4(packet, warnings=warnings)
        if payload is None:
            continue
        flow, direction = _flow_and_direction(payload)
        if flow not in canonical_flows:
            if len(canonical_flows) >= limits.max_flows:
                raise InputLimitError(
                    f"flow count exceeds max_flows={limits.max_flows}",
                    source=source,
                    packet=packet.index,
                    hint="Filter the capture or explicitly raise the flow limit",
                )
            canonical_flows.add(flow)
        common_metadata: dict[str, Any] = {
            "input_format": "pcap",
            "packet_index": packet.index,
            "transport": payload.protocol,
            "source_ip": payload.source_ip,
            "destination_ip": payload.destination_ip,
            "source_port": payload.source_port,
            "destination_port": payload.destination_port,
            "original_packet_length": packet.original_length,
        }
        if payload.protocol == "udp":
            if not include_udp:
                continue
            if not payload.payload:
                warnings.add(f"packet {packet.index}: empty UDP payload skipped")
                continue
            accumulator.add(
                payload.payload,
                timestamp=packet.timestamp,
                direction=direction,
                flow=flow,
                metadata=common_metadata,
                packet=packet.index,
            )
            continue
        if not include_tcp or not payload.payload:
            continue
        assert payload.tcp_sequence is not None
        assert payload.tcp_flags is not None
        key = (
            payload.source_ip,
            payload.source_port,
            payload.destination_ip,
            payload.destination_port,
        )
        if len(tcp_segments[key]) >= limits.max_tcp_segments_per_flow:
            raise InputLimitError(
                "TCP direction exceeds max_tcp_segments_per_flow="
                f"{limits.max_tcp_segments_per_flow}",
                source=source,
                packet=packet.index,
                hint="Filter the capture or explicitly raise the segment limit",
            )
        captured_tcp_bytes[key] += len(payload.payload)
        if captured_tcp_bytes[key] > limits.max_tcp_stream_bytes:
            raise InputLimitError(
                f"captured TCP payload for one direction exceeds "
                f"max_tcp_stream_bytes={limits.max_tcp_stream_bytes}",
                source=source,
                packet=packet.index,
                hint="Filter the capture or explicitly raise the TCP stream limit",
            )
        tcp_segments[key].append(
            _TcpSegment(
                sequence=payload.tcp_sequence,
                payload=payload.payload,
                timestamp=packet.timestamp,
                packet_index=packet.index,
                flags=payload.tcp_flags,
            )
        )

    for key in sorted(tcp_segments):
        source_ip, source_port, destination_ip, destination_port = key
        payload_descriptor = _TransportPayload(
            protocol="tcp",
            source_ip=source_ip,
            destination_ip=destination_ip,
            source_port=source_port,
            destination_port=destination_port,
            payload=b"unused",
        )
        flow, direction = _flow_and_direction(payload_descriptor)
        runs = _reassemble_direction(
            tcp_segments[key], flow=flow, direction=direction, warnings=warnings
        )
        for part, run in enumerate(runs):
            raw = bytes(run.data)
            accumulator.add(
                raw,
                timestamp=run.first_timestamp,
                direction=direction,
                flow=flow,
                stream_offset=run.start_sequence,
                metadata={
                    "input_format": "pcap",
                    "transport": "tcp",
                    "framing": "unresolved",
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "source_port": source_port,
                    "destination_port": destination_port,
                    "stream_part": part,
                    "first_packet_index": run.first_packet,
                    "last_packet_index": run.last_packet,
                    "segment_count": run.segment_count,
                    "sequence_start": run.start_sequence,
                    "sequence_end": (run.start_sequence + len(raw)) & 0xFFFFFFFF,
                    "reassembly_warnings": list(dict.fromkeys(run.warnings)),
                },
                packet=run.first_packet,
                size_limit=limits.max_tcp_stream_bytes,
            )
    require_samples(accumulator.samples, source=source, input_format="PCAP UDP/TCP payload")
    return IngestResult(
        samples=tuple(accumulator.samples),
        warnings=warnings.finish(),
        input_format="pcap",
        source=source,
    )


def read_pcap(
    path: str | Path,
    *,
    limits: InputLimits = DEFAULT_LIMITS,
    include_udp: bool = True,
    include_tcp: bool = True,
) -> IngestResult:
    data, source = read_limited_file(path, limits)
    return parse_pcap(
        data,
        source=source,
        limits=limits,
        include_udp=include_udp,
        include_tcp=include_tcp,
    )


def load_pcap(
    path: str | Path,
    *,
    limits: InputLimits = DEFAULT_LIMITS,
    include_udp: bool = True,
    include_tcp: bool = True,
) -> list[Sample]:
    """Compatibility convenience returning only samples.

    Use :func:`read_pcap` when capture warnings are needed for reports.
    Per-stream TCP reassembly warnings are also retained in Sample metadata.
    """

    return list(
        read_pcap(
            path,
            limits=limits,
            include_udp=include_udp,
            include_tcp=include_tcp,
        ).samples
    )
