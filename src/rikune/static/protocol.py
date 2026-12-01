"""Zero-dependency binary protocol & packet capture inspector.

Supports pure-Python inspection of:
  - Schema-less Protobuf wire-format messages (varint, fixed64, length-delimited
    with UTF-8 and recursive sub-message decoding, fixed32)
  - Common TLV and length-prefixed frame layouts (u32/u16 BE/LE, tag+len variants)
  - Classic PCAP (microsecond & nanosecond, LE & BE) and PCAPNG (SHB + IDB + EPB)
    with Ethernet -> IPv4/IPv6 -> TCP/UDP/ICMP payload extraction
"""

from __future__ import annotations

import math
import socket
import struct
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

ProtocolMode = Literal["auto", "protobuf", "tlv", "pcap"]

_WIRE_NAMES: dict[int, str] = {
    0: "varint",
    1: "fixed64",
    2: "length_delimited",
    5: "fixed32",
}

_MAX_PROTOBUF_FIELD_NUMBER = (1 << 29) - 1
_MAX_HEX_BYTES = 512
_MAX_ASCII_BYTES = 256


class ProtobufField(BaseModel):
    field_number: int
    wire_type: int
    wire_name: str
    value: Any
    raw_hex: str | None = None
    nested: list[ProtobufField] = Field(default_factory=list)


ProtobufField.model_rebuild()


class ProtobufDecodeResult(BaseModel):
    valid: bool
    bytes_consumed: int
    total_bytes: int
    fields: list[ProtobufField] = Field(default_factory=list)
    error: str | None = None


class TlvFrame(BaseModel):
    offset: int
    header_format: str
    tag: int | None
    length: int
    payload_hex: str
    payload_ascii: str | None = None


class PcapPacketSummary(BaseModel):
    index: int
    timestamp: float
    length: int
    src: str | None = None
    dst: str | None = None
    proto: str | None = None
    payload_size: int = 0
    payload_hex_preview: str = ""
    payload_ascii_preview: str | None = None


class ProtocolInspectResult(BaseModel):
    detected_kind: str
    size: int
    protobuf: ProtobufDecodeResult | None = None
    tlv_frames: list[TlvFrame] = Field(default_factory=list)
    pcap_packets: list[PcapPacketSummary] = Field(default_factory=list)
    summary: str = ""


# ---------------------------------------------------------------------------
# Shared text / hex helpers
# ---------------------------------------------------------------------------


def _strict_utf8_preview(data: bytes, *, max_bytes: int = _MAX_ASCII_BYTES) -> str | None:
    """Return a UTF-8 string preview only if all characters are printable or whitespace."""
    if not data:
        return None
    sample = data[:max_bytes]
    try:
        text = sample.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for ch in text:
        code = ord(ch)
        if code in (9, 10, 13):
            continue
        if code < 0x20 or code == 0x7F or not ch.isprintable():
            return None
    return text


def _printable_preview(data: bytes, *, max_bytes: int = _MAX_ASCII_BYTES) -> str | None:
    """Return a printable ASCII/UTF-8 preview when >= 85% of bytes are printable."""
    if not data:
        return None
    sample = data[:max_bytes].rstrip(b"\x00")
    if not sample:
        return None
    ok = sum(1 for b in sample if 0x20 <= b <= 0x7E or b in (9, 10, 13))
    if ok / len(sample) >= 0.85:
        return sample.decode("utf-8", errors="replace")
    return None


def _hex_preview(data: bytes, *, max_bytes: int = _MAX_HEX_BYTES) -> str:
    return data[:max_bytes].hex()


# ---------------------------------------------------------------------------
# Schema-less Protobuf wire decoder
# ---------------------------------------------------------------------------


def _read_varint(data: bytes, pos: int) -> tuple[int, int] | None:
    """Decode a base-128 unsigned varint (up to 10 bytes). Returns (value, new_pos) or None."""
    result = 0
    shift = 0
    start = pos
    n = len(data)
    while pos < n:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if pos - start >= 10:
            return None
    return None


def _decode_protobuf_internal(
    data: bytes,
    *,
    depth: int,
    max_depth: int,
    max_fields: int,
) -> ProtobufDecodeResult:
    total = len(data)
    if total == 0:
        return ProtobufDecodeResult(
            valid=False,
            bytes_consumed=0,
            total_bytes=0,
            fields=[],
            error="empty input",
        )

    pos = 0
    fields: list[ProtobufField] = []

    while pos < total and len(fields) < max_fields:
        field_start = pos
        tag_res = _read_varint(data, pos)
        if tag_res is None:
            return ProtobufDecodeResult(
                valid=False,
                bytes_consumed=field_start,
                total_bytes=total,
                fields=fields,
                error=f"truncated or overlong field tag varint at offset {field_start}",
            )
        tag, pos = tag_res
        wire_type = tag & 0x07
        field_number = tag >> 3

        if field_number <= 0 or field_number > _MAX_PROTOBUF_FIELD_NUMBER:
            return ProtobufDecodeResult(
                valid=False,
                bytes_consumed=field_start,
                total_bytes=total,
                fields=fields,
                error=f"invalid field number {field_number} at offset {field_start}",
            )

        wire_name = _WIRE_NAMES.get(wire_type)
        if wire_name is None:
            return ProtobufDecodeResult(
                valid=False,
                bytes_consumed=field_start,
                total_bytes=total,
                fields=fields,
                error=f"invalid or unsupported wire type {wire_type} at offset {field_start}",
            )

        if wire_type == 0:
            val_start = pos
            val_res = _read_varint(data, pos)
            if val_res is None:
                return ProtobufDecodeResult(
                    valid=False,
                    bytes_consumed=field_start,
                    total_bytes=total,
                    fields=fields,
                    error=f"truncated or overlong varint value at offset {val_start}",
                )
            unsigned, pos = val_res
            zigzag = (unsigned >> 1) ^ -(unsigned & 1)
            fields.append(
                ProtobufField(
                    field_number=field_number,
                    wire_type=0,
                    wire_name=wire_name,
                    value={"unsigned": unsigned, "zigzag": zigzag},
                    raw_hex=data[val_start:pos].hex(),
                )
            )
        elif wire_type == 1:
            if pos + 8 > total:
                return ProtobufDecodeResult(
                    valid=False,
                    bytes_consumed=field_start,
                    total_bytes=total,
                    fields=fields,
                    error=f"truncated 64-bit field at offset {pos}",
                )
            raw = data[pos : pos + 8]
            pos += 8
            u64 = struct.unpack("<Q", raw)[0]
            f64 = struct.unpack("<d", raw)[0]
            f64_safe: float | str = f64 if math.isfinite(f64) else str(f64)
            fields.append(
                ProtobufField(
                    field_number=field_number,
                    wire_type=1,
                    wire_name=wire_name,
                    value={"u64": u64, "f64": f64_safe},
                    raw_hex=raw.hex(),
                )
            )
        elif wire_type == 2:
            len_start = pos
            len_res = _read_varint(data, pos)
            if len_res is None:
                return ProtobufDecodeResult(
                    valid=False,
                    bytes_consumed=field_start,
                    total_bytes=total,
                    fields=fields,
                    error=f"truncated length varint at offset {len_start}",
                )
            length, pos = len_res
            if length < 0 or pos + length > total:
                return ProtobufDecodeResult(
                    valid=False,
                    bytes_consumed=field_start,
                    total_bytes=total,
                    fields=fields,
                    error=(
                        f"length-delimited field length {length} exceeds remaining "
                        f"{total - pos} bytes at offset {pos}"
                    ),
                )
            payload = data[pos : pos + length]
            pos += length
            payload_hex = _hex_preview(payload)
            utf8_preview = _strict_utf8_preview(payload)
            nested_fields: list[ProtobufField] = []

            if depth < max_depth and len(payload) >= 2 and utf8_preview is None:
                sub = _decode_protobuf_internal(
                    payload,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_fields=max_fields,
                )
                if sub.valid and sub.bytes_consumed == len(payload) and sub.fields:
                    nested_fields = sub.fields

            if utf8_preview is not None:
                field_value: Any = utf8_preview
            elif nested_fields:
                field_value = {"size": len(payload), "nested_fields": len(nested_fields), "hex": payload_hex}
            else:
                field_value = payload_hex

            fields.append(
                ProtobufField(
                    field_number=field_number,
                    wire_type=2,
                    wire_name=wire_name,
                    value=field_value,
                    raw_hex=payload_hex,
                    nested=nested_fields,
                )
            )
        elif wire_type == 5:
            if pos + 4 > total:
                return ProtobufDecodeResult(
                    valid=False,
                    bytes_consumed=field_start,
                    total_bytes=total,
                    fields=fields,
                    error=f"truncated 32-bit field at offset {pos}",
                )
            raw = data[pos : pos + 4]
            pos += 4
            u32 = struct.unpack("<I", raw)[0]
            f32 = struct.unpack("<f", raw)[0]
            f32_safe: float | str = f32 if math.isfinite(f32) else str(f32)
            fields.append(
                ProtobufField(
                    field_number=field_number,
                    wire_type=5,
                    wire_name=wire_name,
                    value={"u32": u32, "f32": f32_safe},
                    raw_hex=raw.hex(),
                )
            )

    return ProtobufDecodeResult(
        valid=True,
        bytes_consumed=pos,
        total_bytes=total,
        fields=fields,
        error=None,
    )


def decode_protobuf_wire(
    data: bytes,
    *,
    max_depth: int = 6,
    max_fields: int = 256,
) -> ProtobufDecodeResult:
    """Decode raw bytes as a schema-less Protobuf wire message."""
    return _decode_protobuf_internal(
        data,
        depth=0,
        max_depth=max(0, max_depth),
        max_fields=max(1, max_fields),
    )


# ---------------------------------------------------------------------------
# TLV & length-prefixed framing detector
# ---------------------------------------------------------------------------

# (format_name, struct_fmt, header_size, has_tag, priority)
_TLV_LAYOUTS: tuple[tuple[str, str, int, bool, int], ...] = (
    ("u32be_len", ">I", 4, False, 8),
    ("u32le_len", "<I", 4, False, 7),
    ("tag4be_len4be", ">II", 8, True, 6),
    ("tag2be_len2be", ">HH", 4, True, 5),
    ("tag1_len2be", ">BH", 3, True, 4),
    ("tag1_len2le", "<BH", 3, True, 3),
    ("u16be_len", ">H", 2, False, 2),
    ("u16le_len", "<H", 2, False, 1),
)


def _try_tlv_layout(
    data: bytes,
    *,
    fmt_name: str,
    struct_fmt: str,
    header_size: int,
    has_tag: bool,
    max_frames: int,
) -> tuple[list[TlvFrame], int, int]:
    """Attempt to walk *data* with a candidate TLV/length-prefixed layout.

    Returns ``(frames, bytes_consumed, empty_frame_count)``.
    """
    n = len(data)
    offset = 0
    frames: list[TlvFrame] = []
    empty_count = 0

    while offset + header_size <= n and len(frames) < max_frames:
        unpacked = struct.unpack_from(struct_fmt, data, offset)
        if has_tag:
            tag: int | None = int(unpacked[0])
            length = int(unpacked[1])
        else:
            tag = None
            length = int(unpacked[0])

        payload_start = offset + header_size
        payload_end = payload_start + length
        if payload_end > n:
            break

        payload = data[payload_start:payload_end]
        if length == 0:
            empty_count += 1

        frames.append(
            TlvFrame(
                offset=offset,
                header_format=fmt_name,
                tag=tag,
                length=length,
                payload_hex=_hex_preview(payload),
                payload_ascii=_printable_preview(payload),
            )
        )
        offset = payload_end

    return frames, offset, empty_count


def detect_tlv_frames(data: bytes, *, max_frames: int = 64) -> list[TlvFrame]:
    """Auto-detect common TLV or length-prefixed framing layouts tiling *data*."""
    n = len(data)
    if n < 3 or max_frames <= 0:
        return []

    best_score: tuple[Any, ...] | None = None
    best_frames: list[TlvFrame] = []

    for fmt_name, struct_fmt, header_size, has_tag, priority in _TLV_LAYOUTS:
        if n < header_size + 1:
            continue
        frames, consumed, empty_count = _try_tlv_layout(
            data,
            fmt_name=fmt_name,
            struct_fmt=struct_fmt,
            header_size=header_size,
            has_tag=has_tag,
            max_frames=max_frames,
        )
        if not frames:
            continue

        non_empty = len(frames) - empty_count
        if non_empty == 0:
            continue

        coverage = consumed / n
        hit_cap = len(frames) == max_frames
        exact_tile = consumed == n or hit_cap

        if len(frames) >= 2:
            if not (exact_tile or coverage >= 0.85):
                continue
        else:
            # Single frame must cleanly cover >=85% of the buffer
            if coverage < 0.85:
                continue

        # Tagged layout where every tag is 0 is usually an untagged wider length (e.g. u32be_len)
        all_zero_tags = has_tag and all(f.tag == 0 for f in frames)
        tag_validity = 0 if all_zero_tags else 1
        no_empty = 1 if empty_count == 0 else 0
        multi_frame = 1 if len(frames) >= 2 else 0
        printable_ratio = sum(1 for f in frames if f.payload_ascii is not None) / len(frames)

        score = (
            1 if exact_tile else 0,
            no_empty,
            tag_validity,
            multi_frame,
            round(coverage, 4),
            round(non_empty / len(frames), 4),
            priority,
            round(printable_ratio, 4),
        )
        if best_score is None or score > best_score:
            best_score = score
            best_frames = frames

    return best_frames


# ---------------------------------------------------------------------------
# Classic PCAP & PCAPNG parser
# ---------------------------------------------------------------------------

_PCAP_MAGIC: dict[bytes, tuple[str, float]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000.0),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000.0),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000.0),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000.0),
}

_PCAPNG_SHB_TYPE = 0x0A0D0D0A
_PCAPNG_IDB_TYPE = 0x00000001
_PCAPNG_SPB_TYPE = 0x00000003
_PCAPNG_EPB_TYPE = 0x00000006


def _detect_pcap_format(data: bytes) -> Literal["pcap", "pcapng"] | None:
    if len(data) >= 24 and data[:4] in _PCAP_MAGIC:
        return "pcap"
    if len(data) >= 28 and data[:4] == b"\x0a\x0d\x0d\x0a":
        bom = data[8:12]
        if bom in (b"\x4d\x3c\x2b\x1a", b"\x1a\x2b\x3c\x4d"):
            return "pcapng"
    return None


def _dissect_l4(
    pkt: bytes,
    ip_proto: int,
    l4_off: int,
    ip_end: int,
    src_ip: str,
    dst_ip: str,
) -> tuple[str | None, str | None, str | None, bytes]:
    if ip_proto == 6:  # TCP
        if l4_off + 20 > ip_end:
            return src_ip, dst_ip, "TCP", b""
        src_port, dst_port = struct.unpack_from(">HH", pkt, l4_off)
        data_offset = (pkt[l4_off + 12] >> 4) * 4
        if data_offset < 20 or l4_off + data_offset > ip_end:
            return f"{src_ip}:{src_port}", f"{dst_ip}:{dst_port}", "TCP", b""
        return (
            f"{src_ip}:{src_port}",
            f"{dst_ip}:{dst_port}",
            "TCP",
            pkt[l4_off + data_offset : ip_end],
        )

    if ip_proto == 17:  # UDP
        if l4_off + 8 > ip_end:
            return src_ip, dst_ip, "UDP", b""
        src_port, dst_port, udp_len = struct.unpack_from(">HHH", pkt, l4_off)
        udp_end = min(ip_end, l4_off + udp_len) if udp_len >= 8 else ip_end
        return (
            f"{src_ip}:{src_port}",
            f"{dst_ip}:{dst_port}",
            "UDP",
            pkt[l4_off + 8 : udp_end],
        )

    if ip_proto == 1:  # ICMP
        payload_start = l4_off + 8 if l4_off + 8 <= ip_end else l4_off
        return src_ip, dst_ip, "ICMP", pkt[payload_start:ip_end]

    if ip_proto == 58:  # ICMPv6
        payload_start = l4_off + 8 if l4_off + 8 <= ip_end else l4_off
        return src_ip, dst_ip, "ICMPv6", pkt[payload_start:ip_end]

    return src_ip, dst_ip, f"IP_{ip_proto}", pkt[l4_off:ip_end]


def _dissect_ip_packet(
    pkt: bytes,
    ip_off: int,
) -> tuple[str | None, str | None, str | None, bytes]:
    if ip_off >= len(pkt):
        return None, None, None, b""

    version = pkt[ip_off] >> 4
    if version == 4:
        if ip_off + 20 > len(pkt):
            return None, None, "IPv4", b""
        ihl = (pkt[ip_off] & 0x0F) * 4
        if ihl < 20 or ip_off + ihl > len(pkt):
            return None, None, "IPv4", b""
        total_len = struct.unpack_from(">H", pkt, ip_off + 2)[0]
        ip_end = min(len(pkt), ip_off + total_len) if total_len >= ihl else len(pkt)
        ip_proto = pkt[ip_off + 9]
        src_ip = socket.inet_ntoa(pkt[ip_off + 12 : ip_off + 16])
        dst_ip = socket.inet_ntoa(pkt[ip_off + 16 : ip_off + 20])
        return _dissect_l4(pkt, ip_proto, ip_off + ihl, ip_end, src_ip, dst_ip)

    if version == 6:
        if ip_off + 40 > len(pkt):
            return None, None, "IPv6", b""
        payload_len = struct.unpack_from(">H", pkt, ip_off + 4)[0]
        next_hdr = pkt[ip_off + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, pkt[ip_off + 8 : ip_off + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, pkt[ip_off + 24 : ip_off + 40])
        l4_off = ip_off + 40
        ip_end = min(len(pkt), l4_off + payload_len)
        return _dissect_l4(pkt, next_hdr, l4_off, ip_end, src_ip, dst_ip)

    return None, None, None, b""


def _dissect_frame(
    pkt: bytes,
    link_type: int,
) -> tuple[str | None, str | None, str | None, bytes]:
    if link_type == 1:  # LINKTYPE_ETHERNET
        if len(pkt) < 14:
            return None, None, None, b""
        eth_off = 12
        ethertype = struct.unpack_from(">H", pkt, eth_off)[0]
        l3_off = 14
        # Unwrap 802.1Q / 802.1ad VLAN tags if present
        while ethertype in (0x8100, 0x88A8) and l3_off + 4 <= len(pkt):
            ethertype = struct.unpack_from(">H", pkt, l3_off + 2)[0]
            l3_off += 4
        if ethertype in (0x0800, 0x86DD):
            return _dissect_ip_packet(pkt, l3_off)
        if ethertype == 0x0806:
            return None, None, "ARP", pkt[l3_off:]
        return None, None, f"ETH_0x{ethertype:04x}", pkt[l3_off:]

    if link_type == 101:  # LINKTYPE_RAW
        return _dissect_ip_packet(pkt, 0)

    if link_type == 113 and len(pkt) >= 16:  # LINKTYPE_LINUX_SLL
        proto = struct.unpack_from(">H", pkt, 14)[0]
        if proto in (0x0800, 0x86DD):
            return _dissect_ip_packet(pkt, 16)
        return None, None, f"SLL_0x{proto:04x}", pkt[16:]

    return None, None, None, b""


def _build_packet_summary(
    index: int,
    timestamp: float,
    orig_len: int,
    pkt_bytes: bytes,
    link_type: int,
) -> PcapPacketSummary:
    src, dst, proto, payload = _dissect_frame(pkt_bytes, link_type)
    return PcapPacketSummary(
        index=index,
        timestamp=round(timestamp, 6),
        length=orig_len,
        src=src,
        dst=dst,
        proto=proto,
        payload_size=len(payload),
        payload_hex_preview=payload[:128].hex(),
        payload_ascii_preview=_printable_preview(payload, max_bytes=256),
    )


def _parse_classic_pcap(data: bytes, *, max_packets: int) -> list[PcapPacketSummary]:
    if len(data) < 24 or data[:4] not in _PCAP_MAGIC:
        return []
    endian, ts_div = _PCAP_MAGIC[data[:4]]
    _, _, _, _, _, network = struct.unpack_from(f"{endian}HHiIII", data, 4)
    link_type = int(network)

    packets: list[PcapPacketSummary] = []
    pos = 24
    n = len(data)
    while pos + 16 <= n and len(packets) < max_packets:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack_from(f"{endian}IIII", data, pos)
        pos += 16
        if pos + incl_len > n:
            break
        pkt_bytes = data[pos : pos + incl_len]
        pos += incl_len
        timestamp = ts_sec + (ts_sub / ts_div)
        packets.append(
            _build_packet_summary(
                index=len(packets),
                timestamp=timestamp,
                orig_len=orig_len,
                pkt_bytes=pkt_bytes,
                link_type=link_type,
            )
        )
    return packets


def _parse_idb_ts_resol(options_bytes: bytes, endian: str) -> float:
    pos = 0
    n = len(options_bytes)
    while pos + 4 <= n:
        opt_code, opt_len = struct.unpack_from(f"{endian}HH", options_bytes, pos)
        pos += 4
        if opt_code == 0:  # opt_endofopt
            break
        if pos + opt_len > n:
            break
        if opt_code == 9 and opt_len >= 1:  # if_tsresol
            val = options_bytes[pos]
            if val & 0x80:
                return float(2 ** (-(val & 0x7F)))
            return float(10 ** (-val))
        padded = (opt_len + 3) & ~3
        pos += padded
    return 1e-6


def _parse_pcapng(data: bytes, *, max_packets: int) -> list[PcapPacketSummary]:
    if _detect_pcap_format(data) != "pcapng":
        return []

    packets: list[PcapPacketSummary] = []
    interfaces: list[tuple[int, float]] = []
    endian = "<"
    pos = 0
    n = len(data)

    while pos + 12 <= n and len(packets) < max_packets:
        raw_type = data[pos : pos + 4]
        if raw_type == b"\x0a\x0d\x0d\x0a":
            if pos + 28 > n:
                break
            bom = data[pos + 8 : pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                break
            block_type = _PCAPNG_SHB_TYPE
            block_len = struct.unpack_from(f"{endian}I", data, pos + 4)[0]
            interfaces = []
        else:
            block_type, block_len = struct.unpack_from(f"{endian}II", data, pos)

        if block_len < 12 or (block_len % 4) != 0 or pos + block_len > n:
            break
        trailer_len = struct.unpack_from(f"{endian}I", data, pos + block_len - 4)[0]
        if trailer_len != block_len:
            break

        body_start = pos + 8
        body_end = pos + block_len - 4

        if block_type == _PCAPNG_IDB_TYPE and body_end - body_start >= 8:
            link_type, _, _ = struct.unpack_from(f"{endian}HHI", data, body_start)
            ts_resol = _parse_idb_ts_resol(data[body_start + 8 : body_end], endian)
            interfaces.append((int(link_type), ts_resol))
        elif block_type == _PCAPNG_EPB_TYPE and body_end - body_start >= 20:
            iface_id, ts_high, ts_low, cap_len, orig_len = struct.unpack_from(
                f"{endian}IIIII", data, body_start
            )
            pkt_start = body_start + 20
            if pkt_start + cap_len <= body_end:
                link_type, ts_resol = (
                    interfaces[iface_id] if iface_id < len(interfaces) else (1, 1e-6)
                )
                timestamp = ((ts_high << 32) | ts_low) * ts_resol
                pkt_bytes = data[pkt_start : pkt_start + cap_len]
                packets.append(
                    _build_packet_summary(
                        index=len(packets),
                        timestamp=timestamp,
                        orig_len=orig_len,
                        pkt_bytes=pkt_bytes,
                        link_type=link_type,
                    )
                )
        elif block_type == _PCAPNG_SPB_TYPE and body_end - body_start >= 4:
            orig_len = struct.unpack_from(f"{endian}I", data, body_start)[0]
            pkt_start = body_start + 4
            cap_len = min(orig_len, body_end - pkt_start)
            link_type = interfaces[0][0] if interfaces else 1
            packets.append(
                _build_packet_summary(
                    index=len(packets),
                    timestamp=0.0,
                    orig_len=orig_len,
                    pkt_bytes=data[pkt_start : pkt_start + cap_len],
                    link_type=link_type,
                )
            )

        pos += block_len

    return packets


def parse_pcap_bytes(data: bytes, *, max_packets: int = 100) -> list[PcapPacketSummary]:
    """Parse classic PCAP or PCAPNG bytes into packet summaries with L4 payload previews."""
    if max_packets <= 0:
        return []
    kind = _detect_pcap_format(data)
    if kind == "pcap":
        return _parse_classic_pcap(data, max_packets=max_packets)
    if kind == "pcapng":
        return _parse_pcapng(data, max_packets=max_packets)
    return []


# ---------------------------------------------------------------------------
# High-level inspector entry points
# ---------------------------------------------------------------------------


def inspect_protocol_bytes(
    data: bytes,
    *,
    mode: ProtocolMode = "auto",
    max_items: int = 100,
) -> ProtocolInspectResult:
    """Inspect binary protocol payloads or packet captures in auto or targeted mode."""
    size = len(data)
    limit = max(1, max_items)

    if mode == "pcap":
        pcap_kind = _detect_pcap_format(data)
        packets = parse_pcap_bytes(data, max_packets=limit)
        if pcap_kind is not None:
            return ProtocolInspectResult(
                detected_kind=pcap_kind,
                size=size,
                pcap_packets=packets,
                summary=f"{pcap_kind.upper()} capture ({size} bytes, {len(packets)} packet(s))",
            )
        return ProtocolInspectResult(
            detected_kind="unknown",
            size=size,
            summary=f"Not a recognized PCAP/PCAPNG capture ({size} bytes)",
        )

    if mode == "protobuf":
        pb = decode_protobuf_wire(data, max_fields=limit)
        detected = "protobuf" if pb.valid else "unknown"
        summary = (
            f"Protobuf wire message ({len(pb.fields)} field(s), {pb.bytes_consumed}/{size} bytes)"
            if pb.valid
            else f"Invalid Protobuf wire input: {pb.error or 'parse failed'}"
        )
        return ProtocolInspectResult(
            detected_kind=detected,
            size=size,
            protobuf=pb,
            summary=summary,
        )

    if mode == "tlv":
        frames = detect_tlv_frames(data, max_frames=limit)
        if frames:
            fmt = frames[0].header_format
            return ProtocolInspectResult(
                detected_kind="tlv",
                size=size,
                tlv_frames=frames,
                summary=f"TLV/framed stream ({fmt}, {len(frames)} frame(s), {size} bytes)",
            )
        return ProtocolInspectResult(
            detected_kind="unknown",
            size=size,
            summary=f"No clean TLV/length-prefixed framing detected ({size} bytes)",
        )

    # mode == "auto"
    pcap_kind = _detect_pcap_format(data)
    if pcap_kind is not None:
        packets = parse_pcap_bytes(data, max_packets=limit)
        embedded_pb: ProtobufDecodeResult | None = None
        for pkt in packets[:16]:
            if pkt.payload_size >= 2 and pkt.payload_hex_preview:
                cand_bytes = bytes.fromhex(pkt.payload_hex_preview)
                cand_pb = decode_protobuf_wire(cand_bytes, max_fields=limit)
                if cand_pb.valid and cand_pb.bytes_consumed == len(cand_bytes) and cand_pb.fields:
                    embedded_pb = cand_pb
                    break
        return ProtocolInspectResult(
            detected_kind=pcap_kind,
            size=size,
            protobuf=embedded_pb,
            pcap_packets=packets,
            summary=(
                f"{pcap_kind.upper()} capture ({size} bytes, {len(packets)} packet(s)"
                + (f", embedded Protobuf ({len(embedded_pb.fields)} field(s))" if embedded_pb else "")
                + ")"
            ),
        )

    pb = decode_protobuf_wire(data, max_fields=limit)
    tlv_frames = detect_tlv_frames(data, max_frames=limit)

    pb_complete = pb.valid and pb.bytes_consumed == size and len(pb.fields) > 0
    tlv_found = len(tlv_frames) > 0

    if pb_complete and not (
        len(tlv_frames) >= 2 and all(f.field_number > 10000 for f in pb.fields)
    ):
        return ProtocolInspectResult(
            detected_kind="protobuf",
            size=size,
            protobuf=pb,
            tlv_frames=tlv_frames,
            summary=(
                f"Protobuf wire message ({len(pb.fields)} field(s), {pb.bytes_consumed}/{size} bytes)"
            ),
        )

    if tlv_found:
        fmt = tlv_frames[0].header_format
        return ProtocolInspectResult(
            detected_kind="tlv",
            size=size,
            protobuf=pb if pb.valid else None,
            tlv_frames=tlv_frames,
            summary=f"TLV/framed stream ({fmt}, {len(tlv_frames)} frame(s), {size} bytes)",
        )

    return ProtocolInspectResult(
        detected_kind="unknown",
        size=size,
        protobuf=pb if pb.valid else None,
        summary=f"Unclassified binary payload ({size} bytes)",
    )


def inspect_protocol_file(
    path: Path,
    *,
    mode: ProtocolMode = "auto",
    max_items: int = 100,
) -> ProtocolInspectResult:
    """Read a file from disk and inspect it as a binary protocol payload or capture."""
    file_path = Path(path)
    return inspect_protocol_bytes(file_path.read_bytes(), mode=mode, max_items=max_items)
