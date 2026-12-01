"""Tests for Wave D: zero-dep binary protocol/capture inspector & Frida runtime bridge."""

from __future__ import annotations

import importlib.util
import json
import socket
import struct
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from rikune.static.protocol import (
    PcapPacketSummary,
    ProtobufDecodeResult,
    ProtobufField,
    ProtocolInspectResult,
    TlvFrame,
    decode_protobuf_wire,
    detect_tlv_frames,
    inspect_protocol_bytes,
    inspect_protocol_file,
    parse_pcap_bytes,
)

# ---------------------------------------------------------------------------
# Protobuf encoding test helpers
# ---------------------------------------------------------------------------


def _pb_varint(value: int) -> bytes:
    assert value >= 0
    out = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            out.append(chunk | 0x80)
        else:
            out.append(chunk)
            break
    return bytes(out)


def _pb_tag(field_number: int, wire_type: int) -> bytes:
    return _pb_varint((field_number << 3) | wire_type)


def _pb_zigzag_encode(n: int) -> int:
    return (n << 1) ^ (n >> 63) if n >= 0 else ((-n) << 1) - 1


def _pb_len_delim(field_number: int, payload: bytes) -> bytes:
    return _pb_tag(field_number, 2) + _pb_varint(len(payload)) + payload


def _build_nested_protobuf_sample() -> bytes:
    sub_msg = (
        _pb_tag(1, 0)
        + _pb_varint(42)
        + _pb_len_delim(2, b"sub-agent")
    )
    return b"".join(
        [
            _pb_tag(1, 0) + _pb_varint(_pb_zigzag_encode(-15)),
            _pb_len_delim(2, b"rikune-beacon"),
            _pb_len_delim(3, sub_msg),
            _pb_tag(4, 5) + struct.pack("<f", 3.5),
            _pb_tag(5, 1) + struct.pack("<d", 42.25),
        ]
    )


# ---------------------------------------------------------------------------
# Synthetic Ethernet / IPv4 / TCP / UDP / PCAP / PCAPNG builders
# ---------------------------------------------------------------------------


def _build_eth_ipv4_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
    tcp_hdr = struct.pack(
        ">HHIIBBHHH",
        src_port,
        dst_port,
        1000,
        2000,
        5 << 4,  # 20-byte header
        0x18,  # PSH + ACK
        65535,
        0,
        0,
    )
    total_len = 20 + len(tcp_hdr) + len(payload)
    ipv4_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,  # TCP
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ipv4_hdr + tcp_hdr + payload


def _build_eth_ipv4_udp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack(">H", 0x0800)
    udp_hdr = struct.pack(">HHHH", src_port, dst_port, 8 + len(payload), 0)
    total_len = 20 + len(udp_hdr) + len(payload)
    ipv4_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        2,
        0,
        64,
        17,  # UDP
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ipv4_hdr + udp_hdr + payload


def _build_classic_pcap(
    packets: list[tuple[int, int, bytes]],
    *,
    endian: str = "<",
    nanosecond: bool = False,
    link_type: int = 1,
) -> bytes:
    if endian == "<":
        magic = b"\x4d\x3c\xb2\xa1" if nanosecond else b"\xd4\xc3\xb2\xa1"
    else:
        magic = b"\xa1\xb2\x3c\x4d" if nanosecond else b"\xa1\xb2\xc3\xd4"
    ghdr = magic + struct.pack(f"{endian}HHiIII", 2, 4, 0, 0, 65535, link_type)
    chunks = [ghdr]
    for ts_sec, ts_sub, pkt in packets:
        chunks.append(struct.pack(f"{endian}IIII", ts_sec, ts_sub, len(pkt), len(pkt)))
        chunks.append(pkt)
    return b"".join(chunks)


def _pcapng_block(block_type: int, body: bytes, *, endian: str = "<") -> bytes:
    pad = (-len(body)) % 4
    padded_body = body + (b"\x00" * pad)
    total_len = 12 + len(padded_body)
    return (
        struct.pack(f"{endian}II", block_type, total_len)
        + padded_body
        + struct.pack(f"{endian}I", total_len)
    )


def _build_pcapng(packets: list[tuple[int, bytes]], *, endian: str = "<") -> bytes:
    # Section Header Block: byte-order magic (0x1a2b3c4d) + major(1) + minor(0) + section_len(-1)
    shb_body = struct.pack(f"{endian}IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb = _pcapng_block(0x0A0D0D0A, shb_body, endian=endian)

    # Interface Description Block: linktype=1 (Ethernet), reserved=0, snaplen=65535
    idb_body = struct.pack(f"{endian}HHI", 1, 0, 65535)
    idb = _pcapng_block(0x00000001, idb_body, endian=endian)

    blocks = [shb, idb]
    for ts_us, pkt in packets:
        ts_high = (ts_us >> 32) & 0xFFFFFFFF
        ts_low = ts_us & 0xFFFFFFFF
        epb_body = struct.pack(f"{endian}IIIII", 0, ts_high, ts_low, len(pkt), len(pkt)) + pkt
        blocks.append(_pcapng_block(0x00000006, epb_body, endian=endian))
    return b"".join(blocks)


def _load_frida_bridge_module() -> Any:
    bridge_path = Path(__file__).resolve().parent.parent / "bridges" / "frida_rikune_bridge.py"
    spec = importlib.util.spec_from_file_location("frida_rikune_bridge", bridge_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---------------------------------------------------------------------------
# Protobuf decoder tests
# ---------------------------------------------------------------------------


def test_decode_protobuf_nested_all_wire_types() -> None:
    raw = _build_nested_protobuf_sample()
    res = decode_protobuf_wire(raw)

    assert isinstance(res, ProtobufDecodeResult)
    assert res.valid is True
    assert res.error is None
    assert res.bytes_consumed == len(raw)
    assert res.total_bytes == len(raw)
    assert len(res.fields) == 5

    f1, f2, f3, f4, f5 = res.fields
    assert isinstance(f1, ProtobufField)
    assert f1.field_number == 1 and f1.wire_type == 0 and f1.wire_name == "varint"
    assert f1.value["unsigned"] == 29
    assert f1.value["zigzag"] == -15

    assert f2.field_number == 2 and f2.wire_type == 2 and f2.wire_name == "length_delimited"
    assert f2.value == "rikune-beacon"
    assert f2.raw_hex == b"rikune-beacon".hex()
    assert f2.nested == []

    assert f3.field_number == 3 and f3.wire_type == 2
    assert len(f3.nested) == 2
    assert f3.nested[0].field_number == 1
    assert f3.nested[0].value["unsigned"] == 42
    assert f3.nested[1].field_number == 2
    assert f3.nested[1].value == "sub-agent"

    assert f4.field_number == 4 and f4.wire_type == 5 and f4.wire_name == "fixed32"
    assert f4.value["f32"] == pytest.approx(3.5)
    assert f4.value["u32"] == struct.unpack("<I", struct.pack("<f", 3.5))[0]

    assert f5.field_number == 5 and f5.wire_type == 1 and f5.wire_name == "fixed64"
    assert f5.value["f64"] == pytest.approx(42.25)
    assert f5.value["u64"] == struct.unpack("<Q", struct.pack("<d", 42.25))[0]


@pytest.mark.parametrize(
    "bad_wire_type",
    [3, 4, 6, 7],
)
def test_decode_protobuf_rejects_invalid_wire_types(bad_wire_type: int) -> None:
    bad = _pb_tag(1, bad_wire_type) + b"\x01\x02\x03"
    res = decode_protobuf_wire(bad)
    assert res.valid is False
    assert res.error is not None
    assert "wire type" in res.error


def test_decode_protobuf_rejects_malformed_and_truncated() -> None:
    # Empty input
    assert decode_protobuf_wire(b"").valid is False

    # Field number 0
    assert decode_protobuf_wire(b"\x00\x01").valid is False

    # Truncated varint (MSB set on final byte)
    assert decode_protobuf_wire(_pb_tag(1, 0) + b"\x80\x80").valid is False

    # Truncated length-delimited field
    assert decode_protobuf_wire(_pb_tag(2, 2) + _pb_varint(20) + b"short").valid is False

    # Truncated fixed32 and fixed64
    assert decode_protobuf_wire(_pb_tag(4, 5) + b"\x01\x02").valid is False
    assert decode_protobuf_wire(_pb_tag(5, 1) + b"\x01\x02\x03\x04").valid is False


def test_inspect_protocol_auto_and_file_protobuf(tmp_path: Path) -> None:
    raw = _build_nested_protobuf_sample()
    res = inspect_protocol_bytes(raw, mode="auto")
    assert isinstance(res, ProtocolInspectResult)
    assert res.detected_kind == "protobuf"
    assert res.protobuf is not None and res.protobuf.valid is True
    assert len(res.protobuf.fields) == 5

    p = tmp_path / "beacon.pb"
    p.write_bytes(raw)
    file_res = inspect_protocol_file(p, mode="auto")
    assert file_res.detected_kind == "protobuf"
    assert file_res.size == len(raw)


# ---------------------------------------------------------------------------
# TLV / length-prefixed framing tests
# ---------------------------------------------------------------------------


def test_detect_tlv_tag1_len2be_multiframe() -> None:
    payloads = [(0x01, b"HELLO"), (0x02, b"WORLD!"), (0x10, b"\xde\xad\xbe\xef")]
    buf = b"".join(struct.pack(">BH", tag, len(data)) + data for tag, data in payloads)

    frames = detect_tlv_frames(buf)
    assert len(frames) == 3
    assert all(isinstance(f, TlvFrame) for f in frames)
    assert [f.header_format for f in frames] == ["tag1_len2be"] * 3
    assert [f.tag for f in frames] == [0x01, 0x02, 0x10]
    assert [f.length for f in frames] == [5, 6, 4]
    assert frames[0].offset == 0
    assert frames[0].payload_ascii == "HELLO"
    assert frames[1].offset == 8
    assert frames[1].payload_ascii == "WORLD!"
    assert frames[2].offset == 17
    assert frames[2].payload_hex == "deadbeef"
    assert frames[2].payload_ascii is None

    inspected = inspect_protocol_bytes(buf, mode="auto")
    assert inspected.detected_kind == "tlv"
    assert len(inspected.tlv_frames) == 3


def test_detect_tlv_u32be_len_multiframe() -> None:
    chunks = [b"auth-req", b"session-key-1234", b"ack"]
    buf = b"".join(struct.pack(">I", len(c)) + c for c in chunks)

    frames = detect_tlv_frames(buf)
    assert len(frames) == 3
    assert all(f.header_format == "u32be_len" for f in frames)
    assert all(f.tag is None for f in frames)
    assert [f.length for f in frames] == [8, 16, 3]
    assert [f.payload_ascii for f in frames] == ["auth-req", "session-key-1234", "ack"]


def test_detect_tlv_additional_layouts_and_single_exact_frame() -> None:
    # tag4be_len4be single exact frame covering 100% of buffer
    single = struct.pack(">II", 0xCAFE, 12) + b"0123456789ab"
    frames = detect_tlv_frames(single)
    assert len(frames) == 1
    assert frames[0].header_format == "tag4be_len4be"
    assert frames[0].tag == 0xCAFE
    assert frames[0].payload_ascii == "0123456789ab"

    # Unframed / all-zero garbage should not produce false frames
    assert detect_tlv_frames(b"\x00" * 32) == []
    assert detect_tlv_frames(b"\xff" * 16) == []


# ---------------------------------------------------------------------------
# Classic PCAP & PCAPNG tests
# ---------------------------------------------------------------------------


def test_parse_classic_pcap_http_and_protobuf_payloads() -> None:
    http_payload = b"POST /c2/beacon HTTP/1.1\r\nHost: 10.0.0.5\r\n\r\nok"
    pb_payload = _build_nested_protobuf_sample()
    udp_payload = b"ping-udp"

    pkt1 = _build_eth_ipv4_tcp("192.168.1.10", "10.0.0.5", 51234, 8080, http_payload)
    pkt2 = _build_eth_ipv4_tcp("10.0.0.5", "192.168.1.10", 8080, 51234, pb_payload)
    pkt3 = _build_eth_ipv4_udp("192.168.1.10", "8.8.8.8", 55555, 53, udp_payload)

    pcap_le = _build_classic_pcap(
        [(1700000000, 125000, pkt1), (1700000001, 500000, pkt2), (1700000002, 0, pkt3)],
        endian="<",
        nanosecond=False,
    )
    summaries = parse_pcap_bytes(pcap_le)
    assert len(summaries) == 3
    assert all(isinstance(p, PcapPacketSummary) for p in summaries)

    s0, s1, s2 = summaries
    assert s0.index == 0
    assert s0.timestamp == pytest.approx(1700000000.125)
    assert s0.src == "192.168.1.10:51234"
    assert s0.dst == "10.0.0.5:8080"
    assert s0.proto == "TCP"
    assert s0.payload_size == len(http_payload)
    assert s0.payload_ascii_preview is not None and "POST /c2/beacon" in s0.payload_ascii_preview

    assert s1.src == "10.0.0.5:8080"
    assert s1.dst == "192.168.1.10:51234"
    assert s1.proto == "TCP"
    assert s1.payload_size == len(pb_payload)
    assert s1.payload_hex_preview == pb_payload.hex()
    # Verify extracted TCP payload decodes back cleanly as Protobuf!
    decoded = decode_protobuf_wire(bytes.fromhex(s1.payload_hex_preview))
    assert decoded.valid is True
    assert len(decoded.fields) == 5

    assert s2.src == "192.168.1.10:55555"
    assert s2.dst == "8.8.8.8:53"
    assert s2.proto == "UDP"
    assert s2.payload_ascii_preview == "ping-udp"

    # Also verify big-endian nanosecond PCAP variant
    pcap_be_ns = _build_classic_pcap(
        [(1700000010, 250_000_000, pkt1)],
        endian=">",
        nanosecond=True,
    )
    be_res = inspect_protocol_bytes(pcap_be_ns, mode="auto")
    assert be_res.detected_kind == "pcap"
    assert len(be_res.pcap_packets) == 1
    assert be_res.pcap_packets[0].timestamp == pytest.approx(1700000010.25)
    assert be_res.pcap_packets[0].dst == "10.0.0.5:8080"


def test_parse_pcapng_tcp_http_and_protobuf(tmp_path: Path) -> None:
    http_payload = b"GET /stage2.bin HTTP/1.1\r\nHost: cdn.local\r\n\r\n"
    pb_payload = _build_nested_protobuf_sample()

    pkt1 = _build_eth_ipv4_tcp("172.16.0.2", "172.16.0.99", 44321, 443, http_payload)
    pkt2 = _build_eth_ipv4_tcp("172.16.0.99", "172.16.0.2", 443, 44321, pb_payload)

    pcapng = _build_pcapng(
        [(1_700_000_005_500_000, pkt1), (1_700_000_006_750_000, pkt2)],
        endian="<",
    )

    capture_file = tmp_path / "trace.pcapng"
    capture_file.write_bytes(pcapng)
    res = inspect_protocol_file(capture_file, mode="auto")

    assert res.detected_kind == "pcapng"
    assert len(res.pcap_packets) == 2

    p0, p1 = res.pcap_packets
    assert p0.src == "172.16.0.2:44321"
    assert p0.dst == "172.16.0.99:443"
    assert p0.proto == "TCP"
    assert p0.timestamp == pytest.approx(1700000005.5)
    assert p0.payload_ascii_preview is not None and "GET /stage2.bin" in p0.payload_ascii_preview

    assert p1.src == "172.16.0.99:443"
    assert p1.dst == "172.16.0.2:44321"
    assert p1.proto == "TCP"
    assert p1.payload_size == len(pb_payload)
    assert p1.payload_hex_preview == pb_payload.hex()


# ---------------------------------------------------------------------------
# Frida runtime bridge tests (must work cleanly without `frida` installed)
# ---------------------------------------------------------------------------


def test_frida_bridge_formatting_export_and_missing_frida_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bridge = _load_frida_bridge_module()

    # Simulate `frida` not installed
    monkeypatch.setitem(sys.modules, "frida", None)
    assert bridge.has_frida() is False
    with pytest.raises(RuntimeError, match="frida"):
        bridge.require_frida()

    sample_events = [
        {
            "event_type": "hook_call",
            "address": "0x401000",
            "module": "implant.exe",
            "symbol": "rc4_decrypt",
            "args": ["0x1000", "0x20"],
            "retval": "0x20",
        },
        {
            "event_type": "decrypted_buffer",
            "address": "0x401080",
            "symbol": "rc4_decrypt",
            "buffer_hex": b"secret-c2-token".hex(),
        },
        {
            "event_type": "tls_plaintext",
            "address": 0x7FF80010,
            "symbol": "SSL_write",
            "direction": "outbound",
            "endpoint": "c2.example:443",
            "plaintext": "POST /beacon HTTP/1.1",
        },
        {
            "event_type": "symbol_resolve",
            "address": "0x402000",
            "symbol": "InternetOpenW",
        },
    ]

    payload = bridge.events_to_rikune_payload(
        sample_events,
        sample_sha256="deadbeef" * 8,
        target="implant.exe",
    )
    assert payload["schema_version"] == 1
    assert payload["bridge"] == "frida"
    assert payload["event_count"] == 4
    assert payload["annotation_count"] == 4

    anns = payload["annotations"]
    assert anns[0]["kind"] == "comment"
    assert "implant.exe!rc4_decrypt" in anns[0]["value"]
    assert anns[1]["kind"] == "decoded_value"
    assert "secret-c2-token" in anns[1]["value"]
    assert anns[2]["kind"] == "decoded_value"
    assert "POST /beacon HTTP/1.1" in anns[2]["value"]
    assert anns[3]["kind"] == "rename"
    assert anns[3]["value"] == "InternetOpenW"
    assert all(a["verified"] is True for a in anns)

    out_path = tmp_path / "frida_annotations.json"
    written = bridge.export_annotations_json(
        sample_events,
        out_path,
        sample_sha256="deadbeef" * 8,
        target="implant.exe",
    )
    assert written == out_path
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["annotation_count"] == 4
    assert loaded["annotations"][1]["address_hex"] == "0x401080"


def test_frida_bridge_http_server_auth_push_and_self_test(tmp_path: Path) -> None:
    bridge = _load_frida_bridge_module()

    store = bridge.ObservationStore(sample_sha256="ab" * 32, target="demo")
    api_key = "test-secret-key-wave-d"

    with bridge.FridaBridgeServer(store, host="127.0.0.1", port=0, api_key=api_key) as server:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        # Unauthenticated request must fail with HTTP 401
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            opener.open(f"{server.url}/health", timeout=5.0)
        assert exc_info.value.code == 401

        # Authenticated GET /health succeeds
        req = urllib.request.Request(
            f"{server.url}/health",
            headers={"Authorization": f"Bearer {api_key}"},
        )
        with opener.open(req, timeout=5.0) as resp:
            health = json.loads(resp.read().decode("utf-8"))
        assert health["ok"] is True
        assert health["backend"] == "frida"

        # Push annotations to bridge via push_annotations_to_rikune
        push_resp = bridge.push_annotations_to_rikune(
            [
                {
                    "event_type": "decrypted_buffer",
                    "address": "0x403300",
                    "plaintext": "config=live",
                }
            ],
            server.url,
            api_key=api_key,
            sample_sha256="ab" * 32,
        )
        assert push_resp["ok"] is True
        assert push_resp["applied"] == 1

        # Verify /annotations returns the pushed annotation
        ann_req = urllib.request.Request(
            f"{server.url}/annotations",
            headers={"X-API-Key": api_key},
        )
        with opener.open(ann_req, timeout=5.0) as resp:
            ann_data = json.loads(resp.read().decode("utf-8"))
        assert len(ann_data["annotations"]) == 1
        assert "config=live" in ann_data["annotations"][0]["value"]

    # CLI --self-test with --out-annotations works cleanly without frida
    self_test_out = tmp_path / "selftest_out.json"
    exit_code = bridge.main(
        ["--self-test", "--out-annotations", str(self_test_out), "--sample-sha256", "cc" * 32]
    )
    assert exit_code == 0
    exported = json.loads(self_test_out.read_text(encoding="utf-8"))
    assert exported["event_count"] == 3
    assert exported["annotation_count"] == 3
    assert exported["sample_sha256"] == "cc" * 32
