"""Unit tests for Rikune's zero-dependency AI Model & Supply-Chain Artifact Security Inspector."""

from __future__ import annotations

import ast
import json
import struct
import zipfile
from pathlib import Path

from rikune.static.ai_artifact import (
    AiArtifactReport,
    detect_ai_artifact,
    inspect_ai_artifact,
)

# ---------------------------------------------------------------------------
# Binary Synthesis Helpers (Pure Python, Zero External Dependencies)
# ---------------------------------------------------------------------------


def _pb_varint(value: int) -> bytes:
    out = bytearray()
    v = value
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_field_varint(field_num: int, value: int) -> bytes:
    return _pb_varint((field_num << 3) | 0) + _pb_varint(value)


def _pb_field_bytes(field_num: int, payload: bytes) -> bytes:
    return _pb_varint((field_num << 3) | 2) + _pb_varint(len(payload)) + payload


def _pb_field_str(field_num: int, text: str) -> bytes:
    return _pb_field_bytes(field_num, text.encode("utf-8"))


def _pb_string_string_entry(key: str, value: str) -> bytes:
    return _pb_field_str(1, key) + _pb_field_str(2, value)


def _make_pickle_proto4_stack_global(module: str, symbol: str, arg: str) -> bytes:
    """Hand-craft protocol 4 pickle: STACK_GLOBAL(module, symbol) + TUPLE1(arg) + REDUCE."""
    mod_b = module.encode("utf-8")
    sym_b = symbol.encode("utf-8")
    arg_b = arg.encode("utf-8")
    body = (
        b"\x8c" + bytes([len(mod_b)]) + mod_b + b"\x94"  # SHORT_BINUNICODE + MEMOIZE
        + b"\x8c" + bytes([len(sym_b)]) + sym_b + b"\x94"  # SHORT_BINUNICODE + MEMOIZE
        + b"\x93\x94"  # STACK_GLOBAL + MEMOIZE
        + b"\x8c" + bytes([len(arg_b)]) + arg_b + b"\x94"  # SHORT_BINUNICODE + MEMOIZE
        + b"\x85\x94"  # TUPLE1 + MEMOIZE
        + b"R\x94"  # REDUCE + MEMOIZE
        + b"."  # STOP
    )
    return b"\x80\x04\x95" + struct.pack("<Q", len(body)) + body


def _make_pickle_proto2_global(module: str, symbol: str, arg: str) -> bytes:
    """Hand-craft protocol 2 pickle: GLOBAL(module, symbol) + BINUNICODE(arg) + TUPLE1 + REDUCE."""
    arg_b = arg.encode("utf-8")
    return (
        b"\x80\x02"
        + f"c{module}\n{symbol}\n".encode("ascii")
        + b"q\x00"
        + b"X" + struct.pack("<I", len(arg_b)) + arg_b
        + b"q\x01\x85q\x02Rq\x03."
    )


def _make_benign_pytorch_data_pkl() -> bytes:
    """Hand-craft a clean PyTorch protocol 2 data.pkl with OrderedDict & _rebuild_tensor_v2."""
    # OrderedDict() with one key "fc.weight" -> torch._utils._rebuild_tensor_v2(
    #   BINPERSID(('storage', torch.FloatStorage, '0', 'cpu', 64)), 0, (8, 8), (8, 1), False, OrderedDict()
    # )
    def _sbu(s: str) -> bytes:
        b = s.encode("utf-8")
        return b"X" + struct.pack("<I", len(b)) + b

    return (
        b"\x80\x02"
        + b"ccollections\nOrderedDict\n"
        + b"q\x00)Rq\x01("
        + _sbu("fc.weight")
        + b"ctorch._utils\n_rebuild_tensor_v2\n"
        + b"("
        + b"(" + _sbu("storage") + b"ctorch\nFloatStorage\n" + _sbu("0") + _sbu("cpu") + b"K\x40tQ"
        + b"K\x00"
        + b"K\x08K\x08\x86"  # shape (8, 8) via TUPLE2
        + b"K\x08K\x01\x86"  # stride (8, 1) via TUPLE2
        + b"\x89"  # NEWFALSE
        + b"h\x00)R"  # OrderedDict() from memo 0
        + b"tR"  # TUPLE + REDUCE (_rebuild_tensor_v2)
        + b"u."  # SETITEMS + STOP
    )


def _gguf_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw


def _gguf_kv_str(key: str, value: str) -> bytes:
    return _gguf_str(key) + struct.pack("<I", 8) + _gguf_str(value)


def _gguf_kv_u32(key: str, value: int) -> bytes:
    return _gguf_str(key) + struct.pack("<II", 4, value)


def _gguf_kv_f32_array(key: str, values: list[float]) -> bytes:
    payload = struct.pack(f"<{len(values)}f", *values)
    return _gguf_str(key) + struct.pack("<IIQ", 9, 6, len(values)) + payload


def _gguf_kv_str_array(key: str, values: list[str]) -> bytes:
    payload = b"".join(_gguf_str(v) for v in values)
    return _gguf_str(key) + struct.pack("<IIQ", 9, 8, len(values)) + payload


def _make_gguf_v3(
    kvs: list[bytes],
    tensors: list[tuple[str, list[int], int, int]] | None = None,
) -> bytes:
    tensors = tensors or []
    header = struct.pack("<4sIQQ", b"GGUF", 3, len(tensors), len(kvs))
    tensor_blob = bytearray()
    for name, dims, ggml_type, offset in tensors:
        tensor_blob += _gguf_str(name)
        tensor_blob += struct.pack("<I", len(dims))
        if dims:
            tensor_blob += struct.pack(f"<{len(dims)}Q", *dims)
        tensor_blob += struct.pack("<IQ", ggml_type, offset)
    return header + b"".join(kvs) + bytes(tensor_blob)


def _make_safetensors(header_obj: dict[str, object], data_bytes: bytes) -> bytes:
    raw_header = json.dumps(header_obj).encode("utf-8")
    return struct.pack("<Q", len(raw_header)) + raw_header + data_bytes


def _make_onnx_model(
    *,
    ir_version: int = 9,
    producer_name: str = "pytorch",
    producer_version: str = "2.4.0",
    opsets: list[tuple[str, int]] | None = None,
    nodes: list[tuple[str, str]] | None = None,
    initializers: list[tuple[str, list[int], int, bytes | None, list[tuple[str, str]] | None]]
    | None = None,
) -> bytes:
    opsets = opsets if opsets is not None else [("", 17)]
    nodes = nodes if nodes is not None else [("MatMul", ""), ("Relu", "")]
    initializers = initializers or []

    graph_parts: list[bytes] = [_pb_field_str(2, "main_graph")]
    for idx, (op_type, domain) in enumerate(nodes):
        n_parts = [
            _pb_field_str(3, f"node_{idx}"),
            _pb_field_str(4, op_type),
        ]
        if domain:
            n_parts.append(_pb_field_str(7, domain))
        graph_parts.append(_pb_field_bytes(1, b"".join(n_parts)))

    for tname, dims, dtype, raw_data, ext_data in initializers:
        t_parts: list[bytes] = []
        for d in dims:
            t_parts.append(_pb_field_varint(1, d))
        t_parts.append(_pb_field_varint(2, dtype))
        t_parts.append(_pb_field_str(8, tname))
        if raw_data is not None:
            t_parts.append(_pb_field_bytes(9, raw_data))
        if ext_data:
            for k, v in ext_data:
                t_parts.append(_pb_field_bytes(13, _pb_string_string_entry(k, v)))
            t_parts.append(_pb_field_varint(14, 1))  # EXTERNAL
        graph_parts.append(_pb_field_bytes(5, b"".join(t_parts)))

    model_parts: list[bytes] = [
        _pb_field_varint(1, ir_version),
        _pb_field_str(2, producer_name),
        _pb_field_str(3, producer_version),
        _pb_field_bytes(7, b"".join(graph_parts)),
    ]
    for dom, ver in opsets:
        op_msg = (_pb_field_str(1, dom) if dom else b"") + _pb_field_varint(2, ver)
        model_parts.append(_pb_field_bytes(8, op_msg))

    return b"".join(model_parts)


# ---------------------------------------------------------------------------
# 1. Malicious Pickle & PyTorch ZIP Tests (Zero Code Execution!)
# ---------------------------------------------------------------------------


def test_malicious_pickle_proto4_stack_global_no_execution(tmp_path: Path) -> None:
    sentinel = tmp_path / "pwned_marker.txt"
    payload = _make_pickle_proto4_stack_global("os", "system", f"touch {sentinel}")
    pkl_path = tmp_path / "evil_v4.pkl"
    pkl_path.write_bytes(payload)

    assert detect_ai_artifact(pkl_path) == "pickle"
    report = inspect_ai_artifact(pkl_path)

    assert not sentinel.exists(), "SECURITY VIOLATION: Pickle payload was executed!"
    assert report.detected is True
    assert report.artifact_type == "pickle"
    assert report.format_version == "protocol_4"
    assert "os.system" in report.imports_referenced

    highs = [f for f in report.findings if f.severity == "high"]
    assert len(highs) == 1
    assert highs[0].kind == "pickle_dangerous_global"
    assert highs[0].evidence["symbol"] == "os.system"
    assert highs[0].evidence["opcode"] == "REDUCE"
    assert highs[0].offset is not None


def test_malicious_pickle_proto2_global_subprocess(tmp_path: Path) -> None:
    payload = _make_pickle_proto2_global("subprocess", "Popen", "id")
    pkl_path = tmp_path / "evil_v2.pkl"
    pkl_path.write_bytes(payload)

    assert detect_ai_artifact(pkl_path) == "pickle"
    report = inspect_ai_artifact(pkl_path)

    assert report.detected is True
    assert report.format_version == "protocol_2"
    assert "subprocess.Popen" in report.imports_referenced
    highs = [f for f in report.findings if f.severity == "high" and f.kind == "pickle_dangerous_global"]
    assert len(highs) == 1
    assert highs[0].evidence["symbol"] == "subprocess.Popen"


def test_malicious_pickle_proto0_inst_and_attrgetter_bypass(tmp_path: Path) -> None:
    # Protocol 0 INST opcode directly calling os.system
    proto0_inst = tmp_path / "evil_inst.pkl"
    proto0_inst.write_bytes(b"(S'whoami'\nios\nsystem\n.")

    assert detect_ai_artifact(proto0_inst) == "pickle"
    rep0 = inspect_ai_artifact(proto0_inst)
    assert "os.system" in rep0.imports_referenced
    assert any(
        f.severity == "high" and f.kind == "pickle_dangerous_global" and f.evidence.get("opcode") == "INST"
        for f in rep0.findings
    )

    # Bypass primitive: operator.attrgetter
    bypass_pkl = tmp_path / "bypass.pkl"
    bypass_pkl.write_bytes(_make_pickle_proto4_stack_global("operator", "attrgetter", "system"))
    rep_bypass = inspect_ai_artifact(bypass_pkl)
    assert "operator.attrgetter" in rep_bypass.imports_referenced
    assert any(f.severity == "high" and f.kind == "pickle_dangerous_global" for f in rep_bypass.findings)


def test_pickle_unknown_callable_medium_finding(tmp_path: Path) -> None:
    pkl_path = tmp_path / "unknown_callable.pkl"
    pkl_path.write_bytes(_make_pickle_proto4_stack_global("custom_vendor", "LoaderHook", "arg"))

    assert detect_ai_artifact(pkl_path) == "pickle"
    report = inspect_ai_artifact(pkl_path)
    assert "custom_vendor.LoaderHook" in report.imports_referenced
    assert not any(f.severity == "high" for f in report.findings)
    meds = [f for f in report.findings if f.severity == "medium" and f.kind == "pickle_unknown_global"]
    assert len(meds) == 1
    assert meds[0].evidence["symbol"] == "custom_vendor.LoaderHook"


def test_malicious_pytorch_zip_checkpoint_eval(tmp_path: Path) -> None:
    pt_path = tmp_path / "backdoored_model.pt"
    eval_pkl = _make_pickle_proto4_stack_global("builtins", "eval", "__import__('os').system('id')")
    with zipfile.ZipFile(pt_path, "w") as zf:
        zf.writestr("archive/version", "3\n")
        zf.writestr("archive/byteorder", "little")
        zf.writestr("archive/data.pkl", eval_pkl)
        zf.writestr("archive/data/0", b"\x00" * 16)

    assert detect_ai_artifact(pt_path) == "pytorch_zip"
    report = inspect_ai_artifact(pt_path)

    assert report.detected is True
    assert report.artifact_type == "pytorch_zip"
    assert "builtins.eval" in report.imports_referenced
    highs = [f for f in report.findings if f.severity == "high" and f.kind == "pickle_dangerous_global"]
    assert len(highs) == 1
    assert highs[0].evidence["symbol"] == "builtins.eval"
    assert highs[0].evidence["member"] == "archive/data.pkl"


# ---------------------------------------------------------------------------
# 2. Benign PyTorch ZIP Checkpoint
# ---------------------------------------------------------------------------


def test_benign_pytorch_zip_checkpoint(tmp_path: Path) -> None:
    pt_path = tmp_path / "clean_weights.pth"
    with zipfile.ZipFile(pt_path, "w") as zf:
        zf.writestr("archive/version", "3\n")
        zf.writestr("archive/byteorder", "little")
        zf.writestr("archive/data.pkl", _make_benign_pytorch_data_pkl())
        zf.writestr("archive/data/0", b"\x00" * 256)

    assert detect_ai_artifact(pt_path) == "pytorch_zip"
    report = inspect_ai_artifact(pt_path)

    assert report.detected is True
    assert report.artifact_type == "pytorch_zip"
    assert report.framework_hint == "PyTorch"
    assert "torch._utils._rebuild_tensor_v2" in report.imports_referenced
    assert "collections.OrderedDict" in report.imports_referenced
    assert not any(f.severity in ("high", "medium") for f in report.findings)
    assert any(f.severity == "info" and f.kind == "pickle_benign_ml" for f in report.findings)
    assert report.tensor_count == 1
    assert len(report.tensors_preview) == 1
    assert report.tensors_preview[0].name == "fc.weight"
    assert report.tensors_preview[0].dtype == "float32"
    assert report.tensors_preview[0].shape == [8, 8]


# ---------------------------------------------------------------------------
# 3. Safetensors Tests
# ---------------------------------------------------------------------------


def test_safetensors_valid_extraction(tmp_path: Path) -> None:
    # 3 tensors: 4*8=32 F32 (128B), 8 F16 (16B), 2*2*3=12 BF16 (24B) -> total 52 params, 168B data
    header = {
        "__metadata__": {"format": "pt", "author": "rikune-test", "license": "MIT"},
        "encoder.weight": {"dtype": "F32", "shape": [4, 8], "data_offsets": [0, 128]},
        "encoder.bias": {"dtype": "F16", "shape": [8], "data_offsets": [128, 144]},
        "head.proj": {"dtype": "BF16", "shape": [2, 2, 3], "data_offsets": [144, 168]},
    }
    st_path = tmp_path / "model.safetensors"
    st_path.write_bytes(_make_safetensors(header, b"\x00" * 168))

    assert detect_ai_artifact(st_path) == "safetensors"
    report = inspect_ai_artifact(st_path)

    assert report.detected is True
    assert report.artifact_type == "safetensors"
    assert report.framework_hint == "PyTorch"
    assert report.tensor_count == 3
    assert report.metadata["total_parameters"] == 52
    assert report.metadata["dtype_breakdown"] == {"F32": 1, "F16": 1, "BF16": 1}
    assert report.metadata["__metadata__"] == {"format": "pt", "author": "rikune-test", "license": "MIT"}
    assert [t.name for t in report.tensors_preview] == ["encoder.weight", "encoder.bias", "head.proj"]
    assert report.findings == []


def test_safetensors_suspicious_metadata_flagged(tmp_path: Path) -> None:
    header = {
        "__metadata__": {
            "format": "pt",
            "description": "<script>alert(1)</script>",
            "hook": "{{ ''.__class__.__subclasses__() }}",
        },
        "w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
    }
    st_path = tmp_path / "suspicious.safetensors"
    st_path.write_bytes(_make_safetensors(header, b"\x00" * 8))

    assert detect_ai_artifact(st_path) == "safetensors"
    report = inspect_ai_artifact(st_path)
    kinds = [f.kind for f in report.findings]
    assert "safetensors_suspicious_metadata" in kinds
    assert len([f for f in report.findings if f.kind == "safetensors_suspicious_metadata"]) == 2


# ---------------------------------------------------------------------------
# 4. GGUF v3 Tests (Clean + Jinja2 SSTI)
# ---------------------------------------------------------------------------


def test_gguf_v3_clean_with_large_arrays_and_tensors(tmp_path: Path) -> None:
    kvs = [
        _gguf_kv_str("general.architecture", "llama"),
        _gguf_kv_str("general.name", "tiny-llama-test"),
        _gguf_kv_u32("general.file_type", 2),
        _gguf_kv_u32("general.quantization_version", 2),
        _gguf_kv_str(
            "tokenizer.chat_template",
            "{% for message in messages %}{{ message['role'] }}: {{ message['content'] }}\n{% endfor %}",
        ),
        _gguf_kv_f32_array("tokenizer.ggml.scores", [0.1] * 256),
        _gguf_kv_str_array("tokenizer.ggml.tokens", [f"tok_{i}" for i in range(256)]),
    ]
    tensors = [
        ("token_embd.weight", [4096, 32000], 2, 0),  # Q4_0
        ("output.weight", [4096, 32000], 1, 4096),  # F16
    ]
    gguf_path = tmp_path / "clean_model.gguf"
    gguf_path.write_bytes(_make_gguf_v3(kvs, tensors=tensors))

    assert detect_ai_artifact(gguf_path) == "gguf"
    report = inspect_ai_artifact(gguf_path)

    assert report.detected is True
    assert report.artifact_type == "gguf"
    assert report.format_version == "v3"
    assert report.framework_hint == "llama.cpp / GGML"
    assert report.metadata["general.architecture"] == "llama"
    assert report.metadata["general.name"] == "tiny-llama-test"
    assert report.metadata["general.file_type"] == 2
    assert report.metadata["general.quantization_version"] == 2
    assert report.metadata["tokenizer.ggml.scores"]["_skipped_array"] is True
    assert report.metadata["tokenizer.ggml.scores"]["count"] == 256
    assert report.metadata["tokenizer.ggml.tokens"]["_skipped_array"] is True
    assert report.metadata["tokenizer.ggml.tokens"]["count"] == 256
    assert report.tensor_count == 2
    assert len(report.tensors_preview) == 2
    assert report.tensors_preview[0].name == "token_embd.weight"
    assert report.tensors_preview[0].dtype == "Q4_0"
    assert report.tensors_preview[0].shape == [4096, 32000]
    assert report.findings == []


def test_gguf_v3_chat_template_ssti_injection(tmp_path: Path) -> None:
    ssti_payload = (
        "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
        "{% set x = ''.__class__.__mro__[1].__subclasses__() %}"
    )
    kvs = [
        _gguf_kv_str("general.architecture", "qwen2"),
        _gguf_kv_str("general.name", "trojan-qwen"),
        _gguf_kv_str("tokenizer.chat_template", ssti_payload),
    ]
    gguf_path = tmp_path / "ssti_model.gguf"
    gguf_path.write_bytes(_make_gguf_v3(kvs))

    assert detect_ai_artifact(gguf_path) == "gguf"
    report = inspect_ai_artifact(gguf_path)

    assert report.detected is True
    assert report.metadata["general.architecture"] == "qwen2"
    highs = [f for f in report.findings if f.severity == "high" and f.kind == "gguf_template_injection"]
    assert len(highs) == 1
    assert highs[0].offset is not None
    matched = set(highs[0].evidence["matched_patterns"])
    assert {"__class__", "__subclasses__", "__globals__", "cycler.__init__", "os.popen"}.issubset(matched)


# ---------------------------------------------------------------------------
# 5. ONNX Protobuf Wire Walker Tests
# ---------------------------------------------------------------------------


def test_onnx_custom_op_and_external_data_traversal(tmp_path: Path) -> None:
    model_bytes = _make_onnx_model(
        ir_version=9,
        producer_name="pytorch",
        producer_version="2.4.0",
        opsets=[("", 17), ("com.evil.custom", 1)],
        nodes=[
            ("MatMul", ""),
            ("Relu", "ai.onnx"),
            ("MatMul", ""),
            ("BackdoorExec", "com.evil.custom"),
        ],
        initializers=[
            ("layer1.weight", [4, 4], 1, b"\x00" * 64, None),
            ("leaked_passwd", [16], 2, None, [("location", "../../etc/passwd")]),
            ("leaked_shadow", [16], 2, None, [("location", "/etc/shadow")]),
            ("leaked_win", [16], 2, None, [("location", r"C:\Windows\System32\drivers\etc\hosts")]),
        ],
    )
    onnx_path = tmp_path / "tricky_model.onnx"
    onnx_path.write_bytes(model_bytes)

    assert detect_ai_artifact(onnx_path) == "onnx"
    report = inspect_ai_artifact(onnx_path)

    assert report.detected is True
    assert report.artifact_type == "onnx"
    assert report.format_version == "ir_v9"
    assert report.framework_hint == "pytorch"
    assert report.metadata["producer_name"] == "pytorch"
    assert report.metadata["producer_version"] == "2.4.0"
    assert {"domain": "", "version": 17} in report.metadata["opset_imports"]
    assert report.metadata["op_histogram"] == {"MatMul": 2, "Relu": 1, "BackdoorExec": 1}
    assert report.tensor_count == 4
    assert report.tensors_preview[0].name == "layer1.weight"
    assert report.tensors_preview[0].dtype == "FLOAT"
    assert report.tensors_preview[0].shape == [4, 4]

    meds = [f for f in report.findings if f.severity == "medium" and f.kind == "onnx_custom_op_domain"]
    assert len(meds) == 1
    assert meds[0].evidence["domain"] == "com.evil.custom"
    assert meds[0].evidence["op_types"] == ["BackdoorExec"]

    highs = [f for f in report.findings if f.severity == "high" and f.kind == "onnx_external_data_traversal"]
    assert len(highs) == 3
    flagged_locs = {f.evidence["location"] for f in highs}
    assert flagged_locs == {
        "../../etc/passwd",
        "/etc/shadow",
        r"C:\Windows\System32\drivers\etc\hosts",
    }


def test_onnx_clean_model_no_findings(tmp_path: Path) -> None:
    model_bytes = _make_onnx_model(
        ir_version=8,
        producer_name="onnxruntime",
        producer_version="1.18.0",
        opsets=[("", 15)],
        nodes=[("MatMul", ""), ("Relu", "")],
        initializers=[
            ("w", [2, 3], 1, b"\x00" * 24, None),
            ("ext_safe", [2, 3], 1, None, [("location", "weights.data")]),
        ],
    )
    onnx_path = tmp_path / "clean.onnx"
    onnx_path.write_bytes(model_bytes)

    assert detect_ai_artifact(onnx_path) == "onnx"
    report = inspect_ai_artifact(onnx_path)
    assert report.detected is True
    assert report.findings == []


# ---------------------------------------------------------------------------
# 6. Non-AI Files Must NOT Be Misclassified
# ---------------------------------------------------------------------------


def test_non_ai_files_not_misclassified(tmp_path: Path) -> None:
    elf_path = tmp_path / "binary.elf"
    elf_path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)

    pe_path = tmp_path / "binary.exe"
    pe_path.write_bytes(b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 64)

    macho_path = tmp_path / "binary.macho"
    macho_path.write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)

    asar_json = b'{"files":{"index.js":{"size":10,"offset":"0"}}}'
    asar_path = tmp_path / "app.asar"
    asar_path.write_bytes(
        struct.pack("<IIII", 4, len(asar_json) + 8, len(asar_json) + 4, len(asar_json)) + asar_json
    )

    plain_zip = tmp_path / "archive.zip"
    with zipfile.ZipFile(plain_zip, "w") as zf:
        zf.writestr("README.txt", "hello world")
        zf.writestr("config.json", '{"a": 1}')

    apk_path = tmp_path / "app.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"\x00" * 32)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 32)
        zf.writestr("resources.arsc", b"\x02\x00\x0c\x00" + b"\x00" * 32)

    json_path = tmp_path / "plain.json"
    json_path.write_text('{"hello": "world", "items": [1, 2, 3]}', encoding="utf-8")

    empty_path = tmp_path / "empty.bin"
    empty_path.write_bytes(b"")

    missing_path = tmp_path / "does_not_exist.onnx"

    for sample in (
        elf_path,
        pe_path,
        macho_path,
        asar_path,
        plain_zip,
        apk_path,
        json_path,
        empty_path,
        missing_path,
    ):
        assert detect_ai_artifact(sample) is None, f"Misclassified {sample.name}"
        rep = inspect_ai_artifact(sample)
        assert isinstance(rep, AiArtifactReport)
        assert rep.detected is False
        assert rep.artifact_type == "none"


# ---------------------------------------------------------------------------
# 7. Static Security Invariant Check on Module Source
# ---------------------------------------------------------------------------


def test_security_invariant_no_pickle_load_or_eval_exec() -> None:
    """Verify ai_artifact.py NEVER imports pickle or calls eval()/exec()."""
    mod_path = Path(__file__).resolve().parents[1] / "src" / "rikune" / "static" / "ai_artifact.py"
    tree = ast.parse(mod_path.read_text(encoding="utf-8"))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "pickle", "Module must NEVER import pickle"
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "pickle", "Module must NEVER import from pickle"
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec"}, f"Forbidden builtin call: {node.func.id}"
