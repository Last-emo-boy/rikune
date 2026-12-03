"""Zero-dependency pure-Python AI Model & Supply-Chain Artifact Security Inspector.

Supports safe, strictly read-only static inspection of:
- Python Pickle (``.pkl`` / ``.pickle``, protocols 0–5) via ``pickletools.genops``
- PyTorch ZIP checkpoints (``.pt`` / ``.pth`` / ``.bin`` containing ``data.pkl`` / ``*.pkl``)
- Safetensors (``.safetensors``) JSON headers, tensor summaries, and metadata screening
- GGUF (``llama.cpp`` ``.gguf`` v2/v3) binary headers, typed KV pairs, and chat-template SSTI checks
- ONNX (``.onnx``) pure-Python Protobuf wire walking for ops, custom domains, and external-data traversal

SECURITY INVARIANT:
This module NEVER imports ``pickle`` and NEVER calls ``pickle.load``, ``pickle.loads``,
``eval``, or ``exec`` on untrusted input. All Pickle streams are analyzed read-only
with ``pickletools.genops``.
"""

from __future__ import annotations

import contextlib
import io
import json
import math
import pickletools
import re
import struct
import zipfile
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Literal

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Public Pydantic Models
# ---------------------------------------------------------------------------


class AiArtifactFinding(BaseModel):
    """Single security or structural finding in an AI model artifact."""

    severity: Literal["high", "medium", "low", "info"]
    kind: str
    summary: str
    offset: int | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class AiTensorSummary(BaseModel):
    """Compact tensor descriptor extracted from an AI model artifact."""

    name: str
    dtype: str = "unknown"
    shape: list[int] = Field(default_factory=list)


class AiArtifactReport(BaseModel):
    """Structured security & metadata inspection report for an AI model artifact."""

    detected: bool
    artifact_type: str
    format_version: str | None = None
    framework_hint: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    imports_referenced: list[str] = Field(default_factory=list)
    tensor_count: int = 0
    tensors_preview: list[AiTensorSummary] = Field(default_factory=list)
    findings: list[AiArtifactFinding] = Field(default_factory=list)
    summary: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Constants & Signatures
# ---------------------------------------------------------------------------

_GGUF_MAGIC = b"GGUF"
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

# Non-AI binary/archive/media prefixes rejected immediately by detect_ai_artifact.
_NON_AI_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",  # ELF
    b"MZ",  # PE / DOS
    b"\xfe\xed\xfa\xce",  # Mach-O 32 BE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 LE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
    b"\xca\xfe\xba\xbe",  # Mach-O Fat BE / Java class
    b"\xbe\xba\xfe\xca",  # Mach-O Fat LE
    b"\xca\xfe\xba\xbf",  # Mach-O Fat 64 BE
    b"\xbf\xba\xfe\xca",  # Mach-O Fat 64 LE
    b"\x00asm",  # WebAssembly
    b"dex\n",  # Android DEX
    b"dey\n",  # Android ODEX
    b"%PDF",  # PDF
    b"\x89PNG\r\n\x1a\n",  # PNG
    b"\xff\xd8\xff",  # JPEG
    b"GIF87a",
    b"GIF89a",
    b"\x1f\x8b",  # GZIP
    b"\xfd7zXZ\x00",  # XZ
    b"\x28\xb5\x2f\xfd",  # ZSTD
    b"BZh",  # BZIP2
    b"7z\xbc\xaf\x27\x1c",  # 7Z
    b"SQLite format 3\x00",
    b"#!",  # Script shebang
)

_MAX_SAFETENSORS_HEADER = 100_000_000
_MAX_PICKLE_READ_BYTES = 64 * 1024 * 1024
_MAX_PICKLE_OPS = 500_000
_MAX_PICKLE_DETECT_BYTES = 2 * 1024 * 1024
_MAX_PICKLE_DETECT_OPS = 4096
_MAX_ZIP_PKL_MEMBERS = 64
_MAX_GGUF_KV_COUNT = 200_000
_MAX_GGUF_STRING_BYTES = 1024 * 1024
_MAX_GGUF_ARRAY_KEEP = 32
_MAX_GGUF_STRING_ARRAY_SKIP = 2_000_000
_MAX_ONNX_PROTO_STRING_BYTES = 64 * 1024
_MAX_ONNX_NODES = 1_000_000
_MAX_ONNX_INITIALIZERS = 500_000

_PICKLE_EXTENSIONS = frozenset({".pkl", ".pickle", ".pck", ".dill", ".joblib"})

# Exact dangerous globals (module.symbol) -> HIGH severity
_DANGEROUS_PICKLE_EXACT: frozenset[str] = frozenset(
    {
        "os.system",
        "os.popen",
        "os.popen2",
        "os.popen3",
        "os.popen4",
        "os.startfile",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.chmod",
        "os.chown",
        "os.kill",
        "os.putenv",
        "os.environ",
        "posix.system",
        "posix.popen",
        "nt.system",
        "nt.popen",
        "nt.startfile",
        "builtins.eval",
        "builtins.exec",
        "builtins.__import__",
        "builtins.compile",
        "builtins.getattr",
        "builtins.setattr",
        "builtins.delattr",
        "builtins.open",
        "builtins.breakpoint",
        "__builtin__.eval",
        "__builtin__.exec",
        "__builtin__.__import__",
        "__builtin__.compile",
        "__builtin__.getattr",
        "__builtin__.setattr",
        "__builtin__.delattr",
        "__builtin__.open",
        "importlib.import_module",
        "importlib._bootstrap.__import__",
        "marshal.loads",
        "marshal.load",
        "types.CodeType",
        "types.FunctionType",
        "types.ModuleType",
        "webbrowser.open",
        "webbrowser.open_new",
        "webbrowser.open_new_tab",
        "shutil.rmtree",
        "shutil.move",
        "operator.attrgetter",
        "operator.methodcaller",
        "pty.spawn",
        "pickle.loads",
        "pickle.load",
        "_pickle.loads",
        "_pickle.load",
        "cPickle.loads",
        "cPickle.load",
        "codecs.open",
        "sys.modules",
        "torch.hub.load",
        "torch.serialization.load",
        "numpy.load",
    }
)

# Dangerous module/symbol prefixes -> HIGH severity
_DANGEROUS_PICKLE_PREFIXES: tuple[str, ...] = (
    "subprocess.",
    "runpy.",
    "ctypes.",
    "socket.",
    "urllib.",
    "urllib2.",
    "http.client.",
    "requests.",
    "pip.",
    "os.exec",
    "os.spawn",
    "os.fork",
    "posix.exec",
    "posix.spawn",
    "posix.fork",
    "nt.exec",
    "nt.spawn",
    "commands.",
    "popen2.",
    "importlib.util.",
    "xmlrpc.",
    "ftplib.",
    "smtplib.",
)

# Benign ML/standard pickle allowlist (checked ONLY after dangerous list)
_BENIGN_PICKLE_EXACT: frozenset[str] = frozenset(
    {
        "collections.OrderedDict",
        "collections.defaultdict",
        "builtins.slice",
        "builtins.set",
        "builtins.frozenset",
        "builtins.bytearray",
        "builtins.complex",
        "builtins.range",
        "builtins.object",
        "builtins.dict",
        "builtins.list",
        "builtins.tuple",
        "builtins.int",
        "builtins.float",
        "builtins.str",
        "builtins.bytes",
        "builtins.bool",
        "__builtin__.slice",
        "__builtin__.set",
        "__builtin__.frozenset",
        "__builtin__.bytearray",
        "__builtin__.complex",
        "codecs.encode",
        "_codecs.encode",
        "copyreg._reconstructor",
        "copy_reg._reconstructor",
    }
)

_BENIGN_PICKLE_PREFIXES: tuple[str, ...] = (
    "torch.",
    "numpy.",
    "sklearn.",
    "scipy.",
    "pandas.",
    "transformers.",
)

# PyTorch storage class -> canonical dtype
_TORCH_STORAGE_DTYPES: dict[str, str] = {
    "FloatStorage": "float32",
    "DoubleStorage": "float64",
    "HalfStorage": "float16",
    "BFloat16Storage": "bfloat16",
    "ByteStorage": "uint8",
    "CharStorage": "int8",
    "ShortStorage": "int16",
    "IntStorage": "int32",
    "LongStorage": "int64",
    "BoolStorage": "bool",
    "ComplexFloatStorage": "complex64",
    "ComplexDoubleStorage": "complex128",
    "QUInt8Storage": "quint8",
    "QInt8Storage": "qint8",
    "QInt32Storage": "qint32",
    "Float8_e4m3fnStorage": "float8_e4m3fn",
    "Float8_e5m2Storage": "float8_e5m2",
}

# GGUF scalar value types -> (type_name, struct_fmt, byte_size)
_GGUF_SCALAR_TYPES: dict[int, tuple[str, str, int]] = {
    0: ("UINT8", "<B", 1),
    1: ("INT8", "<b", 1),
    2: ("UINT16", "<H", 2),
    3: ("INT16", "<h", 2),
    4: ("UINT32", "<I", 4),
    5: ("INT32", "<i", 4),
    6: ("FLOAT32", "<f", 4),
    7: ("BOOL", "<?", 1),
    10: ("UINT64", "<Q", 8),
    11: ("INT64", "<q", 8),
    12: ("FLOAT64", "<d", 8),
}
_GGUF_TYPE_STRING = 8
_GGUF_TYPE_ARRAY = 9

_GGML_TENSOR_TYPES: dict[int, str] = {
    0: "F32",
    1: "F16",
    2: "Q4_0",
    3: "Q4_1",
    6: "Q5_0",
    7: "Q5_1",
    8: "Q8_0",
    9: "Q8_1",
    10: "Q2_K",
    11: "Q3_K",
    12: "Q4_K",
    13: "Q5_K",
    14: "Q6_K",
    15: "Q8_K",
    16: "IQ2_XXS",
    17: "IQ2_XS",
    18: "IQ3_XXS",
    19: "IQ1_S",
    20: "IQ4_NL",
    21: "IQ3_S",
    22: "IQ2_S",
    23: "IQ4_XS",
    24: "I8",
    25: "I16",
    26: "I32",
    27: "I64",
    28: "F64",
    29: "IQ1_M",
    30: "BF16",
}

_GGUF_KEY_METADATA = frozenset(
    {
        "general.architecture",
        "general.name",
        "general.file_type",
        "general.quantization_version",
        "general.author",
        "general.license",
        "general.description",
        "tokenizer.chat_template",
        "tokenizer.ggml.model",
    }
)

# Jinja2 SSTI / code-execution patterns for GGUF chat templates
_GGUF_SSTI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("__class__", re.compile(r"__class__", re.IGNORECASE)),
    ("__subclasses__", re.compile(r"__subclasses__", re.IGNORECASE)),
    ("__globals__", re.compile(r"__globals__", re.IGNORECASE)),
    ("__builtins__", re.compile(r"__builtins__", re.IGNORECASE)),
    ("__mro__", re.compile(r"__mro__", re.IGNORECASE)),
    ("__bases__", re.compile(r"__bases?__", re.IGNORECASE)),
    ("__import__", re.compile(r"__import__", re.IGNORECASE)),
    ("cycler.__init__", re.compile(r"cycler\s*\.\s*__init__", re.IGNORECASE)),
    ("lipsum.__globals__", re.compile(r"lipsum\s*\.\s*__globals__", re.IGNORECASE)),
    ("joiner.__init__", re.compile(r"joiner\s*\.\s*__init__", re.IGNORECASE)),
    ("namespace.__init__", re.compile(r"namespace\s*\.\s*__init__", re.IGNORECASE)),
    ("os.popen", re.compile(r"\bos\s*\.\s*popen\b", re.IGNORECASE)),
    ("os.system", re.compile(r"\bos\s*\.\s*system\b", re.IGNORECASE)),
    ("subprocess", re.compile(r"\bsubprocess\b", re.IGNORECASE)),
    ("popen_call", re.compile(r"\.popen\s*\(", re.IGNORECASE)),
    ("eval_or_exec", re.compile(r"\b(?:eval|exec)\s*\(", re.IGNORECASE)),
    ("import_module", re.compile(r"\bimport_module\b", re.IGNORECASE)),
)

# Suspicious metadata patterns for Safetensors __metadata__
_SAFETENSORS_SUSPICIOUS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("html_script_tag", re.compile(r"<\s*script\b", re.IGNORECASE)),
    ("javascript_uri", re.compile(r"javascript\s*:", re.IGNORECASE)),
    ("html_event_handler", re.compile(r"\bon(?:error|load|click)\s*=", re.IGNORECASE)),
    ("jinja_ssti", re.compile(r"\{\{.*?(?:__class__|__subclasses__|__globals__|__builtins__|__import__|cycler|lipsum|popen|system).*?\}\}", re.IGNORECASE | re.DOTALL)),
    ("jinja_expression", re.compile(r"\{\%.*?\%\}|\{\{.*?\}\}", re.DOTALL)),
    ("shell_command_sub", re.compile(r"\$\([^)]{2,}\)|`[^`]{2,}`")),
    ("shell_pipe_exec", re.compile(r"(?:;|\||&&)\s*(?:sh|bash|zsh|cmd|powershell|curl|wget|nc|python3?)\b", re.IGNORECASE)),
    ("python_code_exec", re.compile(r"\b(?:os\.system|os\.popen|subprocess\.|eval\(|exec\(|__import__\()", re.IGNORECASE)),
)

# ONNX Protobuf schemas & standard domains
_ONNX_STANDARD_DOMAINS = frozenset({"", "ai.onnx", "ai.onnx.ml", "ai.onnx.preview.training"})

# Expected wire types for top-level ONNX ModelProto fields
_ONNX_MODEL_FIELD_WIRES: dict[int, int] = {
    1: 0,  # ir_version (int64)
    2: 2,  # producer_name (string)
    3: 2,  # producer_version (string)
    4: 2,  # domain (string)
    5: 0,  # model_version (int64)
    6: 2,  # doc_string (string)
    7: 2,  # graph (GraphProto)
    8: 2,  # opset_import (OperatorSetIdProto)
    14: 2,  # metadata_props (StringStringEntryProto)
    20: 2,  # training_info (TrainingInfoProto)
    25: 2,  # functions (FunctionProto)
}

_ONNX_GRAPH_FIELD_WIRES: dict[int, int] = {
    1: 2,  # node (NodeProto)
    2: 2,  # name (string)
    5: 2,  # initializer (TensorProto)
    10: 2,  # doc_string (string)
    11: 2,  # input (ValueInfoProto)
    12: 2,  # output (ValueInfoProto)
    13: 2,  # value_info (ValueInfoProto)
    14: 2,  # quantization_annotation
    15: 2,  # sparse_initializer
    16: 2,  # metadata_props
}

_ONNX_DATA_TYPES: dict[int, str] = {
    0: "UNDEFINED",
    1: "FLOAT",
    2: "UINT8",
    3: "INT8",
    4: "UINT16",
    5: "INT16",
    6: "INT32",
    7: "INT64",
    8: "STRING",
    9: "BOOL",
    10: "FLOAT16",
    11: "DOUBLE",
    12: "UINT32",
    13: "UINT64",
    14: "COMPLEX64",
    15: "COMPLEX128",
    16: "BFLOAT16",
    17: "FLOAT8E4M3FN",
    18: "FLOAT8E4M3FNUZ",
    19: "FLOAT8E5M2",
    20: "FLOAT8E5M2FNUZ",
}

_WIN_ABS_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_URL_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


# ---------------------------------------------------------------------------
# Fast Format Detection (<5ms sniffer)
# ---------------------------------------------------------------------------


def _is_asar_header(head: bytes) -> bool:
    """Detect Electron ASAR Chrome-pickle header so it is never misclassified."""
    if len(head) < 24:
        return False
    if head[:4] != b"\x04\x00\x00\x00":
        return False
    return b'{"files":' in head[12:48]


def _is_zip_pytorch(path: Path) -> bool:
    """Return True if ZIP file contains a PyTorch/Pickle member (``*.pkl`` / ``*.pickle``)."""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            for name in zf.namelist():
                norm = name.replace("\\", "/")
                if norm.startswith("__MACOSX/") or "/._" in norm:
                    continue
                lower = norm.lower()
                if lower.endswith((".pkl", ".pickle")):
                    return True
    except (zipfile.BadZipFile, OSError, ValueError):
        return False
    return False


def _is_safetensors_file(path: Path, file_size: int, head: bytes) -> bool:
    """Validate Safetensors 8-byte header length + JSON tensor/metadata schema."""
    if file_size < 10 or len(head) < 10:
        return False
    header_len = struct.unpack_from("<Q", head, 0)[0]
    if header_len < 2 or header_len > _MAX_SAFETENSORS_HEADER:
        return False
    if 8 + header_len > file_size:
        return False
    # Fast byte check before reading full header: JSON object starts with optional ws + '{'
    preview = head[8:].lstrip()
    if preview and not preview.startswith(b"{"):
        return False
    try:
        with path.open("rb") as fh:
            fh.seek(8)
            raw_header = fh.read(header_len)
        parsed = json.loads(raw_header.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return False
    if not isinstance(parsed, dict) or not parsed:
        return False
    return _validate_safetensors_dict(parsed, file_size - 8 - header_len)


def _validate_safetensors_dict(header: dict[str, Any], data_section_size: int) -> bool:
    """Check that parsed JSON dict conforms to the Safetensors header schema."""
    has_meta = False
    tensor_entries = 0
    for key, val in header.items():
        if key == "__metadata__":
            if not isinstance(val, dict):
                return False
            has_meta = True
            continue
        if not isinstance(val, dict):
            return False
        dtype = val.get("dtype")
        shape = val.get("shape")
        offsets = val.get("data_offsets")
        if (
            not isinstance(dtype, str)
            or not isinstance(shape, list)
            or not all(isinstance(d, int) and d >= 0 for d in shape)
            or not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(o, int) and o >= 0 for o in offsets)
        ):
            return False
        # Require reasonable offsets check only when verifying non-corrupt structure:
        # allow slightly broken offsets to still be inspected if dtype+shape+data_offsets exist
        _ = data_section_size
        tensor_entries += 1
        if tensor_entries >= 32:
            # Sampling 32 entries is plenty for fast detection
            return True
    return has_meta or tensor_entries > 0


def _is_pickle_proto2_to_5(path: Path, head: bytes) -> bool:
    """Verify raw Pickle protocol 2–5 stream using read-only ``pickletools.genops``."""
    if len(head) < 3 or head[0] != 0x80 or not (2 <= head[1] <= 5):
        return False
    cap = 64 * 1024
    try:
        file_size = path.stat().st_size
        with path.open("rb") as fh:
            sample = fh.read(cap)
    except OSError:
        return False

    ops_seen = 0
    saw_proto = False
    saw_stop = False
    try:
        for op, arg, _pos in pickletools.genops(io.BytesIO(sample)):
            if ops_seen == 0:
                if op.name != "PROTO" or not isinstance(arg, int) or not (2 <= arg <= 5):
                    return False
                saw_proto = True
            ops_seen += 1
            if op.name == "STOP":
                saw_stop = True
                break
            if ops_seen >= 64:
                break
        return saw_proto and (saw_stop or ops_seen >= 4)
    except (ValueError, UnicodeDecodeError, EOFError):
        # If the file was larger than our 64KB detection window and we already parsed
        # valid protocol + opcodes before hitting a truncated payload, treat as valid pickle.
        return saw_proto and file_size > cap and ops_seen >= 3


def _is_pickle_proto0_or_1(path: Path, file_size: int, head: bytes) -> bool:
    """Conservative heuristic for Pickle protocol 0/1 without false-positiving text/binary."""
    if file_size < 2 or file_size > _MAX_PICKLE_DETECT_BYTES:
        return False
    # Protocol 0/1 pickles cannot start with common JSON/XML/whitespace text openers
    first = head[0:1]
    if first in (b"{", b"[", b"<", b" ", b"\t", b"\r", b"\n", b'"', b"'", b"\x00"):
        return False
    ext_hint = path.suffix.lower() in _PICKLE_EXTENSIONS
    try:
        data = path.read_bytes()
    except OSError:
        return False

    structural_ops = frozenset(
        {
            "GLOBAL",
            "INST",
            "REDUCE",
            "BUILD",
            "EMPTY_DICT",
            "EMPTY_LIST",
            "EMPTY_TUPLE",
            "BINPUT",
            "LONG_BINPUT",
            "PUT",
            "SETITEM",
            "SETITEMS",
            "APPEND",
            "APPENDS",
            "TUPLE",
            "DICT",
            "LIST",
            "MARK",
            "OBJ",
            "NEWOBJ",
        }
    )
    ops_seen = 0
    structural_hits = 0
    saw_stop = False
    stop_pos = -1
    try:
        for op, _arg, pos in pickletools.genops(io.BytesIO(data)):
            ops_seen += 1
            if op.name in structural_ops:
                structural_hits += 1
            if op.name == "STOP":
                saw_stop = True
                stop_pos = pos if pos is not None else 0
                break
            if ops_seen >= _MAX_PICKLE_DETECT_OPS:
                break
    except (ValueError, UnicodeDecodeError, EOFError):
        return False

    if not saw_stop:
        return False
    # Require STOP to consume virtually the entire file (or be followed by another pickle)
    trailing = file_size - (stop_pos + 1)
    if (
        trailing > 0
        and not ext_hint
        and not (trailing >= 2 and data[stop_pos + 1] == 0x80 and 2 <= data[stop_pos + 2] <= 5)
    ):
        return False
    if ext_hint:
        return ops_seen >= 2
    return structural_hits >= 2 and ops_seen >= 3


def _is_onnx_file(path: Path, file_size: int) -> bool:
    """Validate ONNX ModelProto top-level wire structure in O(fields) without loading raw_data."""
    if file_size < 4:
        return False
    try:
        with path.open("rb") as fh:
            reader = _ProtoFileReader(fh, 0, file_size)
            ir_version: int | None = None
            has_graph = False
            has_valid_opset = False
            has_valid_producer = False
            field_count = 0

            while reader.pos < reader.end:
                tag = reader.read_varint()
                if tag is None or tag == 0:
                    return False
                field_num = tag >> 3
                wire_type = tag & 0x07
                expected_wire = _ONNX_MODEL_FIELD_WIRES.get(field_num)
                if expected_wire is None or wire_type != expected_wire:
                    return False
                field_count += 1
                if field_count > 10_000:
                    return False

                if wire_type == 0:
                    val = reader.read_varint()
                    if val is None:
                        return False
                    if field_num == 1:
                        if not (1 <= val <= 100):
                            return False
                        ir_version = val
                elif wire_type == 2:
                    sub = reader.read_length_delimited_span()
                    if sub is None:
                        return False
                    sub_start, sub_end = sub
                    if field_num == 2:
                        text = reader.read_utf8_span(sub_start, sub_end, max_len=256)
                        if text is None or not _is_printable_text(text):
                            return False
                        if text:
                            has_valid_producer = True
                    elif field_num in (3, 4, 6):
                        text = reader.read_utf8_span(sub_start, sub_end, max_len=4096)
                        if text is None:
                            return False
                    elif field_num == 7:
                        if not _validate_onnx_graph_span(fh, sub_start, sub_end):
                            return False
                        has_graph = True
                    elif field_num == 8:
                        opset = _parse_opset_import(fh, sub_start, sub_end)
                        if opset is None:
                            return False
                        has_valid_opset = True
                    # Seek past submessage
                    reader.seek(sub_end)
                else:
                    return False

            if ir_version is None:
                return False
            return has_graph or has_valid_opset or has_valid_producer
    except OSError:
        return False


def detect_ai_artifact(path: Path) -> str | None:
    """Fast (<5ms) AI artifact format sniffer.

    Returns one of ``"gguf"``, ``"pytorch_zip"``, ``"safetensors"``, ``"pickle"``,
    ``"onnx"``, or ``None`` if the file is not a recognized AI model artifact.
    """
    p = Path(path)
    try:
        if not p.is_file():
            return None
        file_size = p.stat().st_size
        if file_size < 2:
            return None
        with p.open("rb") as fh:
            head = fh.read(64)
    except OSError:
        return None

    if len(head) < 2:
        return None

    # 1. GGUF (unambiguous 4-byte magic + v2/v3 header)
    if head[:4] == _GGUF_MAGIC and file_size >= 24:
        version = struct.unpack_from("<I", head, 4)[0]
        if version in (2, 3):
            return "gguf"

    # 2. ZIP archives -> PyTorch checkpoint only if containing *.pkl / *.pickle
    if head[:4] in _ZIP_MAGICS:
        return "pytorch_zip" if _is_zip_pytorch(p) else None

    # 3. Reject known non-AI binary/archive/media formats immediately
    for magic in _NON_AI_MAGICS:
        if head.startswith(magic):
            return None
    if _is_asar_header(head):
        return None

    # 4. Safetensors (8-byte LE header len + JSON dict with __metadata__ or tensors)
    if _is_safetensors_file(p, file_size, head):
        return "safetensors"

    # 5. Raw Pickle (protocol 2–5 fast check)
    if head[0] == 0x80 and 2 <= head[1] <= 5 and _is_pickle_proto2_to_5(p, head):
        return "pickle"

    # 6. ONNX Protobuf wire validation
    if _is_onnx_file(p, file_size):
        return "onnx"

    # 7. Raw Pickle (protocol 0/1 conservative heuristic)
    if _is_pickle_proto0_or_1(p, file_size, head):
        return "pickle"

    return None


# ---------------------------------------------------------------------------
# Format 1: Pickle & PyTorch ZIP Static Scanner (Read-Only pickletools.genops)
# ---------------------------------------------------------------------------

_MARK = object()
_UNKNOWN = object()


@dataclass(frozen=True)
class _GlobalRef:
    module: str
    name: str
    offset: int

    @property
    def fqname(self) -> str:
        return f"{self.module}.{self.name}"


@dataclass(frozen=True)
class _PersIdRef:
    pid: Any


@dataclass(frozen=True)
class _TensorRef:
    dtype: str
    shape: list[int]


@dataclass(frozen=True)
class _CallResult:
    callable_fqname: str | None


@dataclass
class _PickleScanResult:
    protocols: list[int]
    imports: list[str]
    invocations: list[tuple[str, str, int, str]]  # (fqname, opcode, offset, args_preview)
    global_refs: list[tuple[str, str, int]]  # (fqname, opcode, offset)
    tensors: list[AiTensorSummary]
    tensor_count: int
    op_count: int
    truncated: bool
    parse_error: str | None


def _is_dangerous_global(fqname: str) -> bool:
    if fqname in _DANGEROUS_PICKLE_EXACT:
        return True
    return any(fqname.startswith(prefix) for prefix in _DANGEROUS_PICKLE_PREFIXES)


def _is_benign_ml_global(fqname: str) -> bool:
    if fqname in _BENIGN_PICKLE_EXACT:
        return True
    return any(fqname.startswith(prefix) for prefix in _BENIGN_PICKLE_PREFIXES)


def _truncate_value(val: Any) -> Any:
    if isinstance(val, str) and len(val) > 256:
        return val[:256] + "..."
    if isinstance(val, (bytes, bytearray)) and len(val) > 64:
        return bytes(val[:64])
    return val


def _format_args_preview(args: Any) -> str:
    if isinstance(args, _GlobalRef):
        return args.fqname
    if isinstance(args, tuple):
        parts = [_format_args_preview(x) for x in args[:4]]
        suffix = ", ..." if len(args) > 4 else ""
        return "(" + ", ".join(parts) + suffix + ")"
    if isinstance(args, list):
        parts = [_format_args_preview(x) for x in args[:4]]
        suffix = ", ..." if len(args) > 4 else ""
        return "[" + ", ".join(parts) + suffix + "]"
    if isinstance(args, str):
        return repr(args[:80])
    if isinstance(args, (int, float, bool)) or args is None:
        return repr(args)
    if isinstance(args, (bytes, bytearray)):
        return f"bytes({len(args)})"
    return "..."


def _pop_to_mark(stack: list[Any]) -> list[Any]:
    items: list[Any] = []
    while stack:
        item = stack.pop()
        if item is _MARK:
            items.reverse()
            return items
        items.append(item)
    items.reverse()
    return items


def _extract_pytorch_tensor_ref(callee: _GlobalRef, args: Any) -> _TensorRef | None:
    """Recognize PyTorch ``_rebuild_tensor*`` calls to extract dtype & shape."""
    if not callee.module.startswith("torch"):
        return None
    if "_rebuild_tensor" not in callee.name:
        return None
    if not isinstance(args, tuple) or len(args) < 3:
        return None

    dtype = "unknown"
    storage = args[0]
    if isinstance(storage, _PersIdRef) and isinstance(storage.pid, tuple):
        for elem in storage.pid:
            if isinstance(elem, _GlobalRef) and elem.name in _TORCH_STORAGE_DTYPES:
                dtype = _TORCH_STORAGE_DTYPES[elem.name]
                break
            if isinstance(elem, str) and elem in _TORCH_STORAGE_DTYPES:
                dtype = _TORCH_STORAGE_DTYPES[elem]
                break

    size_arg = args[2]
    shape: list[int] = []
    if isinstance(size_arg, (tuple, list)):
        for dim in size_arg:
            if isinstance(dim, int) and not isinstance(dim, bool):
                shape.append(dim)
    return _TensorRef(dtype=dtype, shape=shape)


def _scan_pickle_bytes(data: bytes, *, max_tensors: int = 30) -> _PickleScanResult:
    """Strictly read-only ``pickletools.genops`` static analyzer for Pickle bytecode."""
    protocols: list[int] = []
    imports_seen: dict[str, None] = {}
    invocations: list[tuple[str, str, int, str]] = []
    global_refs: list[tuple[str, str, int]] = []
    tensors: list[AiTensorSummary] = []
    tensor_count = 0
    op_count = 0
    truncated = False
    parse_error: str | None = None

    stream_pos = 0
    total_len = len(data)
    streams_parsed = 0

    while stream_pos < total_len and streams_parsed < 16:
        stack: list[Any] = []
        memo: dict[int, Any] = {}
        stream = io.BytesIO(data[stream_pos:])
        base_offset = stream_pos
        saw_stop = False
        streams_parsed += 1

        try:
            for op, arg, rel_pos in pickletools.genops(stream):
                rel_off = rel_pos if rel_pos is not None else 0
                pos = base_offset + rel_off
                op_count += 1
                if op_count > _MAX_PICKLE_OPS:
                    truncated = True
                    break

                name = op.name

                if name == "PROTO":
                    if isinstance(arg, int):
                        protocols.append(arg)
                elif name == "FRAME":
                    pass
                elif name == "STOP":
                    saw_stop = True
                    stream_pos = base_offset + rel_off + 1
                    break
                elif name == "MARK":
                    stack.append(_MARK)
                elif name in (
                    "SHORT_BINUNICODE",
                    "BINUNICODE",
                    "BINUNICODE8",
                    "UNICODE",
                    "STRING",
                    "SHORT_BINSTRING",
                    "BINSTRING",
                    "SHORT_BINBYTES",
                    "BINBYTES",
                    "BINBYTES8",
                    "BYTEARRAY8",
                    "INT",
                    "BININT",
                    "BININT1",
                    "BININT2",
                    "LONG",
                    "LONG1",
                    "LONG4",
                    "FLOAT",
                    "BINFLOAT",
                ):
                    stack.append(_truncate_value(arg))
                elif name == "NONE":
                    stack.append(None)
                elif name == "NEWTRUE":
                    stack.append(True)
                elif name == "NEWFALSE":
                    stack.append(False)
                elif name == "GLOBAL":
                    if isinstance(arg, str):
                        parts = arg.split(" ", 1)
                        mod = parts[0]
                        sym = parts[1] if len(parts) > 1 else ""
                        ref = _GlobalRef(mod, sym, pos)
                        imports_seen.setdefault(ref.fqname, None)
                        global_refs.append((ref.fqname, "GLOBAL", pos))
                        stack.append(ref)
                    else:
                        stack.append(_UNKNOWN)
                elif name == "STACK_GLOBAL":
                    sym_val = stack.pop() if stack else None
                    mod_val = stack.pop() if stack else None
                    if isinstance(mod_val, str) and isinstance(sym_val, str):
                        ref = _GlobalRef(mod_val, sym_val, pos)
                        imports_seen.setdefault(ref.fqname, None)
                        global_refs.append((ref.fqname, "STACK_GLOBAL", pos))
                        stack.append(ref)
                    else:
                        stack.append(_UNKNOWN)
                elif name == "INST":
                    inst_args = _pop_to_mark(stack)
                    if isinstance(arg, str):
                        parts = arg.split(" ", 1)
                        mod = parts[0]
                        sym = parts[1] if len(parts) > 1 else ""
                        ref = _GlobalRef(mod, sym, pos)
                        imports_seen.setdefault(ref.fqname, None)
                        global_refs.append((ref.fqname, "INST", pos))
                        invocations.append(
                            (ref.fqname, "INST", pos, _format_args_preview(tuple(inst_args)))
                        )
                        stack.append(_CallResult(ref.fqname))
                    else:
                        stack.append(_UNKNOWN)
                elif name == "OBJ":
                    items = _pop_to_mark(stack)
                    if items and isinstance(items[0], _GlobalRef):
                        obj_callee = items[0]
                        invocations.append(
                            (obj_callee.fqname, "OBJ", pos, _format_args_preview(tuple(items[1:])))
                        )
                        stack.append(_CallResult(obj_callee.fqname))
                    else:
                        stack.append(_UNKNOWN)
                elif name == "REDUCE":
                    reduce_args: Any = stack.pop() if stack else _UNKNOWN
                    reduce_callee: Any = stack.pop() if stack else _UNKNOWN
                    if isinstance(reduce_callee, _GlobalRef):
                        invocations.append(
                            (reduce_callee.fqname, "REDUCE", pos, _format_args_preview(reduce_args))
                        )
                        tref = _extract_pytorch_tensor_ref(reduce_callee, reduce_args)
                        if tref is not None:
                            tensor_count += 1
                            stack.append(tref)
                        else:
                            stack.append(_CallResult(reduce_callee.fqname))
                    else:
                        stack.append(_UNKNOWN)
                elif name == "NEWOBJ":
                    newobj_args: Any = stack.pop() if stack else _UNKNOWN
                    newobj_cls: Any = stack.pop() if stack else _UNKNOWN
                    if isinstance(newobj_cls, _GlobalRef):
                        invocations.append(
                            (newobj_cls.fqname, "NEWOBJ", pos, _format_args_preview(newobj_args))
                        )
                        stack.append(_CallResult(newobj_cls.fqname))
                    else:
                        stack.append(_UNKNOWN)
                elif name == "NEWOBJ_EX":
                    _kwargs: Any = stack.pop() if stack else _UNKNOWN
                    newobj_ex_args: Any = stack.pop() if stack else _UNKNOWN
                    newobj_ex_cls: Any = stack.pop() if stack else _UNKNOWN
                    if isinstance(newobj_ex_cls, _GlobalRef):
                        invocations.append(
                            (
                                newobj_ex_cls.fqname,
                                "NEWOBJ_EX",
                                pos,
                                _format_args_preview(newobj_ex_args),
                            )
                        )
                        stack.append(_CallResult(newobj_ex_cls.fqname))
                    else:
                        stack.append(_UNKNOWN)
                elif name in ("EXT1", "EXT2", "EXT4"):
                    fq = f"copyreg.ext_code_{arg}"
                    imports_seen.setdefault(fq, None)
                    ref = _GlobalRef("copyreg", f"ext_code_{arg}", pos)
                    global_refs.append((fq, name, pos))
                    stack.append(ref)
                elif name == "PERSID":
                    stack.append(_PersIdRef(arg))
                elif name == "BINPERSID":
                    pid = stack.pop() if stack else _UNKNOWN
                    stack.append(_PersIdRef(pid))
                elif name == "EMPTY_TUPLE":
                    stack.append(())
                elif name == "TUPLE1":
                    a = stack.pop() if stack else _UNKNOWN
                    stack.append((a,))
                elif name == "TUPLE2":
                    b = stack.pop() if stack else _UNKNOWN
                    a = stack.pop() if stack else _UNKNOWN
                    stack.append((a, b))
                elif name == "TUPLE3":
                    c = stack.pop() if stack else _UNKNOWN
                    b = stack.pop() if stack else _UNKNOWN
                    a = stack.pop() if stack else _UNKNOWN
                    stack.append((a, b, c))
                elif name == "TUPLE":
                    stack.append(tuple(_pop_to_mark(stack)))
                elif name == "EMPTY_LIST":
                    stack.append([])
                elif name == "LIST":
                    items = _pop_to_mark(stack)
                    stack.append(items[:32])
                elif name == "EMPTY_DICT":
                    stack.append({})
                elif name == "DICT":
                    items = _pop_to_mark(stack)
                    for idx in range(0, len(items) - 1, 2):
                        k, v = items[idx], items[idx + 1]
                        if isinstance(k, str) and isinstance(v, _TensorRef) and len(tensors) < max_tensors:
                            tensors.append(AiTensorSummary(name=k, dtype=v.dtype, shape=v.shape))
                    stack.append({})
                elif name == "EMPTY_SET":
                    stack.append(set())
                elif name == "FROZENSET":
                    _pop_to_mark(stack)
                    stack.append(frozenset())
                elif name == "APPEND":
                    if stack:
                        stack.pop()
                elif name in ("APPENDS", "ADDITEMS"):
                    _pop_to_mark(stack)
                elif name == "SETITEM":
                    val = stack.pop() if stack else _UNKNOWN
                    key = stack.pop() if stack else _UNKNOWN
                    if isinstance(key, str) and isinstance(val, _TensorRef) and len(tensors) < max_tensors:
                        tensors.append(AiTensorSummary(name=key, dtype=val.dtype, shape=val.shape))
                elif name == "SETITEMS":
                    items = _pop_to_mark(stack)
                    for idx in range(0, len(items) - 1, 2):
                        k, v = items[idx], items[idx + 1]
                        if isinstance(k, str) and isinstance(v, _TensorRef) and len(tensors) < max_tensors:
                            tensors.append(AiTensorSummary(name=k, dtype=v.dtype, shape=v.shape))
                elif name in ("BUILD", "POP"):
                    if stack:
                        stack.pop()
                elif name == "POP_MARK":
                    _pop_to_mark(stack)
                elif name == "DUP":
                    if stack:
                        stack.append(stack[-1])
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    if stack and arg is not None:
                        memo[int(arg)] = stack[-1]
                elif name == "MEMOIZE":
                    if stack:
                        memo[len(memo)] = stack[-1]
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    val = memo.get(int(arg), _UNKNOWN) if arg is not None else _UNKNOWN
                    stack.append(val)
                elif name in ("READONLY_BUFFER", "NEXT_BUFFER"):
                    if name == "NEXT_BUFFER":
                        stack.append(_UNKNOWN)
                else:
                    # Unhandled or rare opcode; keep scanning safely
                    pass
        except (ValueError, UnicodeDecodeError, EOFError) as exc:
            parse_error = str(exc)
            break

        if not saw_stop or truncated:
            break
        # Check whether remaining bytes start another concatenated pickle stream
        if stream_pos < total_len:
            rem = data[stream_pos:]
            if not (len(rem) >= 2 and rem[0] == 0x80 and 2 <= rem[1] <= 5):
                break

    return _PickleScanResult(
        protocols=protocols,
        imports=list(imports_seen.keys()),
        invocations=invocations,
        global_refs=global_refs,
        tensors=tensors,
        tensor_count=tensor_count,
        op_count=op_count,
        truncated=truncated,
        parse_error=parse_error,
    )


def _classify_pickle_scan(
    scan: _PickleScanResult,
    *,
    member: str | None = None,
) -> list[AiArtifactFinding]:
    """Produce deduplicated security findings from a read-only pickle scan."""
    findings: list[AiArtifactFinding] = []
    dangerous_reported: dict[str, AiArtifactFinding] = {}
    unknown_reported: dict[str, AiArtifactFinding] = {}

    # 1. Check all invocations (REDUCE / NEWOBJ / NEWOBJ_EX / INST / OBJ)
    for fqname, opcode, offset, args_preview in scan.invocations:
        if _is_dangerous_global(fqname):
            existing = dangerous_reported.get(fqname)
            if existing is not None:
                existing.evidence["count"] = int(existing.evidence.get("count", 1)) + 1
                continue
            ev: dict[str, Any] = {
                "symbol": fqname,
                "opcode": opcode,
                "invoked": True,
                "args_preview": args_preview,
                "count": 1,
            }
            if member is not None:
                ev["member"] = member
            loc = f" in {member}" if member else ""
            f = AiArtifactFinding(
                severity="high",
                kind="pickle_dangerous_global",
                summary=f"Dangerous pickle callable invoked via {opcode}: {fqname}{loc}",
                offset=offset,
                evidence=ev,
            )
            dangerous_reported[fqname] = f
            findings.append(f)
        elif not _is_benign_ml_global(fqname):
            existing = unknown_reported.get(fqname)
            if existing is not None:
                existing.evidence["count"] = int(existing.evidence.get("count", 1)) + 1
                continue
            ev = {
                "symbol": fqname,
                "opcode": opcode,
                "invoked": True,
                "args_preview": args_preview,
                "count": 1,
            }
            if member is not None:
                ev["member"] = member
            loc = f" in {member}" if member else ""
            f = AiArtifactFinding(
                severity="medium",
                kind="pickle_unknown_global",
                summary=f"Unrecognized non-ML callable invoked via {opcode}: {fqname}{loc}",
                offset=offset,
                evidence=ev,
            )
            unknown_reported[fqname] = f
            findings.append(f)

    # 2. Check dangerous globals referenced even if not directly paired with a tracked REDUCE
    for fqname, opcode, offset in scan.global_refs:
        if _is_dangerous_global(fqname) and fqname not in dangerous_reported:
            ev = {
                "symbol": fqname,
                "opcode": opcode,
                "invoked": False,
                "count": 1,
            }
            if member is not None:
                ev["member"] = member
            loc = f" in {member}" if member else ""
            f = AiArtifactFinding(
                severity="high",
                kind="pickle_dangerous_global",
                summary=f"Dangerous global referenced via {opcode}: {fqname}{loc}",
                offset=offset,
                evidence=ev,
            )
            dangerous_reported[fqname] = f
            findings.append(f)

    return findings


def _infer_pickle_framework(imports: list[str], is_zip: bool) -> str:
    if is_zip or any(imp.startswith("torch.") for imp in imports):
        return "PyTorch"
    if any(imp.startswith("transformers.") for imp in imports):
        return "HuggingFace Transformers"
    if any(imp.startswith("sklearn.") for imp in imports):
        return "scikit-learn"
    if any(imp.startswith("numpy.") for imp in imports):
        return "NumPy"
    if any(imp.startswith("pandas.") for imp in imports):
        return "pandas"
    return "Python Pickle"


def _inspect_pickle(path: Path, *, max_tensors: int = 30) -> AiArtifactReport:
    """Inspect a standalone raw Pickle file."""
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        data = fh.read(_MAX_PICKLE_READ_BYTES)
    scan = _scan_pickle_bytes(data, max_tensors=max_tensors)
    findings = _classify_pickle_scan(scan)

    has_risk = any(f.severity in ("high", "medium") for f in findings)
    has_ml = any(_is_benign_ml_global(imp) for imp in scan.imports)
    if not has_risk and has_ml:
        findings.append(
            AiArtifactFinding(
                severity="info",
                kind="pickle_benign_ml",
                summary="Clean ML Pickle artifact with zero dangerous or unrecognized callables.",
                evidence={"imports_count": len(scan.imports), "tensor_count": scan.tensor_count},
            )
        )

    proto_str = f"protocol_{max(scan.protocols)}" if scan.protocols else "protocol_0_or_1"
    framework = _infer_pickle_framework(scan.imports, is_zip=False)
    meta: dict[str, Any] = {
        "file_size": file_size,
        "protocols": sorted(set(scan.protocols)) if scan.protocols else [0],
        "opcode_count": scan.op_count,
        "truncated": scan.truncated or file_size > _MAX_PICKLE_READ_BYTES,
    }
    if scan.parse_error:
        meta["parse_note"] = scan.parse_error

    high_cnt = sum(1 for f in findings if f.severity == "high")
    med_cnt = sum(1 for f in findings if f.severity == "medium")
    summary = [
        f"Pickle ({proto_str}, {framework}): {len(scan.imports)} import(s), {scan.op_count} opcodes",
        f"Findings: {high_cnt} high, {med_cnt} medium",
    ]
    return AiArtifactReport(
        detected=True,
        artifact_type="pickle",
        format_version=proto_str,
        framework_hint=framework,
        metadata=meta,
        imports_referenced=scan.imports,
        tensor_count=scan.tensor_count,
        tensors_preview=scan.tensors[:max_tensors],
        findings=findings,
        summary=summary,
    )


def _inspect_pytorch_zip(path: Path, *, max_tensors: int = 30) -> AiArtifactReport:
    """Inspect a PyTorch ZIP checkpoint containing ``data.pkl`` / ``*.pkl``."""
    all_imports: dict[str, None] = {}
    all_findings: list[AiArtifactFinding] = []
    all_tensors: list[AiTensorSummary] = []
    total_tensor_count = 0
    all_protocols: set[int] = set()
    pkl_members: list[str] = []
    storage_members = 0
    pytorch_version: str | None = None
    byteorder: str | None = None
    total_ops = 0

    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            for name in names:
                norm = name.replace("\\", "/")
                if norm.startswith("__MACOSX/") or "/._" in norm:
                    continue
                lower = norm.lower()
                if lower.endswith((".pkl", ".pickle")):
                    pkl_members.append(name)
                elif lower.endswith("/version") or lower == "version":
                    with contextlib.suppress(OSError, KeyError, zipfile.BadZipFile):
                        pytorch_version = zf.read(name)[:64].decode("utf-8", errors="replace").strip()
                elif lower.endswith("/byteorder") or lower == "byteorder":
                    with contextlib.suppress(OSError, KeyError, zipfile.BadZipFile):
                        byteorder = zf.read(name)[:32].decode("utf-8", errors="replace").strip()
                elif "/data/" in lower and not lower.endswith("/"):
                    storage_members += 1

            for member in pkl_members[:_MAX_ZIP_PKL_MEMBERS]:
                try:
                    info = zf.getinfo(member)
                    with zf.open(info, "r") as mf:
                        raw = mf.read(_MAX_PICKLE_READ_BYTES)
                except (OSError, KeyError, zipfile.BadZipFile, RuntimeError):
                    continue
                remaining_slots = max(0, max_tensors - len(all_tensors))
                scan = _scan_pickle_bytes(raw, max_tensors=remaining_slots)
                all_protocols.update(scan.protocols)
                total_ops += scan.op_count
                total_tensor_count += scan.tensor_count
                for imp in scan.imports:
                    all_imports.setdefault(imp, None)
                all_tensors.extend(scan.tensors)
                all_findings.extend(_classify_pickle_scan(scan, member=member))
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        return AiArtifactReport(
            detected=True,
            artifact_type="pytorch_zip",
            framework_hint="PyTorch",
            findings=[
                AiArtifactFinding(
                    severity="low",
                    kind="pytorch_zip_parse_error",
                    summary=f"Failed to read PyTorch ZIP archive cleanly: {exc}",
                )
            ],
            summary=[f"PyTorch ZIP parse error: {exc}"],
        )

    imports_list = list(all_imports.keys())
    has_risk = any(f.severity in ("high", "medium") for f in all_findings)
    if not has_risk:
        all_findings.append(
            AiArtifactFinding(
                severity="info",
                kind="pickle_benign_ml",
                summary="Clean PyTorch ZIP checkpoint with zero dangerous or unrecognized callables.",
                evidence={
                    "pkl_members": pkl_members,
                    "imports_count": len(imports_list),
                    "tensor_count": total_tensor_count or storage_members,
                },
            )
        )

    effective_tensor_count = total_tensor_count if total_tensor_count > 0 else storage_members
    meta: dict[str, Any] = {
        "pkl_members": pkl_members,
        "storage_files": storage_members,
        "protocols": sorted(all_protocols) if all_protocols else [0],
        "opcode_count": total_ops,
    }
    if pytorch_version:
        meta["archive_version"] = pytorch_version
    if byteorder:
        meta["byteorder"] = byteorder

    fmt_ver = f"archive_v{pytorch_version}" if pytorch_version else (
        f"protocol_{max(all_protocols)}" if all_protocols else None
    )
    high_cnt = sum(1 for f in all_findings if f.severity == "high")
    med_cnt = sum(1 for f in all_findings if f.severity == "medium")
    summary = [
        f"PyTorch ZIP checkpoint: {len(pkl_members)} pickle member(s), {effective_tensor_count} tensor(s), {len(imports_list)} import(s)",
        f"Findings: {high_cnt} high, {med_cnt} medium",
    ]
    return AiArtifactReport(
        detected=True,
        artifact_type="pytorch_zip",
        format_version=fmt_ver,
        framework_hint=_infer_pickle_framework(imports_list, is_zip=True),
        metadata=meta,
        imports_referenced=imports_list,
        tensor_count=effective_tensor_count,
        tensors_preview=all_tensors[:max_tensors],
        findings=all_findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 2: Safetensors Inspector
# ---------------------------------------------------------------------------


def _infer_safetensors_framework(user_meta: dict[str, Any]) -> str:
    fmt = str(user_meta.get("format", "")).lower()
    if fmt == "pt":
        return "PyTorch"
    if fmt == "tf":
        return "TensorFlow"
    if fmt in ("flax", "jax"):
        return "Flax/JAX"
    if fmt == "np":
        return "NumPy"
    return "Safetensors"


def _inspect_safetensors(path: Path, *, max_tensors: int = 30) -> AiArtifactReport:
    """Inspect a Safetensors file header, tensor summary, and ``__metadata__``."""
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        raw_len = fh.read(8)
        header_len = struct.unpack("<Q", raw_len)[0]
        raw_header = fh.read(header_len)

    header: dict[str, Any] = json.loads(raw_header.decode("utf-8"))
    data_section_size = file_size - 8 - header_len

    user_meta: dict[str, Any] = {}
    dtype_counts: Counter[str] = Counter()
    tensors_preview: list[AiTensorSummary] = []
    tensor_count = 0
    total_parameters = 0
    invalid_offset_tensors: list[str] = []
    findings: list[AiArtifactFinding] = []

    for key, val in header.items():
        if key == "__metadata__":
            if isinstance(val, dict):
                user_meta = dict(val)
            continue
        if not isinstance(val, dict):
            continue
        dtype = str(val.get("dtype", "unknown"))
        raw_shape = val.get("shape", [])
        shape = [int(d) for d in raw_shape if isinstance(d, int) and d >= 0]
        offsets = val.get("data_offsets")

        tensor_count += 1
        dtype_counts[dtype] += 1
        total_parameters += math.prod(shape) if shape else 1

        if len(tensors_preview) < max_tensors:
            tensors_preview.append(AiTensorSummary(name=key, dtype=dtype, shape=shape))

        if isinstance(offsets, list) and len(offsets) == 2:
            start_off, end_off = offsets[0], offsets[1]
            if (
                not isinstance(start_off, int)
                or not isinstance(end_off, int)
                or start_off < 0
                or end_off < start_off
                or end_off > data_section_size
            ) and len(invalid_offset_tensors) < 10:
                invalid_offset_tensors.append(key)

    if invalid_offset_tensors:
        findings.append(
            AiArtifactFinding(
                severity="medium",
                kind="safetensors_invalid_offsets",
                summary=f"Safetensors header has out-of-bounds or invalid data_offsets for {len(invalid_offset_tensors)} tensor(s).",
                offset=8,
                evidence={"tensors": invalid_offset_tensors, "data_section_size": data_section_size},
            )
        )

    # Screen __metadata__ for <script>, Jinja/SSTI, or shell injection patterns
    for mk, mv in user_meta.items():
        combined = f"{mk}={mv}"
        matched: list[str] = []
        for pat_name, pat in _SAFETENSORS_SUSPICIOUS_PATTERNS:
            if pat.search(combined):
                matched.append(pat_name)
        if matched:
            findings.append(
                AiArtifactFinding(
                    severity="medium",
                    kind="safetensors_suspicious_metadata",
                    summary=f"Suspicious pattern(s) in Safetensors __metadata__['{mk}']: {', '.join(matched)}",
                    offset=8,
                    evidence={
                        "key": mk,
                        "matched_patterns": matched,
                        "value_preview": str(mv)[:200],
                    },
                )
            )

    metadata: dict[str, Any] = {
        "header_size": header_len,
        "file_size": file_size,
        "dtype_breakdown": dict(dtype_counts),
        "total_parameters": total_parameters,
        "__metadata__": user_meta,
    }
    framework = _infer_safetensors_framework(user_meta)
    summary = [
        f"Safetensors ({framework}): {tensor_count} tensor(s), ~{total_parameters:,} parameters, header {header_len} bytes",
        f"Dtypes: {', '.join(f'{k}={v}' for k, v in dtype_counts.items()) or 'none'}",
    ]
    return AiArtifactReport(
        detected=True,
        artifact_type="safetensors",
        format_version="v1",
        framework_hint=framework,
        metadata=metadata,
        tensor_count=tensor_count,
        tensors_preview=tensors_preview,
        findings=findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 3: GGUF (llama.cpp) Inspector
# ---------------------------------------------------------------------------


def _read_exact(fh: BinaryIO, n: int) -> bytes | None:
    if n == 0:
        return b""
    buf = fh.read(n)
    if len(buf) != n:
        return None
    return buf


def _read_gguf_string(fh: BinaryIO, file_size: int, *, skip_payload: bool = False) -> str | None:
    raw_len = _read_exact(fh, 8)
    if raw_len is None:
        return None
    slen = struct.unpack("<Q", raw_len)[0]
    cur = fh.tell()
    if cur + slen > file_size:
        return None
    if skip_payload or slen > _MAX_GGUF_STRING_BYTES:
        fh.seek(cur + slen)
        return f"<string:{slen}B>"
    raw = _read_exact(fh, slen)
    if raw is None:
        return None
    return raw.decode("utf-8", errors="replace")


def _read_gguf_value(
    fh: BinaryIO,
    val_type: int,
    file_size: int,
    *,
    depth: int = 0,
) -> tuple[bool, Any]:
    """Read or safely skip a GGUF typed metadata value without excessive memory allocation."""
    if depth > 4:
        return False, None

    scalar = _GGUF_SCALAR_TYPES.get(val_type)
    if scalar is not None:
        _tname, fmt, size = scalar
        raw = _read_exact(fh, size)
        if raw is None:
            return False, None
        return True, struct.unpack(fmt, raw)[0]

    if val_type == _GGUF_TYPE_STRING:
        s = _read_gguf_string(fh, file_size)
        if s is None:
            return False, None
        return True, s

    if val_type == _GGUF_TYPE_ARRAY:
        hdr = _read_exact(fh, 12)
        if hdr is None:
            return False, None
        elem_type, count = struct.unpack("<IQ", hdr)

        # Fast O(1) skip for large fixed-size scalar arrays (e.g. tokenizer scores/merges)
        elem_scalar = _GGUF_SCALAR_TYPES.get(elem_type)
        if elem_scalar is not None:
            tname, fmt, elem_size = elem_scalar
            byte_len = count * elem_size
            cur = fh.tell()
            if cur + byte_len > file_size:
                return False, None
            if count <= _MAX_GGUF_ARRAY_KEEP:
                raw = _read_exact(fh, byte_len)
                if raw is None:
                    return False, None
                return True, [struct.unpack_from(fmt, raw, i * elem_size)[0] for i in range(count)]
            fh.seek(cur + byte_len)
            return True, {"_skipped_array": True, "elem_type": tname, "count": count}

        # String array: decode small arrays, length-skip large vocab arrays without allocating strings
        if elem_type == _GGUF_TYPE_STRING:
            if count > _MAX_GGUF_STRING_ARRAY_SKIP:
                return False, None
            if count <= _MAX_GGUF_ARRAY_KEEP:
                items: list[str] = []
                for _ in range(count):
                    s = _read_gguf_string(fh, file_size)
                    if s is None:
                        return False, None
                    items.append(s)
                return True, items
            for _ in range(count):
                s = _read_gguf_string(fh, file_size, skip_payload=True)
                if s is None:
                    return False, None
            return True, {"_skipped_array": True, "elem_type": "STRING", "count": count}

        # Nested array
        if elem_type == _GGUF_TYPE_ARRAY:
            if count > _MAX_GGUF_ARRAY_KEEP:
                return False, None
            nested: list[Any] = []
            for _ in range(count):
                ok, item = _read_gguf_value(fh, elem_type, file_size, depth=depth + 1)
                if not ok:
                    return False, None
                nested.append(item)
            return True, nested

        return False, None

    return False, None


def _inspect_gguf(path: Path, *, max_tensors: int = 30) -> AiArtifactReport:
    """Inspect a GGUF v2/v3 model file."""
    file_size = path.stat().st_size
    metadata: dict[str, Any] = {}
    findings: list[AiArtifactFinding] = []
    tensors_preview: list[AiTensorSummary] = []

    with path.open("rb") as fh:
        hdr = _read_exact(fh, 24)
        if hdr is None:
            return AiArtifactReport(
                detected=False,
                artifact_type="none",
                summary=["Truncated GGUF header"],
            )
        magic, version, tensor_count, kv_count = struct.unpack("<4sIQQ", hdr)
        if magic != _GGUF_MAGIC:
            return AiArtifactReport(detected=False, artifact_type="none")

        parsed_kvs = 0
        kv_limit = min(kv_count, _MAX_GGUF_KV_COUNT)
        parse_ok = True

        for _ in range(kv_limit):
            kv_offset = fh.tell()
            key = _read_gguf_string(fh, file_size)
            if key is None:
                parse_ok = False
                break
            raw_vtype = _read_exact(fh, 4)
            if raw_vtype is None:
                parse_ok = False
                break
            val_type = struct.unpack("<I", raw_vtype)[0]
            ok, val = _read_gguf_value(fh, val_type, file_size)
            if not ok:
                parse_ok = False
                break
            parsed_kvs += 1

            # Store key metadata & compact scalar/string entries (avoid cluttering with huge metadata dicts)
            if key in _GGUF_KEY_METADATA or key.startswith("tokenizer.chat_template") or len(metadata) < 64:
                metadata[key] = val

            # Check chat template keys for Jinja2 SSTI / code execution patterns
            if (
                (key == "tokenizer.chat_template" or key.startswith("tokenizer.chat_template."))
                and isinstance(val, str)
            ):
                matched = [pname for pname, pat in _GGUF_SSTI_PATTERNS if pat.search(val)]
                if matched:
                    findings.append(
                        AiArtifactFinding(
                            severity="high",
                            kind="gguf_template_injection",
                            summary=f"Potential Jinja2 SSTI / code execution payload in GGUF '{key}': {', '.join(matched)}",
                            offset=kv_offset,
                            evidence={
                                "key": key,
                                "matched_patterns": matched,
                                "template_preview": val[:300],
                            },
                        )
                    )

        # Parse tensor info headers if present right after metadata KVs
        if parse_ok and parsed_kvs == kv_count and tensor_count > 0:
            to_read = min(tensor_count, max_tensors)
            for _ in range(to_read):
                if fh.tell() >= file_size:
                    break
                tname = _read_gguf_string(fh, file_size)
                if tname is None:
                    break
                raw_ndims = _read_exact(fh, 4)
                if raw_ndims is None:
                    break
                ndims = struct.unpack("<I", raw_ndims)[0]
                if ndims > 16:
                    break
                raw_dims = _read_exact(fh, ndims * 8)
                if raw_dims is None:
                    break
                dims = list(struct.unpack(f"<{ndims}Q", raw_dims)) if ndims else []
                raw_tail = _read_exact(fh, 12)  # uint32 ggml_type + uint64 offset
                if raw_tail is None:
                    break
                ggml_type, _toff = struct.unpack("<IQ", raw_tail)
                dtype_str = _GGML_TENSOR_TYPES.get(ggml_type, f"GGML_{ggml_type}")
                tensors_preview.append(AiTensorSummary(name=tname, dtype=dtype_str, shape=dims))

    metadata["gguf.version"] = version
    metadata["gguf.tensor_count"] = tensor_count
    metadata["gguf.metadata_kv_count"] = kv_count
    metadata["gguf.parsed_kv_count"] = parsed_kvs

    arch = metadata.get("general.architecture")
    model_name = metadata.get("general.name")
    desc_parts = [f"GGUF v{version}"]
    if arch:
        desc_parts.append(f"arch={arch}")
    if model_name:
        desc_parts.append(f"name={model_name}")
    summary = [
        f"{' '.join(desc_parts)}: {tensor_count} tensor(s), {parsed_kvs}/{kv_count} metadata KV(s)",
    ]
    if findings:
        summary.append(f"Findings: {len(findings)} ({sum(1 for f in findings if f.severity == 'high')} high)")

    return AiArtifactReport(
        detected=True,
        artifact_type="gguf",
        format_version=f"v{version}",
        framework_hint="llama.cpp / GGML",
        metadata=metadata,
        tensor_count=tensor_count,
        tensors_preview=tensors_preview,
        findings=findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Format 4: ONNX Pure-Python Protobuf Wire Walker
# ---------------------------------------------------------------------------


class _ProtoFileReader:
    """Bounded seekable Protobuf wire reader over an open binary file handle."""

    __slots__ = ("fh", "pos", "end")

    def __init__(self, fh: BinaryIO, start: int, end: int) -> None:
        self.fh = fh
        self.pos = start
        self.end = end
        if fh.tell() != start:
            fh.seek(start)

    def seek(self, target: int) -> None:
        self.pos = target
        if self.fh.tell() != target:
            self.fh.seek(target)

    def read_varint(self) -> int | None:
        result = 0
        shift = 0
        for _ in range(10):
            if self.pos >= self.end:
                return None
            b_raw = self.fh.read(1)
            if not b_raw:
                return None
            self.pos += 1
            b = b_raw[0]
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                return result
            shift += 7
        return None

    def read_length_delimited_span(self) -> tuple[int, int] | None:
        length = self.read_varint()
        if length is None or length < 0:
            return None
        start = self.pos
        end = start + length
        if end > self.end:
            return None
        return start, end

    def read_utf8_span(self, start: int, end: int, *, max_len: int = _MAX_ONNX_PROTO_STRING_BYTES) -> str | None:
        length = end - start
        if length > max_len:
            return None
        if length == 0:
            return ""
        self.seek(start)
        raw = self.fh.read(length)
        self.pos = end
        if len(raw) != length:
            return None
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            return None

    def skip_field(self, wire_type: int) -> bool:
        if wire_type == 0:
            return self.read_varint() is not None
        if wire_type == 1:
            if self.pos + 8 > self.end:
                return False
            self.seek(self.pos + 8)
            return True
        if wire_type == 2:
            span = self.read_length_delimited_span()
            if span is None:
                return False
            self.seek(span[1])
            return True
        if wire_type == 5:
            if self.pos + 4 > self.end:
                return False
            self.seek(self.pos + 4)
            return True
        return False


def _is_printable_text(s: str) -> bool:
    return all(ch == "\t" or ch == "\n" or ch == "\r" or (32 <= ord(ch) <= 126) or ord(ch) >= 160 for ch in s)


def _read_varint_bytes(buf: bytes, pos: int, end: int) -> tuple[int | None, int]:
    result = 0
    shift = 0
    for _ in range(10):
        if pos >= end:
            return None, pos
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
    return None, pos


def _skip_field_bytes(buf: bytes, wire_type: int, pos: int, end: int) -> int | None:
    if wire_type == 0:
        val, pos = _read_varint_bytes(buf, pos, end)
        return pos if val is not None else None
    if wire_type == 1:
        return pos + 8 if pos + 8 <= end else None
    if wire_type == 2:
        length, pos = _read_varint_bytes(buf, pos, end)
        if length is None or pos + length > end:
            return None
        return pos + length
    if wire_type == 5:
        return pos + 4 if pos + 4 <= end else None
    return None


def _parse_string_string_entry(buf: bytes) -> tuple[str, str] | None:
    pos = 0
    end = len(buf)
    key = ""
    value = ""
    while pos < end:
        tag, pos = _read_varint_bytes(buf, pos, end)
        if tag is None or tag == 0:
            return None
        fnum = tag >> 3
        wtype = tag & 0x07
        if fnum in (1, 2) and wtype == 2:
            length, pos = _read_varint_bytes(buf, pos, end)
            if length is None or pos + length > end:
                return None
            try:
                text = buf[pos : pos + length].decode("utf-8")
            except UnicodeDecodeError:
                return None
            pos += length
            if fnum == 1:
                key = text
            else:
                value = text
        else:
            nxt = _skip_field_bytes(buf, wtype, pos, end)
            if nxt is None:
                return None
            pos = nxt
    return key, value


def _parse_opset_import(fh: BinaryIO, start: int, end: int) -> dict[str, Any] | None:
    if end - start > 4096:
        return None
    fh.seek(start)
    buf = fh.read(end - start)
    pos = 0
    blen = len(buf)
    domain = ""
    version: int | None = None
    while pos < blen:
        tag, pos = _read_varint_bytes(buf, pos, blen)
        if tag is None or tag == 0:
            return None
        fnum = tag >> 3
        wtype = tag & 0x07
        if fnum == 1 and wtype == 2:
            length, pos = _read_varint_bytes(buf, pos, blen)
            if length is None or pos + length > blen:
                return None
            try:
                domain = buf[pos : pos + length].decode("utf-8")
            except UnicodeDecodeError:
                return None
            pos += length
        elif fnum == 2 and wtype == 0:
            val, pos = _read_varint_bytes(buf, pos, blen)
            if val is None or val < 0 or val > 10_000:
                return None
            version = val
        else:
            return None
    if version is None:
        return None
    return {"domain": domain, "version": version}


def _validate_onnx_graph_span(fh: BinaryIO, start: int, end: int) -> bool:
    """Fast structural validation of an ONNX GraphProto span."""
    reader = _ProtoFileReader(fh, start, end)
    fields_seen = 0
    while reader.pos < reader.end:
        tag = reader.read_varint()
        if tag is None or tag == 0:
            return False
        fnum = tag >> 3
        wtype = tag & 0x07
        expected = _ONNX_GRAPH_FIELD_WIRES.get(fnum)
        if expected is None or wtype != expected:
            return False
        if not reader.skip_field(wtype):
            return False
        fields_seen += 1
        if fields_seen > 2_000_000:
            return False
    return True


def _parse_onnx_node(fh: BinaryIO, start: int, end: int) -> tuple[str, str]:
    """Extract (op_type, domain) from an ONNX NodeProto span."""
    op_type = ""
    domain = ""
    size = end - start
    if size <= 65536:
        fh.seek(start)
        buf = fh.read(size)
        pos = 0
        while pos < size:
            tag, pos = _read_varint_bytes(buf, pos, size)
            if tag is None or tag == 0:
                break
            fnum = tag >> 3
            wtype = tag & 0x07
            if fnum in (4, 7) and wtype == 2:
                length, pos = _read_varint_bytes(buf, pos, size)
                if length is None or pos + length > size:
                    break
                text = buf[pos : pos + length].decode("utf-8", errors="replace")
                pos += length
                if fnum == 4:
                    op_type = text
                else:
                    domain = text
            else:
                nxt = _skip_field_bytes(buf, wtype, pos, size)
                if nxt is None:
                    break
                pos = nxt
        return op_type, domain

    reader = _ProtoFileReader(fh, start, end)
    while reader.pos < reader.end:
        tag = reader.read_varint()
        if tag is None or tag == 0:
            break
        fnum = tag >> 3
        wtype = tag & 0x07
        if fnum in (4, 7) and wtype == 2:
            span = reader.read_length_delimited_span()
            if span is None:
                break
            text = reader.read_utf8_span(span[0], span[1]) or ""
            if fnum == 4:
                op_type = text
            else:
                domain = text
            reader.seek(span[1])
        elif not reader.skip_field(wtype):
            break
    return op_type, domain


def _parse_onnx_tensor(
    fh: BinaryIO,
    start: int,
    end: int,
) -> tuple[AiTensorSummary, list[tuple[str, str]]]:
    """Parse ONNX TensorProto metadata (dims, data_type, name, external_data) skipping raw_data."""
    reader = _ProtoFileReader(fh, start, end)
    dims: list[int] = []
    data_type = 0
    name = ""
    external_data: list[tuple[str, str]] = []

    while reader.pos < reader.end:
        tag = reader.read_varint()
        if tag is None or tag == 0:
            break
        fnum = tag >> 3
        wtype = tag & 0x07

        if fnum == 1 and wtype == 0:
            d = reader.read_varint()
            if d is None:
                break
            dims.append(d)
        elif fnum == 1 and wtype == 2:
            # Packed repeated int64 dims
            span = reader.read_length_delimited_span()
            if span is None:
                break
            if span[1] - span[0] <= 4096:
                reader.seek(span[0])
                pbuf = fh.read(span[1] - span[0])
                ppos = 0
                pend = len(pbuf)
                while ppos < pend:
                    d, ppos = _read_varint_bytes(pbuf, ppos, pend)
                    if d is None:
                        break
                    dims.append(d)
            reader.seek(span[1])
        elif fnum == 2 and wtype == 0:
            dt = reader.read_varint()
            if dt is None:
                break
            data_type = dt
        elif fnum == 8 and wtype == 2:
            span = reader.read_length_delimited_span()
            if span is None:
                break
            name = reader.read_utf8_span(span[0], span[1]) or ""
            reader.seek(span[1])
        elif fnum == 13 and wtype == 2:
            span = reader.read_length_delimited_span()
            if span is None:
                break
            if span[1] - span[0] <= 16384:
                reader.seek(span[0])
                ebuf = fh.read(span[1] - span[0])
                entry = _parse_string_string_entry(ebuf)
                if entry is not None:
                    external_data.append(entry)
            reader.seek(span[1])
        else:
            # Skips raw_data (field 9), float_data (field 4), etc. in O(1)
            if not reader.skip_field(wtype):
                break

    dtype_name = _ONNX_DATA_TYPES.get(data_type, f"TYPE_{data_type}")
    return AiTensorSummary(name=name, dtype=dtype_name, shape=dims), external_data


def _is_suspicious_external_data_path(location: str) -> str | None:
    """Return reason string if an ONNX external_data location poses a path traversal/access risk."""
    if "\x00" in location:
        return "null_byte"
    norm = location.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if ".." in parts or ".." in norm:
        return "parent_traversal"
    if location.startswith(("/", "\\")):
        return "absolute_path"
    if _WIN_ABS_PATH_RE.match(location):
        return "windows_absolute_path"
    if _URL_SCHEME_RE.match(location):
        return "uri_scheme"
    return None


def _inspect_onnx(path: Path, *, max_tensors: int = 30) -> AiArtifactReport:
    """Inspect an ONNX Protobuf model using a zero-dependency seekable wire walker."""
    file_size = path.stat().st_size
    ir_version: int | None = None
    producer_name: str | None = None
    producer_version: str | None = None
    model_domain: str | None = None
    model_version: int | None = None
    graph_name: str | None = None
    opset_imports: list[dict[str, Any]] = []
    metadata_props: dict[str, str] = {}

    op_histogram: Counter[str] = Counter()
    node_count = 0
    custom_domain_ops: dict[str, set[str]] = {}
    custom_domain_counts: Counter[str] = Counter()
    custom_domain_first_offset: dict[str, int] = {}

    tensor_count = 0
    tensors_preview: list[AiTensorSummary] = []
    external_data_locations: list[str] = []
    findings: list[AiArtifactFinding] = []

    with path.open("rb") as fh:
        reader = _ProtoFileReader(fh, 0, file_size)
        while reader.pos < reader.end:
            tag = reader.read_varint()
            if tag is None or tag == 0:
                break
            fnum = tag >> 3
            wtype = tag & 0x07

            if fnum == 1 and wtype == 0:
                ir_version = reader.read_varint()
            elif fnum == 5 and wtype == 0:
                model_version = reader.read_varint()
            elif fnum in (2, 3, 4) and wtype == 2:
                span = reader.read_length_delimited_span()
                if span is None:
                    break
                text = reader.read_utf8_span(span[0], span[1])
                reader.seek(span[1])
                if text is not None:
                    if fnum == 2:
                        producer_name = text
                    elif fnum == 3:
                        producer_version = text
                    else:
                        model_domain = text
            elif fnum == 8 and wtype == 2:
                span = reader.read_length_delimited_span()
                if span is None:
                    break
                opset = _parse_opset_import(fh, span[0], span[1])
                if opset is not None:
                    opset_imports.append(opset)
                reader.seek(span[1])
            elif fnum == 14 and wtype == 2:
                span = reader.read_length_delimited_span()
                if span is None:
                    break
                if span[1] - span[0] <= 16384:
                    reader.seek(span[0])
                    entry = _parse_string_string_entry(fh.read(span[1] - span[0]))
                    if entry is not None and len(metadata_props) < 64:
                        metadata_props[entry[0]] = entry[1]
                reader.seek(span[1])
            elif fnum == 7 and wtype == 2:
                gspan = reader.read_length_delimited_span()
                if gspan is None:
                    break
                greader = _ProtoFileReader(fh, gspan[0], gspan[1])
                while greader.pos < greader.end:
                    gtag = greader.read_varint()
                    if gtag is None or gtag == 0:
                        break
                    gfnum = gtag >> 3
                    gwtype = gtag & 0x07
                    if gfnum == 1 and gwtype == 2:
                        node_offset = greader.pos
                        nspan = greader.read_length_delimited_span()
                        if nspan is None:
                            break
                        node_count += 1
                        if node_count <= _MAX_ONNX_NODES:
                            op_type, ndomain = _parse_onnx_node(fh, nspan[0], nspan[1])
                            if op_type:
                                op_histogram[op_type] += 1
                            if ndomain not in _ONNX_STANDARD_DOMAINS:
                                custom_domain_counts[ndomain] += 1
                                custom_domain_ops.setdefault(ndomain, set()).add(op_type or "<unknown>")
                                custom_domain_first_offset.setdefault(ndomain, node_offset)
                        greader.seek(nspan[1])
                    elif gfnum == 2 and gwtype == 2:
                        span = greader.read_length_delimited_span()
                        if span is None:
                            break
                        graph_name = greader.read_utf8_span(span[0], span[1])
                        greader.seek(span[1])
                    elif gfnum == 5 and gwtype == 2:
                        tensor_offset = greader.pos
                        tspan = greader.read_length_delimited_span()
                        if tspan is None:
                            break
                        tensor_count += 1
                        if tensor_count <= _MAX_ONNX_INITIALIZERS:
                            tsummary, ext_entries = _parse_onnx_tensor(fh, tspan[0], tspan[1])
                            if len(tensors_preview) < max_tensors:
                                tensors_preview.append(tsummary)
                            for ek, ev in ext_entries:
                                if ek == "location":
                                    if len(external_data_locations) < 50:
                                        external_data_locations.append(ev)
                                    reason = _is_suspicious_external_data_path(ev)
                                    if reason is not None:
                                        findings.append(
                                            AiArtifactFinding(
                                                severity="high",
                                                kind="onnx_external_data_traversal",
                                                summary=(
                                                    f"ONNX initializer '{tsummary.name or '<unnamed>'}' references "
                                                    f"suspicious external_data location '{ev}' ({reason})"
                                                ),
                                                offset=tensor_offset,
                                                evidence={
                                                    "tensor": tsummary.name,
                                                    "location": ev,
                                                    "reason": reason,
                                                },
                                            )
                                        )
                        greader.seek(tspan[1])
                    else:
                        if not greader.skip_field(gwtype):
                            break
                reader.seek(gspan[1])
            else:
                if not reader.skip_field(wtype):
                    break

    for cdom, cnt in sorted(custom_domain_counts.items()):
        ops = sorted(custom_domain_ops.get(cdom, set()))
        findings.append(
            AiArtifactFinding(
                severity="medium",
                kind="onnx_custom_op_domain",
                summary=f"ONNX graph references non-standard custom operator domain '{cdom}' ({cnt} node(s): {', '.join(ops[:10])})",
                offset=custom_domain_first_offset.get(cdom),
                evidence={
                    "domain": cdom,
                    "node_count": cnt,
                    "op_types": ops,
                },
            )
        )

    metadata: dict[str, Any] = {
        "ir_version": ir_version,
        "producer_name": producer_name,
        "producer_version": producer_version,
        "domain": model_domain,
        "model_version": model_version,
        "graph_name": graph_name,
        "opset_imports": opset_imports,
        "node_count": node_count,
        "op_histogram": dict(op_histogram),
    }
    if custom_domain_counts:
        metadata["custom_op_domains"] = sorted(custom_domain_counts.keys())
    if external_data_locations:
        metadata["external_data_locations"] = external_data_locations
    if metadata_props:
        metadata["metadata_props"] = metadata_props

    fmt_ver = f"ir_v{ir_version}" if ir_version is not None else None
    framework = producer_name if producer_name else "ONNX"
    high_cnt = sum(1 for f in findings if f.severity == "high")
    med_cnt = sum(1 for f in findings if f.severity == "medium")
    summary = [
        f"ONNX ({fmt_ver or 'unknown'}, producer={framework}): {node_count} node(s), {tensor_count} initializer(s), {len(op_histogram)} unique op(s)",
        f"Findings: {high_cnt} high, {med_cnt} medium",
    ]
    return AiArtifactReport(
        detected=True,
        artifact_type="onnx",
        format_version=fmt_ver,
        framework_hint=framework,
        metadata=metadata,
        tensor_count=tensor_count,
        tensors_preview=tensors_preview,
        findings=findings,
        summary=summary,
    )


# ---------------------------------------------------------------------------
# Public Entrypoint
# ---------------------------------------------------------------------------


def inspect_ai_artifact(path: Path, *, max_tensors: int = 30) -> AiArtifactReport:
    """Inspect an AI model / supply-chain artifact safely and read-only.

    Detects format automatically and returns a structured :class:`AiArtifactReport`.
    Returns ``AiArtifactReport(detected=False, artifact_type="none")`` for non-AI files.
    """
    p = Path(path)
    kind = detect_ai_artifact(p)
    if kind is None:
        return AiArtifactReport(
            detected=False,
            artifact_type="none",
            summary=["Not a recognized AI model artifact."],
        )

    if kind == "pickle":
        return _inspect_pickle(p, max_tensors=max_tensors)
    if kind == "pytorch_zip":
        return _inspect_pytorch_zip(p, max_tensors=max_tensors)
    if kind == "safetensors":
        return _inspect_safetensors(p, max_tensors=max_tensors)
    if kind == "gguf":
        return _inspect_gguf(p, max_tensors=max_tensors)
    if kind == "onnx":
        return _inspect_onnx(p, max_tensors=max_tensors)

    return AiArtifactReport(
        detected=False,
        artifact_type="none",
        summary=["Unsupported AI artifact type."],
    )
