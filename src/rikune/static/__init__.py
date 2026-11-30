"""Static binary analysis primitives (PE / ELF / Mach-O, heuristics, strings, Capstone, YARA-X)."""

from rikune.static.crypto_scan import (
    CryptoConstantHit,
    scan_crypto_bytes,
    scan_crypto_constants,
)
from rikune.static.disasm import disassemble_bytes, disassemble_sample
from rikune.static.formats import parse_binary_metadata
from rikune.static.heuristics import build_static_triage, shannon_entropy
from rikune.static.lang_symbols import (
    LanguageMetadata,
    RecoveredSymbol,
    demangle_symbol,
    enrich_functions_with_lang_symbols,
    extract_language_metadata,
    parse_go_pclntab,
)
from rikune.static.memory import MemoryReadResult, read_sample_memory
from rikune.static.strings import extract_strings
from rikune.static.unpacker import (
    UnpackResult,
    detect_packer,
    extract_emulation_payload,
    is_upx_available,
    unpack_sample,
)
from rikune.static.yara_scanner import scan_yara

__all__ = [
    "CryptoConstantHit",
    "LanguageMetadata",
    "MemoryReadResult",
    "RecoveredSymbol",
    "UnpackResult",
    "build_static_triage",
    "demangle_symbol",
    "detect_packer",
    "disassemble_bytes",
    "disassemble_sample",
    "enrich_functions_with_lang_symbols",
    "extract_emulation_payload",
    "extract_language_metadata",
    "extract_strings",
    "is_upx_available",
    "parse_binary_metadata",
    "parse_go_pclntab",
    "read_sample_memory",
    "scan_crypto_bytes",
    "scan_crypto_constants",
    "scan_yara",
    "shannon_entropy",
    "unpack_sample",
]
