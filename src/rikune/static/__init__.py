"""Static binary analysis primitives (PE / ELF / Mach-O, heuristics, strings, Capstone, YARA-X)."""

from rikune.static.crypto_scan import (
    CryptoConstantHit,
    scan_crypto_bytes,
    scan_crypto_constants,
)
from rikune.static.disasm import disassemble_bytes, disassemble_sample
from rikune.static.formats import extract_pe64_pdata, parse_binary_metadata
from rikune.static.heuristics import build_static_triage, shannon_entropy
from rikune.static.lang_symbols import (
    LanguageMetadata,
    RecoveredSymbol,
    demangle_symbol,
    enrich_functions_with_lang_symbols,
    extract_language_metadata,
    parse_go_pclntab,
)
from rikune.static.managed import (
    ApkMetadata,
    DexMetadata,
    DotNetMetadata,
    inspect_managed_binary,
    parse_apk_bytes,
    parse_dex_bytes,
    parse_dotnet_bytes,
)
from rikune.static.memory import MemoryReadResult, read_sample_memory
from rikune.static.patcher import AppliedPatch, PatchOp, PatchResult, apply_binary_patches
from rikune.static.pattern import (
    BytePatternHit,
    CarvedPayload,
    CarveResult,
    DataXrefHit,
    carve_embedded_payloads,
    find_data_xrefs,
    search_bytes_pattern,
)
from rikune.static.strings import extract_strings
from rikune.static.unpacker import (
    UnpackResult,
    detect_packer,
    extract_emulation_payload,
    is_upx_available,
    unpack_sample,
)
from rikune.static.wasm_parser import parse_wasm_bytes
from rikune.static.yara_scanner import scan_yara

__all__ = [
    "ApkMetadata",
    "AppliedPatch",
    "BytePatternHit",
    "CarveResult",
    "CarvedPayload",
    "CryptoConstantHit",
    "DataXrefHit",
    "DexMetadata",
    "DotNetMetadata",
    "LanguageMetadata",
    "MemoryReadResult",
    "PatchOp",
    "PatchResult",
    "RecoveredSymbol",
    "UnpackResult",
    "apply_binary_patches",
    "build_static_triage",
    "carve_embedded_payloads",
    "demangle_symbol",
    "detect_packer",
    "disassemble_bytes",
    "disassemble_sample",
    "enrich_functions_with_lang_symbols",
    "extract_emulation_payload",
    "extract_language_metadata",
    "extract_pe64_pdata",
    "extract_strings",
    "find_data_xrefs",
    "inspect_managed_binary",
    "is_upx_available",
    "parse_apk_bytes",
    "parse_binary_metadata",
    "parse_dex_bytes",
    "parse_dotnet_bytes",
    "parse_go_pclntab",
    "parse_wasm_bytes",
    "read_sample_memory",
    "scan_crypto_bytes",
    "scan_crypto_constants",
    "scan_yara",
    "search_bytes_pattern",
    "shannon_entropy",
    "unpack_sample",
]
