"""Pure Pydantic domain models for Rikune v2."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


# ---------------------------------------------------------------------------
# Samples & Lineage
# ---------------------------------------------------------------------------


class SampleRecord(BaseModel):
    sha256: str
    filename: str
    size: int
    file_format: str = "unknown"
    arch: str = "unknown"
    bits: int = 0
    endianness: str = "little"
    stored_path: str
    parent_sha256: str | None = None
    derivation_note: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)


class SampleLineageNode(BaseModel):
    sha256: str
    filename: str
    file_format: str
    size: int
    derivation_note: str | None = None
    children: list[SampleLineageNode] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Static Analysis
# ---------------------------------------------------------------------------


class SectionInfo(BaseModel):
    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    entropy: float
    permissions: str = ""
    flags: list[str] = Field(default_factory=list)


class ImportEntry(BaseModel):
    library: str
    name: str
    address: int | None = None
    category: str | None = None


class ExportEntry(BaseModel):
    name: str
    address: int
    ordinal: int | None = None


class HeuristicFinding(BaseModel):
    kind: str
    severity: Literal["info", "low", "medium", "high"] = "info"
    summary: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class BinaryMetadata(BaseModel):
    file_format: Literal["pe", "elf", "macho", "wasm", "raw", "unknown"] = "unknown"
    arch: str = "unknown"
    bits: int = 0
    endianness: Literal["little", "big"] = "little"
    entry_point: int = 0
    image_base: int = 0
    is_pie: bool = False
    is_nx: bool = False
    has_canary: bool = False
    is_stripped: bool = False
    compiler_hints: list[str] = Field(default_factory=list)
    sections: list[SectionInfo] = Field(default_factory=list)
    imports: list[ImportEntry] = Field(default_factory=list)
    exports: list[ExportEntry] = Field(default_factory=list)
    libraries: list[str] = Field(default_factory=list)
    extra: dict[str, Any] = Field(default_factory=dict)


class StaticTriageReport(BaseModel):
    sample: SampleRecord
    metadata: BinaryMetadata
    overall_entropy: float
    suspicious_imports: dict[str, list[str]] = Field(default_factory=dict)
    findings: list[HeuristicFinding] = Field(default_factory=list)
    top_strings: list[str] = Field(default_factory=list)


class StringHit(BaseModel):
    offset: int
    virtual_address: int | None = None
    encoding: Literal["ascii", "utf-16le"]
    value: str
    section: str | None = None


class YaraMatchHit(BaseModel):
    rule: str
    namespace: str = "default"
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    matched_strings: list[dict[str, Any]] = Field(default_factory=list)


class DisasmInstruction(BaseModel):
    address: int
    mnemonic: str
    op_str: str
    bytes_hex: str
    size: int
    target_address: int | None = None
    comment: str | None = None


# ---------------------------------------------------------------------------
# Decompilation & Code Graph
# ---------------------------------------------------------------------------


class FunctionInfo(BaseModel):
    address: int
    name: str
    size: int = 0
    calling_convention: str | None = None
    signature: str | None = None
    callers_count: int = 0
    callees_count: int = 0
    is_import: bool = False
    is_thunk: bool = False
    score: float = 0.0
    display_name: str | None = None
    tags: list[str] = Field(default_factory=list)


class XrefEntry(BaseModel):
    from_addr: int
    to_addr: int
    xref_type: str = "call"
    from_name: str | None = None
    to_name: str | None = None


class DecompileResult(BaseModel):
    backend: str
    address: int
    name: str
    display_name: str | None = None
    signature: str | None = None
    output_kind: Literal["pseudocode", "disassembly_fallback"] = "pseudocode"
    pseudocode: str
    disassembly: str | None = None
    callers: list[XrefEntry] = Field(default_factory=list)
    callees: list[XrefEntry] = Field(default_factory=list)
    applied_annotations: list[AnnotationRecord] = Field(default_factory=list)


class BasicBlock(BaseModel):
    address: int
    size: int
    instructions: list[str] = Field(default_factory=list)
    jump_target: int | None = None
    fail_target: int | None = None


class CfgResult(BaseModel):
    backend: str
    address: int
    name: str
    blocks: list[BasicBlock] = Field(default_factory=list)


class BinaryDiffEntry(BaseModel):
    status: Literal["matched", "modified", "only_a", "only_b"]
    name_a: str | None = None
    addr_a: int | None = None
    name_b: str | None = None
    addr_b: int | None = None
    similarity: float = 0.0


class BinaryDiffResult(BaseModel):
    sample_a: str
    sample_b: str
    backend: str
    summary: dict[str, int] = Field(default_factory=dict)
    entries: list[BinaryDiffEntry] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Live Symbol Overlay & Call-Graph Slicing
# ---------------------------------------------------------------------------


class AnnotationRecord(BaseModel):
    id: str
    sample_sha256: str
    address: int
    kind: Literal["rename", "comment", "decoded_value", "tag", "type"]
    value: str
    verified: bool = False
    source: str = "analyst"
    created_at: str = Field(default_factory=utc_now_iso)


class CallGraphEdge(BaseModel):
    caller: int
    callee: int
    caller_name: str
    callee_name: str


class CallGraphSlice(BaseModel):
    sample_sha256: str
    backend: str
    seed_targets: list[str] = Field(default_factory=list)
    total_functions_in_binary: int = 0
    selected_functions: list[FunctionInfo] = Field(default_factory=list)
    edges: list[CallGraphEdge] = Field(default_factory=list)
    paths: list[list[str]] = Field(default_factory=list)
    decompiled_snippets: dict[str, str] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# Verification: Unicorn Micro-Emulation & angr/Z3 Symbolic Solving
# ---------------------------------------------------------------------------


class EmulationMemoryWrite(BaseModel):
    address: int
    size: int
    hex_preview: str
    ascii_preview: str | None = None


class EmulationResult(BaseModel):
    ok: bool
    arch: str
    start_address: int
    end_address: int
    instructions_executed: int
    stop_reason: str
    return_value: int | None = None
    registers: dict[str, int] = Field(default_factory=dict)
    memory_reads: dict[str, dict[str, Any]] = Field(default_factory=dict)
    memory_writes: list[EmulationMemoryWrite] = Field(default_factory=list)
    error: str | None = None


class SymbolicSolveResult(BaseModel):
    ok: bool
    engine: str
    satisfiable: bool
    start_address: int
    find_addresses: list[int] = Field(default_factory=list)
    avoid_addresses: list[int] = Field(default_factory=list)
    solutions: dict[str, str] = Field(default_factory=dict)
    solutions_hex: dict[str, str] = Field(default_factory=dict)
    explored_states: int = 0
    error: str | None = None


# ---------------------------------------------------------------------------
# Artifacts & Jobs
# ---------------------------------------------------------------------------


class ArtifactRecord(BaseModel):
    id: str
    sample_sha256: str | None = None
    kind: str
    title: str
    mime_type: str = "application/json"
    path: str
    byte_size: int
    created_at: str = Field(default_factory=utc_now_iso)


class JobRecord(BaseModel):
    id: str
    sample_sha256: str
    kind: str
    status: Literal["pending", "running", "completed", "failed"] = "pending"
    result_artifact_id: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)
