"""Verification engines: Unicorn micro-emulation, PEB/API stubs, batch decryption, API hashing, and angr/Z3 solving."""

from rikune.verify.api_hash import (
    ApiHashMatch,
    ApiHashReport,
    compute_api_hash,
    lookup_api_hashes,
    resolve_sample_api_hashes,
)
from rikune.verify.batch_decrypt import (
    BatchDecryptResult,
    CallSiteRecovery,
    batch_decrypt_callsites,
)
from rikune.verify.stubs import (
    StubEngine,
    StubSlot,
    WindowsPebLayout,
    normalize_symbol_name,
    setup_windows_peb,
)
from rikune.verify.symbolic import (
    cross_verify_solution,
    is_symbolic_available,
    solve_constraints,
    solve_path,
)
from rikune.verify.trace import (
    EmulationTraceResult,
    TraceEvent,
    trace_bytes,
    trace_function,
)
from rikune.verify.unicorn_emu import emulate_bytes, emulate_function

__all__ = [
    "ApiHashMatch",
    "ApiHashReport",
    "BatchDecryptResult",
    "CallSiteRecovery",
    "EmulationTraceResult",
    "StubEngine",
    "StubSlot",
    "TraceEvent",
    "WindowsPebLayout",
    "batch_decrypt_callsites",
    "compute_api_hash",
    "cross_verify_solution",
    "emulate_bytes",
    "emulate_function",
    "is_symbolic_available",
    "lookup_api_hashes",
    "normalize_symbol_name",
    "resolve_sample_api_hashes",
    "setup_windows_peb",
    "solve_constraints",
    "solve_path",
    "trace_bytes",
    "trace_function",
]
