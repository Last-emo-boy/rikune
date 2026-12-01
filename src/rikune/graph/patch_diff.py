"""Semantic CFG patch diffing built on top of Rikune's zero-dep CFG lifter."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Literal

from pydantic import BaseModel, Field

from rikune.core.models import (
    AnnotationRecord,
    BinaryDiffEntry,
    BinaryDiffResult,
    CfgResult,
    FunctionInfo,
)
from rikune.graph.lifter import (
    _ABI_PARAM_MAPS,
    LiftedBlockSummary,
    _build_symbol_maps,
    _clean_symbol_prefix,
    _order_blocks,
    infer_abi_from_cfg,
    summarize_block,
)

SemanticDiffKind = Literal[
    "added_check",
    "removed_check",
    "changed_call",
    "added_call",
    "removed_call",
    "added_block",
    "removed_block",
    "changed_constant",
]

_HEX_CONST_RE = re.compile(r"(?<![A-Za-z0-9_])(-?0x[0-9a-fA-F]+)(?![A-Za-z0-9_])")
_BOUNDS_OP_RE = re.compile(r"(?:\(unsigned\)|<=|>=|<|>)")
_NULL_CHECK_RE = re.compile(r"(?:==\s*0\b|!=\s*0\b)")

_AUTH_FAIL_KEYWORDS = (
    "fail",
    "failure",
    "deny",
    "denied",
    "reject",
    "forbid",
    "abort",
    "invalid",
    "error",
    "err",
    "verify",
    "check",
    "validate",
    "auth_check",
)
_AUTH_SUCCESS_KEYWORDS = (
    "success",
    "succeed",
    "allow",
    "grant",
    "accept",
    "permit",
    "approve",
    "bypass",
    "shell",
    "exec",
    "system",
)
_SECURITY_CALL_KEYWORDS = (
    "auth",
    "login",
    "passwd",
    "password",
    "token",
    "sig",
    "verify",
    "check",
    "validate",
    "perm",
    "access",
    "priv",
    "acl",
    "policy",
    "cert",
    "hmac",
    "mac",
)
_HARDENING_CALL_KEYWORDS = (
    "bounds",
    "check",
    "validate",
    "sanitize",
    "overflow",
    "err",
    "error",
    "fail",
    "abort",
    "exit",
    "panic",
    "stack_chk",
    "memcpy_s",
    "strncpy",
    "strlcpy",
    "snprintf",
)


class SemanticDiffItem(BaseModel):
    """Single semantic change detected between two versions of a function CFG."""

    kind: SemanticDiffKind
    summary: str
    addr_a: int | None = None
    addr_b: int | None = None
    detail_a: str | None = None
    detail_b: str | None = None


class SemanticFunctionDiff(BaseModel):
    """Structured semantic patch-diff report for two CFGs of the same function."""

    function_name: str
    addr_a: int
    addr_b: int
    blocks_a: int
    blocks_b: int
    added_calls: list[str] = Field(default_factory=list)
    removed_calls: list[str] = Field(default_factory=list)
    added_checks: list[str] = Field(default_factory=list)
    removed_checks: list[str] = Field(default_factory=list)
    security_hint: str | None = None
    items: list[SemanticDiffItem] = Field(default_factory=list)


def _summarize_cfg_with_summarize_block(
    cfg: CfgResult,
    *,
    annotations: list[AnnotationRecord] | None,
    known_functions: list[FunctionInfo] | None,
) -> tuple[str, list[LiftedBlockSummary]]:
    """Summarize each basic block in `cfg` using `summarize_block` in deterministic order."""
    addr_to_name, alias_to_name, anns_by_addr = _build_symbol_maps(annotations, known_functions)
    func_name = addr_to_name.get(cfg.address) or _clean_symbol_prefix(cfg.name) or f"sub_{cfg.address:x}"
    if not cfg.blocks:
        return func_name, []

    blocks_by_addr = {b.address: b for b in cfg.blocks}
    cfg_block_addrs = set(blocks_by_addr)
    entry_addr = cfg.address if cfg.address in blocks_by_addr else cfg.blocks[0].address
    abi = infer_abi_from_cfg(cfg)
    entry_env = dict(_ABI_PARAM_MAPS.get(abi, _ABI_PARAM_MAPS["sysv"]))

    ordered_addrs = _order_blocks(cfg.blocks, entry_addr)
    summaries: list[LiftedBlockSummary] = []

    # Determine which blocks can still observe unclobbered entry ABI parameters
    has_prior_call: dict[int, bool] = {}
    preds: dict[int, set[int]] = defaultdict(set)
    for blk in cfg.blocks:
        if blk.jump_target is not None and blk.jump_target in cfg_block_addrs:
            preds[blk.jump_target].add(blk.address)
        if blk.fail_target is not None and blk.fail_target in cfg_block_addrs:
            preds[blk.fail_target].add(blk.address)

    for addr in ordered_addrs:
        blk = blocks_by_addr[addr]
        if addr == entry_addr:
            in_env: dict[str, str] = dict(entry_env)
        else:
            visited_preds = [p for p in preds.get(addr, set()) if p in has_prior_call]
            if visited_preds and all(not has_prior_call[p] for p in visited_preds):
                in_env = dict(entry_env)
            else:
                in_env = {}

        summ = summarize_block(
            blk,
            addr_to_name=addr_to_name,
            alias_to_name=alias_to_name,
            anns_by_addr=anns_by_addr,
            cfg_block_addrs=cfg_block_addrs,
            abi=abi,
            initial_reg_env=in_env,
        )
        has_prior_call[addr] = bool(summ.calls) or (
            addr != entry_addr and not in_env
        )
        summaries.append(summ)

    return func_name, summaries


def _norm_cond(cond: str | None) -> str | None:
    if cond is None:
        return None
    return " ".join(cond.strip().split())


def _block_exact_key(s: LiftedBlockSummary) -> tuple[object, ...]:
    return (
        tuple(s.calls),
        _norm_cond(s.condition),
        tuple(s.strings),
        tuple(s.constants),
        s.is_return,
        s.return_expr,
        s.jump_target is not None,
        s.fail_target is not None,
    )


def _block_similarity(
    a: LiftedBlockSummary,
    b: LiftedBlockSummary,
    idx_a: int,
    idx_b: int,
    total_a: int,
    total_b: int,
) -> float:
    score = 0.0
    if a.calls or b.calls:
        ca, cb = set(a.calls), set(b.calls)
        overlap = len(ca & cb)
        union = len(ca | cb)
        if union:
            score += 3.0 * (overlap / union)
    if a.strings or b.strings:
        sa, sb = set(a.strings), set(b.strings)
        overlap = len(sa & sb)
        union = len(sa | sb)
        if union:
            score += 2.5 * (overlap / union)
    if a.condition and b.condition:
        na, nb = _norm_cond(a.condition), _norm_cond(b.condition)
        if na == nb:
            score += 2.5
        elif a.branch_mnemonic and a.branch_mnemonic == b.branch_mnemonic:
            score += 1.2
    if a.is_return == b.is_return:
        score += 0.6
    if (a.jump_target is not None) == (b.jump_target is not None):
        score += 0.3
    if (a.fail_target is not None) == (b.fail_target is not None):
        score += 0.3
    if a.constants or b.constants:
        ka, kb = set(a.constants), set(b.constants)
        union = len(ka | kb)
        if union:
            score += 1.0 * (len(ka & kb) / union)
    # Mild positional bonus when relative positions align
    rel_a = idx_a / max(1, total_a)
    rel_b = idx_b / max(1, total_b)
    score += max(0.0, 0.5 - abs(rel_a - rel_b))
    return score


def _match_blocks(
    summaries_a: list[LiftedBlockSummary],
    summaries_b: list[LiftedBlockSummary],
) -> tuple[list[tuple[LiftedBlockSummary, LiftedBlockSummary]], list[LiftedBlockSummary], list[LiftedBlockSummary]]:
    """Pair corresponding basic blocks between A and B using exact-first then similarity matching."""
    matched_a: set[int] = set()
    matched_b: set[int] = set()
    pairs: list[tuple[LiftedBlockSummary, LiftedBlockSummary]] = []

    # Pass 1: exact semantic matches
    b_by_key: dict[tuple[object, ...], list[int]] = defaultdict(list)
    for ib, sb in enumerate(summaries_b):
        b_by_key[_block_exact_key(sb)].append(ib)

    for ia, sa in enumerate(summaries_a):
        key = _block_exact_key(sa)
        candidates = b_by_key.get(key)
        if candidates:
            ib = candidates.pop(0)
            matched_a.add(ia)
            matched_b.add(ib)
            pairs.append((sa, summaries_b[ib]))

    # Pass 2: greedy high-similarity matches for modified blocks
    rem_a = [i for i in range(len(summaries_a)) if i not in matched_a]
    rem_b = [j for j in range(len(summaries_b)) if j not in matched_b]

    scored: list[tuple[float, int, int]] = []
    for ia in rem_a:
        for ib in rem_b:
            sim = _block_similarity(
                summaries_a[ia],
                summaries_b[ib],
                ia,
                ib,
                len(summaries_a),
                len(summaries_b),
            )
            if sim >= 1.5:
                scored.append((sim, ia, ib))

    scored.sort(key=lambda t: (-t[0], abs(t[1] - t[2]), t[1], t[2]))
    for _, ia, ib in scored:
        if ia in matched_a or ib in matched_b:
            continue
        matched_a.add(ia)
        matched_b.add(ib)
        pairs.append((summaries_a[ia], summaries_b[ib]))

    unmatched_a = [summaries_a[i] for i in range(len(summaries_a)) if i not in matched_a]
    unmatched_b = [summaries_b[j] for j in range(len(summaries_b)) if j not in matched_b]
    return pairs, unmatched_a, unmatched_b


def _describe_block(summ: LiftedBlockSummary) -> str:
    parts: list[str] = []
    if summ.condition:
        parts.append(f"branch ({summ.condition})")
    if summ.calls:
        parts.append(f"calls {', '.join(summ.calls[:3])}")
    if summ.strings:
        parts.append(f"refs {summ.strings[0]!r}")
    if summ.is_return and not summ.calls:
        parts.append(f"returns {summ.return_expr or 'void'}")
    return "; ".join(parts) if parts else f"{summ.label} @ 0x{summ.address:x}"


def _extract_consts_from_summary(summ: LiftedBlockSummary) -> list[str]:
    out = list(summ.constants)
    if summ.condition:
        for m in _HEX_CONST_RE.finditer(summ.condition):
            tok = m.group(1)
            if tok not in out:
                out.append(tok)
    return out


def _matches_any(text: str, keywords: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(k in low for k in keywords)


def _compute_security_hint(
    *,
    added_calls: list[str],
    removed_calls: list[str],
    added_checks: list[str],
    removed_checks: list[str],
    items: list[SemanticDiffItem],
) -> str | None:
    """Synthesize a concise analyst-facing security hint from semantic diff items."""
    if not items and not added_calls and not removed_calls and not added_checks and not removed_checks:
        return None

    changed_calls = [it for it in items if it.kind == "changed_call"]
    changed_consts = [it for it in items if it.kind == "changed_constant"]

    # 1. Auth bypass / backdoor: failure/verify call removed and success/grant call added
    removed_fail_or_auth = [
        c for c in removed_calls
        if _matches_any(c, _AUTH_FAIL_KEYWORDS) or _matches_any(c, _SECURITY_CALL_KEYWORDS)
    ]
    added_success = [c for c in added_calls if _matches_any(c, _AUTH_SUCCESS_KEYWORDS)]

    if removed_fail_or_auth and added_success:
        return (
            "Potential auth bypass / backdoor: replaced failure or verification call "
            f"({', '.join(removed_fail_or_auth[:2])}) with success/grant call "
            f"({', '.join(added_success[:2])})"
        )

    for cc in changed_calls:
        old_c = cc.detail_a or ""
        new_c = cc.detail_b or ""
        if _matches_any(old_c, _AUTH_FAIL_KEYWORDS) and _matches_any(new_c, _AUTH_SUCCESS_KEYWORDS):
            return (
                f"Potential auth bypass / backdoor: replaced '{old_c}' with '{new_c}'"
            )

    # 2. Vulnerability fix: new bounds or null checks added (with no removed security calls)
    bounds_checks = [c for c in added_checks if _BOUNDS_OP_RE.search(c)]
    null_checks = [c for c in added_checks if _NULL_CHECK_RE.search(c) and c not in bounds_checks]
    hardening_calls = [c for c in added_calls if _matches_any(c, _HARDENING_CALL_KEYWORDS)]

    if bounds_checks and not removed_checks and not removed_fail_or_auth:
        extra = f" with {', '.join(hardening_calls[:2])}" if hardening_calls else ""
        return (
            f"Likely vulnerability fix: added bounds/size check ({bounds_checks[0]}){extra}"
        )

    if null_checks and not removed_checks and not removed_fail_or_auth:
        extra = f" with {', '.join(hardening_calls[:2])}" if hardening_calls else ""
        return (
            f"Likely vulnerability fix: added null/zero check ({null_checks[0]}){extra}"
        )

    if added_checks and not removed_checks and not removed_fail_or_auth:
        return f"Likely vulnerability fix / hardening: added branch check ({added_checks[0]})"

    # 3. Removed checks or removed security calls (possible bypass or weakened validation)
    if removed_checks and not added_checks:
        return (
            f"Potential security regression / bypass: removed guard check ({removed_checks[0]})"
        )

    if removed_fail_or_auth and not added_checks:
        return (
            "Potential security check removal / bypass: removed validation or error call "
            f"({', '.join(removed_fail_or_auth[:2])})"
        )

    # 4. Modified check / threshold constant
    if added_checks and removed_checks:
        if changed_consts:
            cc_item = changed_consts[0]
            return (
                "Modified validation check / threshold "
                f"({cc_item.detail_a} -> {cc_item.detail_b}); review bounds change"
            )
        return (
            f"Modified branch predicate ({removed_checks[0]} -> {added_checks[0]}); "
            "review for tightened or weakened check"
        )

    if hardening_calls and not removed_calls:
        return (
            f"Likely vulnerability fix / hardening: added helper call ({', '.join(hardening_calls[:2])})"
        )

    if changed_calls:
        cc_item = changed_calls[0]
        return f"Changed callee ({cc_item.detail_a} -> {cc_item.detail_b}); verify behavioral impact"

    if changed_consts:
        cc_item = changed_consts[0]
        return f"Changed constant ({cc_item.detail_a} -> {cc_item.detail_b}); review limit or flag change"

    return None


def diff_function_cfgs(
    cfg_a: CfgResult,
    cfg_b: CfgResult,
    *,
    annotations_a: list[AnnotationRecord] | None = None,
    annotations_b: list[AnnotationRecord] | None = None,
    known_functions_a: list[FunctionInfo] | None = None,
    known_functions_b: list[FunctionInfo] | None = None,
) -> SemanticFunctionDiff:
    """Compute a semantic patch diff between two CFG snapshots of a function."""
    name_a, summaries_a = _summarize_cfg_with_summarize_block(
        cfg_a, annotations=annotations_a, known_functions=known_functions_a
    )
    name_b, summaries_b = _summarize_cfg_with_summarize_block(
        cfg_b, annotations=annotations_b, known_functions=known_functions_b
    )
    func_name = name_b if name_b and not name_b.startswith("sub_") else name_a

    matched_pairs, unmatched_a, unmatched_b = _match_blocks(summaries_a, summaries_b)
    items: list[SemanticDiffItem] = []

    # 1. Call multiset diff across entire function (with block provenance)
    calls_a_locs: dict[str, list[int]] = defaultdict(list)
    calls_b_locs: dict[str, list[int]] = defaultdict(list)
    for sa in summaries_a:
        for callee in sa.calls:
            calls_a_locs[callee].append(sa.address)
    for sb in summaries_b:
        for callee in sb.calls:
            calls_b_locs[callee].append(sb.address)

    counter_a = Counter(c for s in summaries_a for c in s.calls)
    counter_b = Counter(c for s in summaries_b for c in s.calls)

    removed_calls: list[str] = []
    added_calls: list[str] = []

    for callee, cnt_a in counter_a.items():
        diff_cnt = cnt_a - counter_b.get(callee, 0)
        if diff_cnt > 0:
            if callee not in removed_calls:
                removed_calls.append(callee)
            locs = calls_a_locs[callee]
            addr_a = locs[-1] if locs else None
            items.append(
                SemanticDiffItem(
                    kind="removed_call",
                    summary=f"Removed call '{callee}'" + (f" (x{diff_cnt})" if diff_cnt > 1 else ""),
                    addr_a=addr_a,
                    detail_a=callee,
                )
            )

    for callee, cnt_b in counter_b.items():
        diff_cnt = cnt_b - counter_a.get(callee, 0)
        if diff_cnt > 0:
            if callee not in added_calls:
                added_calls.append(callee)
            locs = calls_b_locs[callee]
            addr_b = locs[-1] if locs else None
            items.append(
                SemanticDiffItem(
                    kind="added_call",
                    summary=f"Added call '{callee}'" + (f" (x{diff_cnt})" if diff_cnt > 1 else ""),
                    addr_b=addr_b,
                    detail_b=callee,
                )
            )

    # 2. In-place call replacements & constant changes inside matched blocks
    for sa, sb in matched_pairs:
        ca = Counter(sa.calls)
        cb = Counter(sb.calls)
        rem_in_blk = [c for c in sa.calls if ca[c] > cb[c]]
        add_in_blk = [c for c in sb.calls if cb[c] > ca[c]]
        # Deduplicate while preserving order
        rem_unique = list(dict.fromkeys(rem_in_blk))
        add_unique = list(dict.fromkeys(add_in_blk))
        for old_c, new_c in zip(rem_unique, add_unique, strict=False):
            items.append(
                SemanticDiffItem(
                    kind="changed_call",
                    summary=f"Replaced call '{old_c}' with '{new_c}' in {sa.label}/{sb.label}",
                    addr_a=sa.address,
                    addr_b=sb.address,
                    detail_a=old_c,
                    detail_b=new_c,
                )
            )

        consts_a = _extract_consts_from_summary(sa)
        consts_b = _extract_consts_from_summary(sb)
        rem_consts = [c for c in consts_a if c not in consts_b]
        add_consts = [c for c in consts_b if c not in consts_a]
        if rem_consts and add_consts:
            for old_k, new_k in zip(rem_consts, add_consts, strict=False):
                items.append(
                    SemanticDiffItem(
                        kind="changed_constant",
                        summary=f"Changed constant {old_k} -> {new_k} in {sa.label}/{sb.label}",
                        addr_a=sa.address,
                        addr_b=sb.address,
                        detail_a=old_k,
                        detail_b=new_k,
                    )
                )

    # 3. Branch check / predicate multiset diff
    checks_a_entries: list[tuple[str, int]] = [
        (norm, s.address) for s in summaries_a if (norm := _norm_cond(s.condition))
    ]
    checks_b_entries: list[tuple[str, int]] = [
        (norm, s.address) for s in summaries_b if (norm := _norm_cond(s.condition))
    ]
    chk_counter_a = Counter(c for c, _ in checks_a_entries)
    chk_counter_b = Counter(c for c, _ in checks_b_entries)

    removed_checks: list[str] = []
    added_checks: list[str] = []

    seen_rem_chk: set[str] = set()
    for cond, addr_a in checks_a_entries:
        if chk_counter_a[cond] > chk_counter_b.get(cond, 0) and cond not in seen_rem_chk:
            seen_rem_chk.add(cond)
            removed_checks.append(cond)
            items.append(
                SemanticDiffItem(
                    kind="removed_check",
                    summary=f"Removed branch check: {cond}",
                    addr_a=addr_a,
                    detail_a=cond,
                )
            )

    seen_add_chk: set[str] = set()
    for cond, addr_b in checks_b_entries:
        if chk_counter_b[cond] > chk_counter_a.get(cond, 0) and cond not in seen_add_chk:
            seen_add_chk.add(cond)
            added_checks.append(cond)
            items.append(
                SemanticDiffItem(
                    kind="added_check",
                    summary=f"Added branch check: {cond}",
                    addr_b=addr_b,
                    detail_b=cond,
                )
            )

    # 4. Added / removed basic blocks
    for sa in unmatched_a:
        items.append(
            SemanticDiffItem(
                kind="removed_block",
                summary=f"Removed block {sa.label}: {_describe_block(sa)}",
                addr_a=sa.address,
                detail_a=_describe_block(sa),
            )
        )
    for sb in unmatched_b:
        items.append(
            SemanticDiffItem(
                kind="added_block",
                summary=f"Added block {sb.label}: {_describe_block(sb)}",
                addr_b=sb.address,
                detail_b=_describe_block(sb),
            )
        )

    security_hint = _compute_security_hint(
        added_calls=added_calls,
        removed_calls=removed_calls,
        added_checks=added_checks,
        removed_checks=removed_checks,
        items=items,
    )

    return SemanticFunctionDiff(
        function_name=func_name,
        addr_a=cfg_a.address,
        addr_b=cfg_b.address,
        blocks_a=len(cfg_a.blocks),
        blocks_b=len(cfg_b.blocks),
        added_calls=added_calls,
        removed_calls=removed_calls,
        added_checks=added_checks,
        removed_checks=removed_checks,
        security_hint=security_hint,
        items=items,
    )


# ---------------------------------------------------------------------------
# Whole-Binary Semantic Patch Audit (v2.6.0)
# ---------------------------------------------------------------------------

RiskLevel = Literal["high", "medium", "low", "info"]

_DANGEROUS_API_REPLACEMENTS: dict[str, frozenset[str]] = {
    "strcpy": frozenset(
        {"strncpy", "strlcpy", "strcpy_s", "memcpy_s", "snprintf", "__strcpy_chk", "__strncpy_chk"}
    ),
    "strcat": frozenset({"strncat", "strlcat", "strcat_s", "__strcat_chk", "__strncat_chk"}),
    "sprintf": frozenset({"snprintf", "sprintf_s", "__sprintf_chk", "__snprintf_chk", "asprintf"}),
    "vsprintf": frozenset({"vsnprintf", "vsprintf_s", "__vsprintf_chk", "__vsnprintf_chk"}),
    "gets": frozenset({"fgets", "gets_s", "getline"}),
    "scanf": frozenset({"fgets", "strtol", "strtoul", "sscanf_s"}),
    "sscanf": frozenset({"fgets", "strtol", "strtoul", "sscanf_s"}),
    "memcpy": frozenset({"__memcpy_chk", "memcpy_s", "memmove_s", "memmove"}),
    "memmove": frozenset({"__memmove_chk", "memmove_s"}),
    "memset": frozenset({"__memset_chk", "memset_s", "explicit_bzero"}),
    "system": frozenset({"execve", "execvp", "execv", "posix_spawn"}),
    "popen": frozenset({"execve", "execvp", "posix_spawn"}),
    "mktemp": frozenset({"mkstemp", "mkdtemp"}),
    "rand": frozenset({"arc4random", "arc4random_buf", "getrandom", "rand_bytes"}),
    "atoi": frozenset({"strtol", "strtoul", "strtoll", "strtoull"}),
    "alloca": frozenset({"malloc", "calloc"}),
}

_AUTH_LOGIC_KEYWORDS = (
    "auth",
    "userauth",
    "login",
    "passwd",
    "password",
    "token",
    "sig",
    "verify",
    "perm",
    "access",
    "priv",
    "acl",
    "policy",
    "cert",
    "hmac",
    "mac",
    "cred",
    "role",
    "admin",
    "grant",
    "deny",
    "reject",
    "forbid",
    "approve",
    "bypass",
)

_ERROR_BRANCH_KEYWORDS = (
    "err",
    "error",
    "fail",
    "abort",
    "exit",
    "panic",
    "stack_chk",
    "cleanup",
)

_BENIGN_LOG_KEYWORDS = (
    "log",
    "syslog",
    "printf",
    "fprintf",
    "puts",
    "fputs",
    "vprintf",
    "dprintf",
    "trace",
    "debug",
    "perror",
)


class RankedPatchFunction(BaseModel):
    """Single modified function ranked by security-review priority."""

    name_a: str
    name_b: str
    addr_a: int | None = None
    addr_b: int | None = None
    similarity: float = 0.0
    risk_score: float = 0.0
    risk_level: RiskLevel = "info"
    categories: list[str] = Field(default_factory=list)
    security_hints: list[str] = Field(default_factory=list)
    diff_summary: SemanticFunctionDiff | None = None


class WholeBinaryPatchAudit(BaseModel):
    """Whole-binary semantic patch audit ranking modified functions by security relevance."""

    sample_a: str
    sample_b: str
    total_modified_functions: int
    audited_functions: int
    high_risk_count: int
    ranked_functions: list[RankedPatchFunction] = Field(default_factory=list)
    summary: list[str] = Field(default_factory=list)


def _normalize_callee_for_audit(name: str) -> str:
    s = _clean_symbol_prefix(name.strip())
    for suffix in ("@plt", "@got", "@got.plt"):
        if s.endswith(suffix):
            s = s[: -len(suffix)]
    if s.startswith("_") and not s.startswith("__"):
        s = s[1:]
    return s.lower()


def _is_dangerous_replacement(old_call: str, new_call: str) -> bool:
    old_n = _normalize_callee_for_audit(old_call)
    new_n = _normalize_callee_for_audit(new_call)
    if old_n not in _DANGEROUS_API_REPLACEMENTS or old_n == new_n:
        return False
    if new_n in _DANGEROUS_API_REPLACEMENTS[old_n]:
        return True
    return new_n.endswith(("_chk", "_s")) and old_n in new_n


def _risk_level_for_score(score: float) -> RiskLevel:
    if score >= 50.0:
        return "high"
    if score >= 25.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _score_semantic_diff(
    diff: SemanticFunctionDiff,
    *,
    func_name: str,
) -> tuple[float, list[str], list[str]]:
    """Score a SemanticFunctionDiff for security-review relevance."""
    score = 0.0
    categories: list[str] = []
    hints: list[str] = []

    def _add_cat(cat: str) -> None:
        if cat not in categories:
            categories.append(cat)

    def _add_hint(hint: str | None) -> None:
        if hint and hint not in hints:
            hints.append(hint)

    _add_hint(diff.security_hint)

    # 1. Added / removed / modified bounds & null checks
    changed_consts = [it for it in diff.items if it.kind == "changed_constant"]
    added_bounds = [c for c in diff.added_checks if _BOUNDS_OP_RE.search(c)]
    added_nulls = [c for c in diff.added_checks if _NULL_CHECK_RE.search(c) and c not in added_bounds]
    other_added_checks = [
        c for c in diff.added_checks if c not in added_bounds and c not in added_nulls
    ]
    removed_bounds = [c for c in diff.removed_checks if _BOUNDS_OP_RE.search(c)]
    removed_nulls = [
        c for c in diff.removed_checks if _NULL_CHECK_RE.search(c) and c not in removed_bounds
    ]

    in_place_threshold_edit = (
        bool(changed_consts)
        and len(diff.added_checks) == len(diff.removed_checks)
        and len(diff.added_checks) > 0
    )

    if in_place_threshold_edit:
        score += 15.0
        _add_cat("check_modified")
        _add_hint(f"Modified branch check threshold ({diff.removed_checks[0]} -> {diff.added_checks[0]})")
    else:
        if added_bounds and len(added_bounds) > len(removed_bounds):
            score += 40.0
            _add_cat("bounds_check_added")
            _add_hint(f"Added bounds/size check: {added_bounds[0]}")

        if added_nulls and len(added_nulls) > len(removed_nulls):
            score += 20.0 if "bounds_check_added" in categories else 40.0
            _add_cat("null_check_added")
            _add_hint(f"Added null/zero check: {added_nulls[0]}")

        if other_added_checks and not added_bounds and not added_nulls and not diff.removed_checks:
            score += 15.0
            _add_cat("check_added")
            _add_hint(f"Added branch check: {other_added_checks[0]}")

        if removed_bounds and len(removed_bounds) > len(added_bounds):
            score += 35.0
            _add_cat("bounds_check_removed")
            _add_hint(f"Removed bounds/size check: {removed_bounds[0]}")
        elif removed_nulls and len(removed_nulls) > len(added_nulls):
            score += 35.0
            _add_cat("null_check_removed")
            _add_hint(f"Removed null/zero check: {removed_nulls[0]}")
        elif diff.removed_checks and not diff.added_checks:
            score += 20.0
            _add_cat("check_removed")
            _add_hint(f"Removed guard check: {diff.removed_checks[0]}")
        elif diff.added_checks and diff.removed_checks and not categories:
            score += 15.0
            _add_cat("check_modified")
            _add_hint(f"Modified branch check ({diff.removed_checks[0]} -> {diff.added_checks[0]})")

    # 3. Replaced dangerous API calls (+35) or newly added dangerous API (+20)
    replaced_pairs: list[tuple[str, str]] = []
    for it in diff.items:
        if (
            it.kind == "changed_call"
            and it.detail_a
            and it.detail_b
            and _is_dangerous_replacement(it.detail_a, it.detail_b)
        ):
            pair = (it.detail_a, it.detail_b)
            if pair not in replaced_pairs:
                replaced_pairs.append(pair)

    if not replaced_pairs:
        for old_c in diff.removed_calls:
            for new_c in diff.added_calls:
                if _is_dangerous_replacement(old_c, new_c):
                    pair = (old_c, new_c)
                    if pair not in replaced_pairs:
                        replaced_pairs.append(pair)

    if replaced_pairs:
        score += 35.0
        _add_cat("dangerous_api_replaced")
        old_c, new_c = replaced_pairs[0]
        _add_hint(f"Replaced dangerous API '{old_c}' with '{new_c}'")
    else:
        added_dangerous = [
            c for c in diff.added_calls if _normalize_callee_for_audit(c) in _DANGEROUS_API_REPLACEMENTS
        ]
        if added_dangerous:
            score += 20.0
            _add_cat("dangerous_api_added")
            _add_hint(f"Added dangerous API call '{added_dangerous[0]}'")

    # 4. Auth / permission call or check changed (+25, or +50 for explicit bypass pattern)
    removed_auth = [c for c in diff.removed_calls if _matches_any(c, _AUTH_LOGIC_KEYWORDS)]
    added_auth = [c for c in diff.added_calls if _matches_any(c, _AUTH_LOGIC_KEYWORDS)]
    removed_fail_or_auth = [
        c
        for c in diff.removed_calls
        if _matches_any(c, _AUTH_FAIL_KEYWORDS) or _matches_any(c, _AUTH_LOGIC_KEYWORDS)
    ]
    added_success = [c for c in diff.added_calls if _matches_any(c, _AUTH_SUCCESS_KEYWORDS)]

    is_bypass = bool(removed_fail_or_auth and added_success)
    if not is_bypass:
        for it in diff.items:
            if (
                it.kind == "changed_call"
                and it.detail_a
                and it.detail_b
                and _matches_any(it.detail_a, _AUTH_FAIL_KEYWORDS)
                and _matches_any(it.detail_b, _AUTH_SUCCESS_KEYWORDS)
            ):
                is_bypass = True
                break

    if is_bypass:
        score += 50.0
        _add_cat("auth_logic_changed")
        _add_hint("Potential auth bypass / backdoor pattern detected")
    elif removed_auth or added_auth:
        score += 25.0
        _add_cat("auth_logic_changed")
        changed_auth_names = (added_auth + removed_auth)[:2]
        _add_hint(f"Auth/permission call changed: {', '.join(changed_auth_names)}")
    elif _matches_any(func_name, _AUTH_LOGIC_KEYWORDS) and (diff.added_checks or diff.removed_checks):
        score += 25.0
        _add_cat("auth_logic_changed")
        _add_hint(f"Control-flow check modified in auth-related function '{func_name}'")

    # 5. New error / early-return branch (+15)
    added_error_blocks = [
        it
        for it in diff.items
        if it.kind == "added_block"
        and it.detail_b
        and (
            "returns " in it.detail_b.lower()
            or _matches_any(it.detail_b, _ERROR_BRANCH_KEYWORDS)
        )
    ]
    if added_error_blocks:
        score += 15.0
        _add_cat("error_branch_added")
        _add_hint(f"Added error/return branch: {added_error_blocks[0].detail_b}")

    # 6. Changed constants (+10)
    if changed_consts:
        score += 10.0
        _add_cat("constant_changed")
        cc = changed_consts[0]
        _add_hint(f"Changed constant {cc.detail_a} -> {cc.detail_b}")

    # 7. Non-logging call edits without any higher-signal category (+5)
    if score == 0.0:
        non_log_calls = [
            c
            for c in (diff.added_calls + diff.removed_calls)
            if not _matches_any(_normalize_callee_for_audit(c), _BENIGN_LOG_KEYWORDS)
        ]
        if non_log_calls:
            score += 5.0
            _add_cat("call_changed")
            _add_hint(f"Modified callee: {non_log_calls[0]}")

    return round(score, 2), categories, hints


def audit_binary_patches(
    diff_result: BinaryDiffResult,
    cfg_pairs: list[tuple[BinaryDiffEntry, CfgResult, CfgResult]],
    *,
    top_k: int = 15,
    annotations_a: list[AnnotationRecord] | None = None,
    annotations_b: list[AnnotationRecord] | None = None,
    known_functions_a: list[FunctionInfo] | None = None,
    known_functions_b: list[FunctionInfo] | None = None,
) -> WholeBinaryPatchAudit:
    """Rank modified functions across two binary versions by security-review relevance."""
    ranked: list[RankedPatchFunction] = []

    for entry, cfg_a, cfg_b in cfg_pairs:
        sem_diff = diff_function_cfgs(
            cfg_a,
            cfg_b,
            annotations_a=annotations_a,
            annotations_b=annotations_b,
            known_functions_a=known_functions_a,
            known_functions_b=known_functions_b,
        )
        name_a = entry.name_a or cfg_a.name or sem_diff.function_name
        name_b = entry.name_b or cfg_b.name or sem_diff.function_name
        addr_a = entry.addr_a if entry.addr_a is not None else cfg_a.address
        addr_b = entry.addr_b if entry.addr_b is not None else cfg_b.address

        risk_score, categories, security_hints = _score_semantic_diff(
            sem_diff,
            func_name=name_b or name_a,
        )
        risk_level = _risk_level_for_score(risk_score)

        ranked.append(
            RankedPatchFunction(
                name_a=name_a,
                name_b=name_b,
                addr_a=addr_a,
                addr_b=addr_b,
                similarity=entry.similarity,
                risk_score=risk_score,
                risk_level=risk_level,
                categories=categories,
                security_hints=security_hints,
                diff_summary=sem_diff,
            )
        )

    ranked.sort(key=lambda r: (-r.risk_score, r.similarity, r.name_b, r.name_a))

    modified_in_diff = sum(1 for e in diff_result.entries if e.status == "modified")
    total_modified = max(modified_in_diff, len(cfg_pairs))
    high_risk_count = sum(1 for r in ranked if r.risk_level == "high")
    medium_risk_count = sum(1 for r in ranked if r.risk_level == "medium")

    top_ranked = ranked[: max(0, top_k)]

    summary = [
        (
            f"Audited {len(cfg_pairs)} of {total_modified} modified function(s) between "
            f"{diff_result.sample_a} and {diff_result.sample_b}: "
            f"{high_risk_count} high-risk, {medium_risk_count} medium-risk."
        )
    ]
    notable = [r for r in top_ranked if r.risk_score > 0.0][:5]
    if notable:
        for r in notable:
            cats = ", ".join(r.categories) if r.categories else "general"
            summary.append(
                f"[{r.risk_level.upper()} {r.risk_score:.0f}] {r.name_b}: {cats}"
                + (f" — {r.security_hints[0]}" if r.security_hints else "")
            )
    else:
        summary.append("No security-relevant patch patterns detected among audited functions.")

    return WholeBinaryPatchAudit(
        sample_a=diff_result.sample_a,
        sample_b=diff_result.sample_b,
        total_modified_functions=total_modified,
        audited_functions=len(cfg_pairs),
        high_risk_count=high_risk_count,
        ranked_functions=top_ranked,
        summary=summary,
    )
