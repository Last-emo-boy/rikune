"""Semantic CFG patch diffing built on top of Rikune's zero-dep CFG lifter."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Literal

from pydantic import BaseModel, Field

from rikune.core.models import AnnotationRecord, CfgResult, FunctionInfo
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
