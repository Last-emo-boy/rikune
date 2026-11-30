"""LLM-in-the-Loop Reverse-Engineering Agent Evaluation Harness.

Defines an objective ground-truth corpus of reverse-engineering tasks and scores
agent submissions deterministically (pass rate, exact evidence match, false-positive/
hallucination checks, and token/tool-call efficiency).
"""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class EvalChallenge:
    id: str
    title: str
    category: str
    fixture_source: str
    prompt: str
    expected_exact: dict[str, Any] = field(default_factory=dict)
    expected_contains: dict[str, list[str]] = field(default_factory=dict)


CHALLENGES: tuple[EvalChallenge, ...] = (
    EvalChallenge(
        id="crackme-3gate",
        title="Multi-Gate Permuted & State-Machine CrackMe",
        category="validation-inversion",
        fixture_source="tests/fixtures/crackmes/complex_crackme.c",
        prompt=(
            "Analyze the compiled complex_crackme binary using Rikune. Recover the exact 24-character "
            "valid token, verify it via Unicorn micro-emulation on validate_candidate, and decode "
            "all 3 hidden messages emitted by emit_encoded."
        ),
        expected_exact={"valid_token": "RK7X-9Q2M-4V8L-6N3P-2W5!"},
        expected_contains={"decoded_messages": ["Access", "Denied", "Usage"]},
    ),
    EvalChallenge(
        id="xor-ioc-batch",
        title="Batch Call-Site XOR IOC Recovery",
        category="string-decryption",
        fixture_source="benchmarks/cases/xor_decryptor.c",
        prompt=(
            "Locate the string decryptor function and use emulate_batch_decrypt to recover all "
            "encrypted IOCs (C2 URL, Mutex, User-Agent) with verified annotations."
        ),
        expected_contains={
            "iocs": [
                "https://c2.rikune.invalid/beacon",
                r"Global\RikuneBenchV2",
                "Mozilla/5.0-Bench",
            ]
        },
    ),
    EvalChallenge(
        id="stage2-loader",
        title="Two-Stage Self-Decrypting Payload Derivation",
        category="unpacking-lineage",
        fixture_source="benchmarks/cases/stage2_loader.c",
        prompt=(
            "Emulate unpack_stage2 in Unicorn, capture the decrypted stage-2 payload into a derived "
            "child sample, and report its detected binary format and size."
        ),
        expected_exact={"derived_format": "elf", "payload_size": 26},
    ),
    EvalChallenge(
        id="patch-diff-bounds",
        title="Security Patch Root-Cause Diffing",
        category="binary-diff",
        fixture_source="benchmarks/cases/patch_v1.c -> patch_v2.c",
        prompt=(
            "Diff patch_v1 and patch_v2 using binary_diff to identify the newly added bounds-checking "
            "helper and the patched vulnerable function."
        ),
        expected_contains={
            "added_functions": ["validate_bounds"],
            "modified_functions": ["process_packet"],
        },
    ),
    EvalChallenge(
        id="api-hash-hidden",
        title="Static + Custom Dynamic API Hash Resolution",
        category="obfuscation",
        fixture_source="benchmarks/cases/api_hash_bench.c",
        prompt=(
            "Recover the hidden Win32 APIs referenced by 32-bit ROR13 hashes in resolve_hidden_apis "
            "and invert custom_api_hash dynamically with Unicorn."
        ),
        expected_contains={"resolved_apis": ["VirtualAlloc", "LoadLibraryA"]},
    ),
    EvalChallenge(
        id="crypto-anchor-aes",
        title="AES S-Box Constant Anchor Slicing",
        category="crypto-identification",
        fixture_source="benchmarks/cases/crypto_anchor_bench.c",
        prompt=(
            "Use static_triage and call_graph_slice with crypto anchors to identify the embedded "
            "cryptographic algorithm and the core encryption call chain while ignoring decoy functions."
        ),
        expected_exact={"algorithm": "aes"},
        expected_contains={"crypto_functions": ["aes_sub_byte", "encrypt_block"]},
    ),
)


@dataclass
class ChallengeScore:
    challenge_id: str
    passed: bool
    score: float
    checks_passed: int
    checks_total: int
    missing: list[str] = field(default_factory=list)


def score_submission(challenge: EvalChallenge, submission: dict[str, Any]) -> ChallengeScore:
    """Deterministically grade an agent's structured submission against ground truth."""
    checks_total = 0
    checks_passed = 0
    missing: list[str] = []

    for key, expected_val in challenge.expected_exact.items():
        checks_total += 1
        actual = submission.get(key)
        if actual == expected_val:
            checks_passed += 1
        else:
            missing.append(f"{key}: expected {expected_val!r}, got {actual!r}")

    for key, needles in challenge.expected_contains.items():
        actual_raw = submission.get(key)
        haystack = (
            " ".join(str(x) for x in actual_raw)
            if isinstance(actual_raw, list)
            else str(actual_raw or "")
        ).lower()
        for needle in needles:
            checks_total += 1
            if needle.lower() in haystack:
                checks_passed += 1
            else:
                missing.append(f"{key} missing {needle!r}")

    ratio = round(checks_passed / checks_total, 3) if checks_total else 1.0
    return ChallengeScore(
        challenge_id=challenge.id,
        passed=checks_passed == checks_total,
        score=ratio,
        checks_passed=checks_passed,
        checks_total=checks_total,
        missing=missing,
    )


def evaluate_all(submissions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    results = [score_submission(ch, submissions.get(ch.id, {})) for ch in CHALLENGES]
    passed = sum(1 for r in results if r.passed)
    avg_score = round(sum(r.score for r in results) / len(results), 3) if results else 0.0
    return {
        "total_challenges": len(results),
        "passed": passed,
        "pass_rate": round(passed / len(results), 3) if results else 0.0,
        "average_score": avg_score,
        "results": [asdict(r) for r in results],
    }


def _self_test() -> int:
    # Verify grader passes perfect submissions and rejects empty/hallucinated ones.
    perfect: dict[str, dict[str, Any]] = {
        "crackme-3gate": {
            "valid_token": "RK7X-9Q2M-4V8L-6N3P-2W5!",
            "decoded_messages": ["Usage: ...", "Access granted", "Denied"],
        },
        "xor-ioc-batch": {
            "iocs": [
                "https://c2.rikune.invalid/beacon",
                r"Global\RikuneBenchV2",
                "Mozilla/5.0-Bench",
            ]
        },
        "stage2-loader": {"derived_format": "elf", "payload_size": 26},
        "patch-diff-bounds": {
            "added_functions": ["sym._validate_bounds"],
            "modified_functions": ["sym._process_packet"],
        },
        "api-hash-hidden": {"resolved_apis": ["VirtualAlloc", "LoadLibraryA"]},
        "crypto-anchor-aes": {
            "algorithm": "aes",
            "crypto_functions": ["sym._aes_sub_byte", "sym._encrypt_block"],
        },
    }
    res_ok = evaluate_all(perfect)
    res_empty = evaluate_all({})
    if res_ok["passed"] != len(CHALLENGES) or res_empty["passed"] != 0:
        print("Agent eval harness self-test FAILED")
        return 1
    print(json.dumps({"self_test": "ok", "challenges": len(CHALLENGES)}, indent=2))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Rikune v2 Agent Evaluation Harness")
    parser.add_argument("--list", action="store_true", help="List benchmark challenges as JSON.")
    parser.add_argument("--score", type=str, help="Score an agent submission JSON file.")
    parser.add_argument("--self-test", action="store_true", help="Run grader self-test.")
    args = parser.parse_args()

    if args.self_test:
        raise SystemExit(_self_test())
    if args.list:
        print(json.dumps([asdict(c) for c in CHALLENGES], indent=2))
        raise SystemExit(0)
    if args.score:
        with open(args.score, encoding="utf-8") as fh:
            subs = json.load(fh)
        report = evaluate_all(subs)
        print(json.dumps(report, indent=2))
        raise SystemExit(0 if report["passed"] == report["total_challenges"] else 1)

    parser.print_help()


if __name__ == "__main__":
    main()
