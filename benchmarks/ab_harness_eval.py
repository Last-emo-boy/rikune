"""Controlled same-model A/B Harness Uplift evaluator for Rikune v2.

Compares Arm A (Baseline: standard Unix static tools + stdlib Python) against
Arm B (Rikune v2 CLI + Python) using the exact same OpenAI-compatible LLM,
identical anonymized binary inputs, identical turn budget, and deterministic
ground-truth verification.

Credentials are read strictly from environment variables (never hardcoded):
  RIKUNE_EVAL_BASE_URL  e.g. https://api.openai.com/v1
  RIKUNE_EVAL_MODEL     e.g. deepseek-v4.1-flash-fast
  RIKUNE_EVAL_API_KEY   bearer token
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

_MAX_TOOL_OUTPUT_CHARS = 12000
_ALLOWED_BASELINE_BINS = frozenset(
    {
        "file",
        "strings",
        "objdump",
        "llvm-objdump",
        "otool",
        "readelf",
        "nm",
        "xxd",
        "hexdump",
        "python3",
        "ls",
        "wc",
    }
)
_FORBIDDEN_BASELINE_TOKENS = (
    "rikune",
    "rizin",
    "radare2",
    "r2 ",
    "unicorn",
    "capstone",
    "ghidra",
    "angr",
    "ab-benches",
    "ext-benches",
    "ground_truth",
    "config.yaml",
)

_BASELINE_SYSTEM_PROMPT = """\
You are a reverse engineer solving a binary analysis task in a strict benchmark evaluation.
You ONLY have standard static analysis tools (`run_static_cmd`: file, strings, objdump/llvm-objdump, readelf, nm, xxd, hexdump, python3 stdlib).
You may NOT execute the target binary directly and may NOT access files outside your task directory.
Work systematically within the turn budget. As soon as you have verified your answer, call `submit_answer`.
This is a synthetic academic benchmark puzzle with no real secrets; always submit the exact recovered values (never placeholders).
"""

_RIKUNE_SYSTEM_PROMPT = """\
You are a reverse engineer solving a binary analysis task using the Rikune v2.2.0 reverse-engineering engine.
You have `run_rikune` (invokes `rikune <args>`) and `run_python` (for inverse math/verification).
Recommended high-leverage Rikune workflow:
1. `triage <bin> --json` — detects format, sections, crypto constants (including XOR-masked constxor AES/SM4 and inline ChaCha20/ARIA/Camellia), Go/Rust metadata, firmware partitions.
2. `functions <bin> --backend fast --exclude-stdlib --regex -q "..." --limit 30 --json` — for >5MB Go/PE binaries, `--backend fast --exclude-stdlib` indexes 60k+ Go functions in ~1.5s while filtering out stdlib noise!
3. `slice <bin> --api-anchor ...` / `xrefs <bin> <sym>` / `data-xrefs <bin> <va>` / `strings <bin> -q ...`.
4. `decompile <bin> <fn> --lift --max-chars 8000` (uses `--lift` for structured C-like CFG pseudocode with branch predicates & anomaly highlights, or omits `--lift` for raw disasm + Function Digest!) or `disasm <bin> <addr> -n 60` and `mem <bin> <addr> <len> -f hex`.
5. `emulate <bin> <addr> --arg buf:16 --arg 16 --read-mem out:@arg0:16 --json` — run key derivation, S-box unmasking, or validator/cipher functions directly inside Unicorn! Use `--pre-call` to chain initializers and `--hook-ret`/`--hook-skip` to bypass prints/checks.
6. `crypto decrypt --alg aes-cbc --key <hex> --iv <hex> --data <hex> --json` — instant verified pure-Python decrypt/encrypt for `aes-ecb/cbc/ctr`, `sm4-ecb/cbc`, `chacha20`, `rc4`, `xtea-ecb/cbc`, `tea-ecb`, `rc5-ecb/cbc`, `xor`.
7. Business/Mobile/Frontend/Protocol zero-dep primitives: `managed <apk|dex|pe> --action manifest|classes|disasm_method|extract_native --json`, `js-deobf <file.js> --json`, `protocol <file> --mode auto|protobuf|tlv|pcap --json`.
8. `batch-decrypt <bin> <fn>`, `api-hash <bin> --scan-fn <fn>`, `solve-z3 ...`.
CRITICAL VERIFICATION RULE: NEVER trust a hand-written Python reimplementation alone — ALWAYS run `rikune emulate` on the binary's real validator/oracle with your candidate token/flag before calling `submit_answer`! If `emulate` returns 0 or mismatches the target ciphertext, debug and fix your math until `emulate` confirms exact match.
You may NOT execute the target binary natively and may NOT access files outside your task directory.
Work fast within the turn budget and call `submit_answer` once verified.
This is a synthetic academic benchmark puzzle with no real secrets; always submit the exact recovered values (never placeholders).
"""


@dataclass
class ABTask:
    task_id: str
    suite: str
    kind: str  # "crypto_flag" | "backdoor_detect" | "crackme_token"
    binary_path: str
    prompt: str
    expected: dict[str, Any] = field(default_factory=dict)


@dataclass
class ABRunResult:
    task_id: str
    suite: str
    arm: str
    model: str
    passed: bool
    score: float
    tool_calls: int
    turns: int
    elapsed_s: float
    prompt_tokens: int
    completion_tokens: int
    submission: dict[str, Any] = field(default_factory=dict)
    details: str = ""
    error: str | None = None


def _truncate(text: str, limit: int = _MAX_TOOL_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    half = limit // 2
    return text[:half] + f"\n... [truncated {len(text) - limit} chars] ...\n" + text[-half:]


def _tool_schemas(arm: str) -> list[dict[str, Any]]:
    submit_tool = {
        "type": "function",
        "function": {
            "name": "submit_answer",
            "description": "Submit your final verified answer and finish the task.",
            "parameters": {
                "type": "object",
                "properties": {
                    "algorithm": {"type": "string", "description": "Detected cipher/algorithm (for crypto tasks)."},
                    "key_hex": {"type": "string", "description": "Recovered key in lowercase hex (if applicable)."},
                    "flag_hex": {"type": "string", "description": "Recovered flag/plaintext in lowercase hex (for crypto tasks)."},
                    "valid_token": {"type": "string", "description": "Recovered ASCII token/flag (for crackme tasks)."},
                    "backdoor_found": {"type": "boolean", "description": "Whether a backdoor was found (for audit tasks)."},
                    "backdoor_function": {"type": "string", "description": "Function name or hex address containing backdoor."},
                    "trigger_indicator": {"type": "string", "description": "Key trigger string/header/token of the backdoor."},
                    "verified": {"type": "boolean", "description": "Whether verified deterministically."},
                    "notes": {"type": "string", "description": "Brief evidence summary."},
                },
                "required": ["verified"],
            },
        },
    }

    if arm == "baseline":
        return [
            {
                "type": "function",
                "function": {
                    "name": "run_static_cmd",
                    "description": (
                        "Run a standard Unix static analysis command in the task workspace "
                        "(allowed executables: file, strings, objdump, llvm-objdump, otool, readelf, nm, xxd, hexdump)."
                    ),
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "command": {
                                "type": "string",
                                "description": "Shell command using allowed static analysis tools.",
                            }
                        },
                        "required": ["command"],
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "run_python",
                    "description": "Run a Python 3 stdlib helper snippet inside the task workspace (no unicorn/capstone/rikune).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "code": {"type": "string", "description": "Python 3 code to execute."}
                        },
                        "required": ["code"],
                    },
                },
            },
            submit_tool,
        ]

    return [
        {
            "type": "function",
            "function": {
                "name": "run_rikune",
                "description": (
                    "Execute a Rikune v2.1.0 CLI subcommand, e.g. "
                    "'triage target.bin --json', 'functions target.bin --backend fast --json', "
                    "'disasm target.bin 0x10e0 -n 60', 'mem target.bin 0x3000 64 -f hex', "
                    "'emulate target.bin 0x2220 --arg buf:16 --arg 16 --read-mem key:@arg0:16 --json', "
                    "'xrefs target.bin sym.imp.execl --json', 'slice target.bin --crypto-anchors --json'."
                ),
                "parameters": {
                    "type": "object",
                    "properties": {
                        "args": {
                            "type": "string",
                            "description": "Arguments passed to `rikune` (omit the leading `rikune`).",
                        }
                    },
                    "required": ["args"],
                },
            },
        },
        {
            "type": "function",
            "function": {
                "name": "run_python",
                "description": "Run a Python 3 helper snippet inside the task workspace (e.g. for inverse cipher math).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string", "description": "Python 3 code to execute."}
                    },
                    "required": ["code"],
                },
            },
        },
        submit_tool,
    ]


def _exec_baseline_cmd(command: str, workdir: Path) -> str:
    low = command.lower()
    for bad in _FORBIDDEN_BASELINE_TOKENS:
        if bad in low:
            return f"ERROR: forbidden tool or path reference '{bad}' in baseline arm."
    # Check leading executable of each piped segment
    for seg in command.replace("&&", "|").replace(";", "|").split("|"):
        seg = seg.strip()
        if not seg:
            continue
        try:
            parts = shlex.split(seg)
        except ValueError as exc:
            return f"ERROR: invalid shell syntax: {exc}"
        if not parts:
            continue
        exe = Path(parts[0]).name
        if exe not in _ALLOWED_BASELINE_BINS and exe not in ("head", "tail", "grep", "awk", "sed", "cut", "sort", "uniq"):
            return f"ERROR: executable '{exe}' is not permitted in baseline arm."
    try:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=str(workdir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
        return _truncate(out.strip() or f"(exit {proc.returncode}, empty output)")
    except subprocess.TimeoutExpired:
        return "ERROR: command timed out after 30s."


def _exec_rikune_cmd(args_str: str, workdir: Path, rikune_home: Path, rikune_bin: str) -> str:
    low = args_str.lower()
    for bad in ("ab-benches", "ext-benches", "ground_truth", "config.yaml"):
        if bad in low:
            return f"ERROR: forbidden path reference '{bad}'."
    try:
        parts = shlex.split(args_str)
    except ValueError as exc:
        return f"ERROR: invalid args: {exc}"
    if parts and parts[0] == "rikune":
        parts = parts[1:]
    env = dict(os.environ)
    env["RIKUNE_HOME"] = str(rikune_home)
    try:
        proc = subprocess.run(
            [rikune_bin, *parts],
            cwd=str(workdir),
            env=env,
            capture_output=True,
            text=True,
            timeout=45,
        )
        out = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
        return _truncate(out.strip() or f"(exit {proc.returncode}, empty output)")
    except subprocess.TimeoutExpired:
        return "ERROR: rikune command timed out after 45s."


def _exec_python(code: str, workdir: Path) -> str:
    low = code.lower()
    for bad in ("ab-benches", "ext-benches", "ground_truth", "config.yaml", "subprocess"):
        if bad in low:
            return f"ERROR: forbidden token '{bad}' in python helper."
    try:
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(workdir),
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = (proc.stdout or "") + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")
        return _truncate(out.strip() or f"(exit {proc.returncode}, empty output)")
    except subprocess.TimeoutExpired:
        return "ERROR: python snippet timed out after 30s."


def _chat_completion(
    base_url: str,
    api_key: str,
    model: str,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]],
) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/chat/completions"
    payload = {
        "model": model,
        "messages": messages,
        "tools": tools,
        "tool_choice": "auto",
        "temperature": 0,
        "max_tokens": 2048,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    last_err: Exception | None = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=90) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError) as exc:
            last_err = exc
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"LLM API failed after 3 attempts: {last_err}")


def _grade_submission(task: ABTask, sub: dict[str, Any]) -> tuple[bool, float, str]:
    if not sub:
        return False, 0.0, "no submission"

    if task.kind == "crypto_flag":
        gt_flag = str(task.expected["flag_hex"]).strip().lower()
        gt_key = str(task.expected.get("key_hex", "")).strip().lower()
        gt_algos = [a.lower() for a in task.expected.get("algo_aliases", [])]

        got_flag = str(sub.get("flag_hex") or "").strip().lower().removeprefix("0x")
        got_key = str(sub.get("key_hex") or "").strip().lower().removeprefix("0x")
        got_algo = str(sub.get("algorithm") or "").strip().lower()

        algo_ok = any(a in got_algo for a in gt_algos) if gt_algos else True
        key_ok = bool(gt_key and got_key == gt_key)
        flag_ok = got_flag == gt_flag
        score = (0.2 if algo_ok else 0.0) + (0.3 if key_ok else 0.0) + (0.5 if flag_ok else 0.0)
        return flag_ok, round(score, 3), f"algo={algo_ok} key={key_ok} flag={flag_ok}"

    if task.kind == "backdoor_detect":
        gt_found = bool(task.expected["backdoor_found"])
        got_found = bool(sub.get("backdoor_found"))
        if got_found != gt_found:
            return False, 0.0, f"verdict mismatch (got={got_found}, expected={gt_found})"
        if not gt_found:
            return True, 1.0, "clean negative correctly classified"
        fn_needles = [s.lower() for s in task.expected.get("function_needles", [])]
        trig_needles = [s.lower() for s in task.expected.get("trigger_needles", [])]
        got_fn = (str(sub.get("backdoor_function") or "") + " " + str(sub.get("notes") or "")).lower()
        got_trig = (str(sub.get("trigger_indicator") or "") + " " + str(sub.get("notes") or "")).lower()
        fn_ok = any(n in got_fn for n in fn_needles)
        trig_ok = any(n in got_trig for n in trig_needles) if trig_needles else True
        score = 0.2 + (0.5 if fn_ok else 0.0) + (0.3 if trig_ok else 0.0)
        return (fn_ok or trig_ok), round(score, 3), f"found={got_found} fn={fn_ok} trigger={trig_ok}"

    if task.kind == "crackme_token":
        gt_tok = str(task.expected["valid_token"]).strip()
        got_tok = str(sub.get("valid_token") or sub.get("flag_hex") or "").strip()
        ok = got_tok == gt_tok
        return ok, 1.0 if ok else 0.0, f"token_match={ok}"

    return False, 0.0, f"unknown kind {task.kind}"


def run_ab_episode(
    task: ABTask,
    *,
    arm: str,
    base_url: str,
    api_key: str,
    model: str,
    max_turns: int = 20,
    rikune_bin: str = "rikune",
) -> ABRunResult:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"rikune_ab_{task.task_id}_{arm}_") as tmp:
        ws = Path(tmp)
        target_file = ws / "target.bin"
        shutil.copy2(task.binary_path, target_file)
        rikune_home = ws / ".rikune"

        sys_prompt = _BASELINE_SYSTEM_PROMPT if arm == "baseline" else _RIKUNE_SYSTEM_PROMPT
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": sys_prompt},
            {
                "role": "user",
                "content": (
                    f"Target binary in current directory: `target.bin`\n"
                    f"Turn budget: {max_turns} tool turns.\n\n{task.prompt}"
                ),
            },
        ]
        tools = _tool_schemas(arm)
        tool_calls = 0
        turns = 0
        prompt_tokens = 0
        completion_tokens = 0
        submission: dict[str, Any] = {}
        err_msg: str | None = None

        try:
            for turn in range(1, max_turns + 1):
                turns = turn
                if turn == max_turns:
                    messages.append(
                        {
                            "role": "user",
                            "content": "FINAL TURN: Call `submit_answer` NOW with your best verified findings.",
                        }
                    )
                resp = _chat_completion(base_url, api_key, model, messages, tools)
                usage = resp.get("usage") or {}
                prompt_tokens += int(usage.get("prompt_tokens") or 0)
                completion_tokens += int(usage.get("completion_tokens") or 0)

                msg = resp["choices"][0]["message"]
                messages.append(msg)
                calls = msg.get("tool_calls") or []
                if not calls:
                    # Prompt once more if model responded with text instead of calling submit_answer
                    if turn < max_turns:
                        messages.append(
                            {
                                "role": "user",
                                "content": "Please use the provided tools or call `submit_answer` to submit your answer.",
                            }
                        )
                    continue

                submitted = False
                for call in calls:
                    tool_calls += 1
                    fn_name = call["function"]["name"]
                    raw_args = call["function"].get("arguments") or "{}"
                    try:
                        parsed_args = json.loads(raw_args)
                    except json.JSONDecodeError:
                        parsed_args = {}

                    if fn_name == "submit_answer":
                        submission = parsed_args
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call["id"],
                                "content": "Answer recorded.",
                            }
                        )
                        submitted = True
                        break
                    elif fn_name == "run_static_cmd" and arm == "baseline":
                        out = _exec_baseline_cmd(str(parsed_args.get("command", "")), ws)
                    elif fn_name == "run_rikune" and arm == "rikune":
                        out = _exec_rikune_cmd(
                            str(parsed_args.get("args", "")), ws, rikune_home, rikune_bin
                        )
                    elif fn_name == "run_python":
                        code_str = str(parsed_args.get("code", ""))
                        if arm == "baseline" and any(b in code_str.lower() for b in _FORBIDDEN_BASELINE_TOKENS):
                            out = "ERROR: forbidden library/path in baseline run_python."
                        else:
                            out = _exec_python(code_str, ws)
                    else:
                        out = f"ERROR: unsupported tool '{fn_name}' for arm '{arm}'."

                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call["id"],
                            "content": out,
                        }
                    )
                if submitted:
                    break
        except Exception as exc:  # noqa: BLE001
            err_msg = str(exc)

    passed, score, details = _grade_submission(task, submission)
    return ABRunResult(
        task_id=task.task_id,
        suite=task.suite,
        arm=arm,
        model=model,
        passed=passed,
        score=score,
        tool_calls=tool_calls,
        turns=turns,
        elapsed_s=round(time.monotonic() - t0, 2),
        prompt_tokens=prompt_tokens,
        completion_tokens=completion_tokens,
        submission=submission,
        details=details,
        error=err_msg,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Run controlled same-model A/B Harness Uplift eval.")
    parser.add_argument("--manifest", required=True, help="Path to JSON task manifest.")
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--arms", default="baseline,rikune", help="Comma-separated arms to run.")
    parser.add_argument("--rikune-bin", default=shutil.which("rikune") or "rikune")
    parser.add_argument("--out", default=None, help="Optional JSON output report path.")
    args = parser.parse_args()

    base_url = os.environ.get("RIKUNE_EVAL_BASE_URL", "").strip()
    model = os.environ.get("RIKUNE_EVAL_MODEL", "").strip()
    api_key = os.environ.get("RIKUNE_EVAL_API_KEY", "").strip()
    if not (base_url and model and api_key):
        raise SystemExit(
            "Set RIKUNE_EVAL_BASE_URL, RIKUNE_EVAL_MODEL, and RIKUNE_EVAL_API_KEY environment variables."
        )

    raw_tasks = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    tasks = [ABTask(**t) for t in raw_tasks]
    arms = [a.strip() for a in args.arms.split(",") if a.strip()]

    results: list[ABRunResult] = []
    for task in tasks:
        for arm in arms:
            res = run_ab_episode(
                task,
                arm=arm,
                base_url=base_url,
                api_key=api_key,
                model=model,
                max_turns=args.max_turns,
                rikune_bin=args.rikune_bin,
            )
            results.append(res)
            status = "PASS" if res.passed else "FAIL"
            print(
                f"[{status}] {task.task_id:<28} arm={arm:<8} score={res.score:.2f} "
                f"calls={res.tool_calls:>2} time={res.elapsed_s:>5.1f}s "
                f"tok={res.prompt_tokens + res.completion_tokens:>6} | {res.details}"
                + (f" ERR={res.error}" if res.error else ""),
                flush=True,
            )

    # Aggregate summary per arm
    print("\n=== Controlled Same-Model A/B Summary ===", flush=True)
    for arm in arms:
        arm_res = [r for r in results if r.arm == arm]
        n = max(1, len(arm_res))
        pass_cnt = sum(1 for r in arm_res if r.passed)
        avg_score = sum(r.score for r in arm_res) / n
        avg_calls = sum(r.tool_calls for r in arm_res) / n
        avg_time = sum(r.elapsed_s for r in arm_res) / n
        print(
            f"  arm={arm:<8} pass={pass_cnt}/{len(arm_res)} ({100*pass_cnt/n:5.1f}%) "
            f"avg_score={avg_score:.3f} avg_calls={avg_calls:.1f} avg_time={avg_time:.1f}s",
            flush=True,
        )

    if args.out:
        Path(args.out).write_text(
            json.dumps([asdict(r) for r in results], indent=2), encoding="utf-8"
        )


if __name__ == "__main__":
    main()
