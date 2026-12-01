"""Safe pure-Python JavaScript / mini-program deobfuscator and business signal extractor."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, Field

_MAX_RECURSION_DEPTH = 64
_MAX_FOLD_PASSES = 5
_MAX_ROTATION_STEPS = 4096
_MAX_EXPR_TOKENS = 256
_MAX_SAFE_INT = (1 << 53) - 1

_STD_B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_OBF_B64_ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="

_JS_RESERVED_WORDS: frozenset[str] = frozenset(
    {
        "abstract",
        "arguments",
        "await",
        "boolean",
        "break",
        "byte",
        "case",
        "catch",
        "char",
        "class",
        "const",
        "continue",
        "debugger",
        "default",
        "delete",
        "do",
        "double",
        "else",
        "enum",
        "eval",
        "export",
        "extends",
        "false",
        "final",
        "finally",
        "float",
        "for",
        "function",
        "goto",
        "if",
        "implements",
        "import",
        "in",
        "instanceof",
        "int",
        "interface",
        "let",
        "long",
        "native",
        "new",
        "null",
        "package",
        "private",
        "protected",
        "public",
        "return",
        "short",
        "static",
        "super",
        "switch",
        "synchronized",
        "this",
        "throw",
        "throws",
        "transient",
        "true",
        "try",
        "typeof",
        "var",
        "void",
        "volatile",
        "while",
        "with",
        "yield",
    }
)

_REGEX_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "case",
        "throw",
        "in",
        "instanceof",
        "typeof",
        "void",
        "delete",
        "new",
        "else",
        "do",
        "of",
        "yield",
        "await",
        "export",
        "default",
    }
)

_PAREN_HEADER_KEYWORDS: frozenset[str] = frozenset({"if", "while", "for", "with"})

_NO_DOT_BEFORE_BRACKET_KEYWORDS: frozenset[str] = frozenset(
    {
        "return",
        "case",
        "throw",
        "else",
        "in",
        "of",
        "typeof",
        "void",
        "delete",
        "new",
        "yield",
        "await",
        "export",
        "default",
        "do",
        "const",
        "let",
        "var",
        "function",
        "class",
        "import",
        "from",
        "if",
        "while",
        "for",
        "switch",
        "try",
        "catch",
        "finally",
        "with",
        "extends",
    }
)

_VALID_JS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")
_HEX_NUM_RE = re.compile(r"(?<![.\w$])0[xX]([0-9a-fA-F]+)(?![\w$])")
_OCT_NUM_RE = re.compile(r"(?<![.\w$])0[oO]([0-7]+)(?![\w$])")
_BIN_NUM_RE = re.compile(r"(?<![.\w$])0[bB]([01]+)(?![\w$])")
_LEGACY_OCT_RE = re.compile(r"(?<![.\w$])0([0-7]+)(?![\w$.89])")
_PARSEINT_LEAD_RE = re.compile(r"^\s*([+-]?\d+)")

_URL_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,256}")
_REL_ENDPOINT_RE = re.compile(
    r"^/(?:api|v\d+|graphql|auth|login|logout|token|sign|oauth|rpc|rest|ws|wss|cgi-bin|gateway|service|open|miniapp|wx|mp|user|order|pay|config|app|data)(?:/[A-Za-z0-9._~{}:-]*)*$",
    re.IGNORECASE,
)
_GENERIC_REL_PATH_RE = re.compile(r"^/[A-Za-z0-9_-]{2,32}/[A-Za-z0-9._~{}:/-]{2,128}$")
_NON_ENDPOINT_PREFIXES = (
    "/usr/",
    "/bin/",
    "/etc/",
    "/var/",
    "/tmp/",
    "/dev/",
    "/proc/",
    "/sys/",
    "/home/",
    "/Users/",
    "/node_modules/",
)

_X_HEADER_RE = re.compile(r"^X-[A-Za-z0-9][A-Za-z0-9-]{1,60}$", re.IGNORECASE)
_KNOWN_AUTH_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "sign",
        "signature",
        "token",
        "access-token",
        "auth-token",
        "api-key",
        "app-key",
        "app-id",
        "client-id",
        "timestamp",
        "nonce",
        "cookie",
        "set-cookie",
        "content-type",
        "user-agent",
        "referer",
        "origin",
    }
)
_STANDALONE_HEADER_LITERALS: frozenset[str] = frozenset(
    {
        "authorization",
        "sign",
        "signature",
        "token",
        "access-token",
        "auth-token",
        "api-key",
        "app-key",
    }
)

_CRYPTO_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CryptoJS", re.compile(r"\bCryptoJS\b")),
    ("crypto.subtle", re.compile(r"\bcrypto\.subtle\b|\bSubtleCrypto\b|\bwebkitSubtle\b")),
    ("AES", re.compile(r"\bAES(?:-(?:CBC|GCM|ECB|CTR|CFB|OFB))?\b", re.IGNORECASE)),
    ("DES", re.compile(r"\b(?:3DES|TripleDES|DES)\b")),
    ("RC4", re.compile(r"\bRC4\b")),
    ("ChaCha20", re.compile(r"\bChaCha20\b", re.IGNORECASE)),
    ("HMAC", re.compile(r"\bHmac(?:SHA256|SHA512|SHA1|MD5)?\b|\bHMAC\b")),
    ("SHA256", re.compile(r"\bSHA-?256\b", re.IGNORECASE)),
    ("SHA512", re.compile(r"\bSHA-?512\b", re.IGNORECASE)),
    ("SHA1", re.compile(r"\bSHA-?1\b", re.IGNORECASE)),
    ("MD5", re.compile(r"\bMD5\b", re.IGNORECASE)),
    ("RSA", re.compile(r"\bRSA(?:-(?:OAEP|PSS))?\b|\bJSEncrypt\b")),
    ("ECDSA", re.compile(r"\bECDSA\b|\bECDH\b")),
    ("PBKDF2", re.compile(r"\bPBKDF2\b|\bHKDF\b")),
    ("SM2", re.compile(r"\bSM2\b|\bsm2\b")),
    ("SM3", re.compile(r"\bSM3\b|\bsm3\b")),
    ("SM4", re.compile(r"\bSM4\b|\bsm4\b")),
    ("PKCS7", re.compile(r"\bPkcs7\b|\bPKCS7\b")),
)

_CRYPTO_CONTEXT_RE = re.compile(
    r"\b(?:CryptoJS|crypto|subtle|AES|DES|TripleDES|RC4|HMAC|Hmac\w*|SHA-?\d+|MD5|RSA|SM2|SM3|SM4|"
    r"encrypt|decrypt|cipher|decipher|iv|key|secret|salt|nonce|signKey|appSecret|Utf8|Hex|Base64)\b",
    re.IGNORECASE,
)
_KEY_VAR_CONTEXT_RE = re.compile(
    r"(?:key|iv|secret|salt|nonce|hmac|aes|sm4|cipher|passphrase|token_?key)\s*[:=]\s*$",
    re.IGNORECASE,
)
_HEX_CANDIDATE_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64_CANDIDATE_RE = re.compile(r"^[A-Za-z0-9+/]+=*$")

_WASM_API_RE = re.compile(
    r"\b(?:WX)?WebAssembly\.(?:instantiateStreaming|instantiate|compileStreaming|compile|Module|Instance)\b"
)
_WASM_FILE_RE = re.compile(r"[A-Za-z0-9._:/-]+\.wasm(?:\?[^\s\"'`)]*)?", re.IGNORECASE)

_SUSPICIOUS_CALL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("eval", re.compile(r"(?:\b|\(\s*0\s*,\s*)eval\s*\(")),
    ("Function", re.compile(r"(?:\bnew\s+)?\bFunction\s*\(")),
    ("atob", re.compile(r"\batob\s*\(")),
    ("unescape", re.compile(r"\bunescape\s*\(")),
    ("String.fromCharCode", re.compile(r"\bString\.fromCharCode\s*\(")),
    ("document.write", re.compile(r"\bdocument\.write(?:ln)?\s*\(")),
    ("debugger", re.compile(r"\bdebugger\b")),
)


class JsBusinessSignals(BaseModel):
    endpoints: list[str] = Field(default_factory=list)
    headers: list[str] = Field(default_factory=list)
    crypto_hints: list[str] = Field(default_factory=list)
    key_iv_candidates: list[str] = Field(default_factory=list)
    wasm_references: list[str] = Field(default_factory=list)
    suspicious_calls: list[str] = Field(default_factory=list)
    exported_symbols: list[str] = Field(default_factory=list)
    function_outline: list[str] = Field(default_factory=list)


class JsDeobfResult(BaseModel):
    original_size: int
    output_size: int
    transforms_applied: list[str] = Field(default_factory=list)
    string_arrays_resolved: int = 0
    strings_inlined: int = 0
    signals: JsBusinessSignals = Field(default_factory=JsBusinessSignals)
    deobfuscated_code: str = ""
    derived_sample_sha256: str | None = None


@dataclass(slots=True)
class _Segment:
    kind: str  # "code" | "string" | "template" | "comment" | "regex"
    start: int
    end: int
    text: str


@dataclass(slots=True)
class _StringArrayDef:
    name: str
    values: list[str]
    def_span: tuple[int, int]
    is_function: bool


@dataclass(slots=True)
class _AccessorDef:
    name: str
    array_name: str
    offset: int  # effective index = arg + offset
    b64_alphabet: str | None
    param_index: int
    def_span: tuple[int, int] | None


def _dedup_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


# ---------------------------------------------------------------------------
# Lexical JS Scanner
# ---------------------------------------------------------------------------


def _can_start_regex(last_sig: str | None) -> bool:
    if last_sig is None:
        return True
    return last_sig not in {"STRING", "REGEX", "NUMBER", "IDENT", "]", ")", "++", "--"}


def _scan_template(code: str, start: int, depth: int = 0) -> int:
    """Scan a JS template literal starting at `start` (pointing to '`')."""
    n = len(code)
    i = start + 1
    if depth > _MAX_RECURSION_DEPTH:
        end = code.find("`", i)
        return n if end == -1 else end + 1

    while i < n:
        ch = code[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            return i + 1
        if ch == "$" and i + 1 < n and code[i + 1] == "{":
            i += 2
            brace_depth = 1
            while i < n and brace_depth > 0:
                c = code[i]
                if c in ("'", '"'):
                    i = _scan_quoted(code, i)
                elif c == "`":
                    i = _scan_template(code, i, depth + 1)
                elif c == "/" and i + 1 < n and code[i + 1] == "/":
                    nl = code.find("\n", i + 2)
                    i = n if nl == -1 else nl
                elif c == "/" and i + 1 < n and code[i + 1] == "*":
                    end_c = code.find("*/", i + 2)
                    i = n if end_c == -1 else end_c + 2
                elif c == "{":
                    brace_depth += 1
                    i += 1
                elif c == "}":
                    brace_depth -= 1
                    i += 1
                else:
                    i += 1
            continue
        i += 1
    return n


def _scan_quoted(code: str, start: int) -> int:
    quote = code[start]
    n = len(code)
    i = start + 1
    while i < n:
        ch = code[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        if ch in ("\n", "\r"):
            # Unterminated string literal: stop before newline
            return i
        i += 1
    return n


def _try_scan_regex(code: str, start: int) -> int | None:
    """Try to scan a JS regex literal starting at `/`. Returns end index or None."""
    n = len(code)
    i = start + 1
    if i >= n or code[i] in ("/", "*", "\n", "\r"):
        return None
    in_class = False
    while i < n:
        ch = code[i]
        if ch == "\\":
            if i + 1 >= n or code[i + 1] in ("\n", "\r"):
                return None
            i += 2
            continue
        if ch in ("\n", "\r"):
            return None
        if ch == "[":
            in_class = True
            i += 1
            continue
        if ch == "]":
            in_class = False
            i += 1
            continue
        if ch == "/" and not in_class:
            i += 1
            while i < n and code[i].isalpha():
                i += 1
            return i
        i += 1
    return None


def _scan_js_segments(code: str) -> list[_Segment]:
    """Lexically split JS into code, string, template, comment, and regex segments."""
    segments: list[_Segment] = []
    n = len(code)
    i = 0
    code_start = 0
    last_sig: str | None = None
    paren_is_header: list[bool] = []

    def flush_code(end: int) -> None:
        nonlocal code_start
        if end > code_start:
            segments.append(_Segment("code", code_start, end, code[code_start:end]))
        code_start = end

    while i < n:
        ch = code[i]

        if ch in ("'", '"'):
            flush_code(i)
            end = _scan_quoted(code, i)
            segments.append(_Segment("string", i, end, code[i:end]))
            last_sig = "STRING"
            i = end
            code_start = end
            continue

        if ch == "`":
            flush_code(i)
            end = _scan_template(code, i)
            segments.append(_Segment("template", i, end, code[i:end]))
            last_sig = "STRING"
            i = end
            code_start = end
            continue

        if ch == "/" and i + 1 < n and code[i + 1] == "/":
            flush_code(i)
            nl = code.find("\n", i + 2)
            end = n if nl == -1 else nl
            segments.append(_Segment("comment", i, end, code[i:end]))
            i = end
            code_start = end
            continue

        if ch == "/" and i + 1 < n and code[i + 1] == "*":
            flush_code(i)
            end_c = code.find("*/", i + 2)
            end = n if end_c == -1 else end_c + 2
            segments.append(_Segment("comment", i, end, code[i:end]))
            i = end
            code_start = end
            continue

        if ch == "/" and _can_start_regex(last_sig):
            regex_end = _try_scan_regex(code, i)
            if regex_end is not None:
                flush_code(i)
                segments.append(_Segment("regex", i, regex_end, code[i:regex_end]))
                last_sig = "REGEX"
                i = regex_end
                code_start = regex_end
                continue

        # Advance through code tokens to track last_sig accurately
        if ch.isspace():
            i += 1
            continue

        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] in ("_", "$")):
                j += 1
            word = code[i:j]
            if word in _REGEX_PREFIX_KEYWORDS or word in _PAREN_HEADER_KEYWORDS:
                last_sig = word
            else:
                last_sig = "IDENT"
            i = j
            continue

        if ch.isdigit():
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] in (".", "_")):
                j += 1
            last_sig = "NUMBER"
            i = j
            continue

        if ch == "(":
            paren_is_header.append(last_sig in _PAREN_HEADER_KEYWORDS)
            last_sig = "("
            i += 1
            continue

        if ch == ")":
            was_header = paren_is_header.pop() if paren_is_header else False
            last_sig = "HEADER_PAREN_CLOSE" if was_header else ")"
            i += 1
            continue

        if ch in ("+", "-") and i + 1 < n and code[i + 1] == ch:
            last_sig = ch + ch
            i += 2
            continue

        if ch == "=" and i + 1 < n and code[i + 1] == ">":
            last_sig = "=>"
            i += 2
            continue

        last_sig = ch
        i += 1

    flush_code(n)
    return segments


# ---------------------------------------------------------------------------
# String literal decoding / encoding
# ---------------------------------------------------------------------------


def _decode_js_string_value(literal: str) -> str:
    """Decode a single/double-quoted JS string literal into its Python str value."""
    if len(literal) < 2 or literal[0] not in ("'", '"') or literal[-1] != literal[0]:
        return literal
    inner = literal[1:-1]
    out: list[str] = []
    i = 0
    n = len(inner)
    simple_map = {
        "n": "\n",
        "r": "\r",
        "t": "\t",
        "b": "\b",
        "f": "\f",
        "v": "\v",
        "'": "'",
        '"': '"',
        "\\": "\\",
    }

    while i < n:
        ch = inner[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue

        nxt = inner[i + 1]
        if nxt in simple_map:
            out.append(simple_map[nxt])
            i += 2
            continue
        if nxt == "\r":
            i += 3 if (i + 2 < n and inner[i + 2] == "\n") else 2
            continue
        if nxt == "\n":
            i += 2
            continue
        if nxt == "0" and (i + 2 >= n or not inner[i + 2].isdigit()):
            out.append("\x00")
            i += 2
            continue
        if nxt == "x" and i + 3 < n:
            hex2 = inner[i + 2 : i + 4]
            if all(c in "0123456789abcdefABCDEF" for c in hex2):
                out.append(chr(int(hex2, 16)))
                i += 4
                continue
        if nxt == "u":
            if i + 2 < n and inner[i + 2] == "{":
                close = inner.find("}", i + 3)
                if close != -1 and close > i + 3:
                    hex_cp = inner[i + 3 : close]
                    if len(hex_cp) <= 8 and all(c in "0123456789abcdefABCDEF" for c in hex_cp):
                        cp = int(hex_cp, 16)
                        if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                            out.append(chr(cp))
                            i = close + 1
                            continue
            elif i + 5 < n:
                hex4 = inner[i + 2 : i + 6]
                if all(c in "0123456789abcdefABCDEF" for c in hex4):
                    cp = int(hex4, 16)
                    # Handle UTF-16 surrogate pair
                    if (
                        0xD800 <= cp <= 0xDBFF
                        and i + 11 < n
                        and inner[i + 6 : i + 8] == "\\u"
                    ):
                        low_hex = inner[i + 8 : i + 12]
                        if all(c in "0123456789abcdefABCDEF" for c in low_hex):
                            low = int(low_hex, 16)
                            if 0xDC00 <= low <= 0xDFFF:
                                combined = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                                out.append(chr(combined))
                                i += 12
                                continue
                    if not (0xD800 <= cp <= 0xDFFF):
                        out.append(chr(cp))
                        i += 6
                        continue
        # Fallback: JS drops unknown escape backslash
        out.append(nxt)
        i += 2

    return "".join(out)


def _encode_js_string_value(value: str, quote: str = '"') -> str:
    """Encode a Python str into a valid JS string literal using `quote`."""
    out: list[str] = [quote]
    for ch in value:
        cp = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == quote:
            out.append("\\" + quote)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif cp == 0x2028:
            out.append("\\u2028")
        elif cp == 0x2029:
            out.append("\\u2029")
        elif cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F:
            out.append(f"\\x{cp:02x}")
        elif 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append(quote)
    return "".join(out)


def _decode_escapes_in_literal(literal: str) -> tuple[str, bool]:
    """Pass 1 helper: decode \\xNN, \\uNNNN, \\u{NNNN} inside one JS string literal."""
    if len(literal) < 2 or literal[0] not in ("'", '"') or literal[-1] != literal[0]:
        return literal, False
    if "\\x" not in literal and "\\u" not in literal:
        return literal, False

    quote = literal[0]
    inner = literal[1:-1]
    out: list[str] = [quote]
    changed = False
    i = 0
    n = len(inner)

    def emit_cp(cp: int) -> None:
        if cp == ord(quote):
            out.append("\\" + quote)
        elif cp == ord("\\"):
            out.append("\\\\")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x08:
            out.append("\\b")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp < 0x20 or cp == 0x7F or 0x80 <= cp <= 0x9F:
            out.append(f"\\x{cp:02x}")
        elif cp in (0x2028, 0x2029) or 0xD800 <= cp <= 0xDFFF:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(chr(cp))

    while i < n:
        ch = inner[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue

        nxt = inner[i + 1]
        if nxt == "x" and i + 3 < n:
            hex2 = inner[i + 2 : i + 4]
            if all(c in "0123456789abcdefABCDEF" for c in hex2):
                cp = int(hex2, 16)
                before_len = len(out)
                emit_cp(cp)
                if "".join(out[before_len:]) != inner[i : i + 4]:
                    changed = True
                i += 4
                continue
        if nxt == "u":
            if i + 2 < n and inner[i + 2] == "{":
                close = inner.find("}", i + 3)
                if close != -1 and close > i + 3:
                    hex_cp = inner[i + 3 : close]
                    if len(hex_cp) <= 8 and all(c in "0123456789abcdefABCDEF" for c in hex_cp):
                        cp = int(hex_cp, 16)
                        if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                            before_len = len(out)
                            emit_cp(cp)
                            if "".join(out[before_len:]) != inner[i : close + 1]:
                                changed = True
                            i = close + 1
                            continue
            elif i + 5 < n:
                hex4 = inner[i + 2 : i + 6]
                if all(c in "0123456789abcdefABCDEF" for c in hex4):
                    cp = int(hex4, 16)
                    if (
                        0xD800 <= cp <= 0xDBFF
                        and i + 11 < n
                        and inner[i + 6 : i + 8] == "\\u"
                    ):
                        low_hex = inner[i + 8 : i + 12]
                        if all(c in "0123456789abcdefABCDEF" for c in low_hex):
                            low = int(low_hex, 16)
                            if 0xDC00 <= low <= 0xDFFF:
                                combined = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00)
                                emit_cp(combined)
                                changed = True
                                i += 12
                                continue
                    if not (0xD800 <= cp <= 0xDFFF):
                        before_len = len(out)
                        emit_cp(cp)
                        if "".join(out[before_len:]) != inner[i : i + 6]:
                            changed = True
                        i += 6
                        continue

        out.append(inner[i : i + 2])
        i += 2

    out.append(quote)
    return "".join(out), changed


def _pass_decode_string_escapes(code: str) -> tuple[str, bool]:
    segments = _scan_js_segments(code)
    out: list[str] = []
    any_changed = False
    for seg in segments:
        if seg.kind == "string":
            decoded, changed = _decode_escapes_in_literal(seg.text)
            out.append(decoded)
            if changed:
                any_changed = True
        else:
            out.append(seg.text)
    return "".join(out), any_changed


# ---------------------------------------------------------------------------
# Pass 2: Hex/Octal normalization & safe pure-Python arithmetic folding
# ---------------------------------------------------------------------------


_ARITH_TOK_RE = re.compile(r"\s*(?:(\d+(?:\.\d+)?)|([+\-*/()])|(\S))")


def _safe_eval_int_expr(expr: str) -> int | None:
    """Safely evaluate a pure integer arithmetic expression (+, -, *, parens). Zero eval()."""
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = _ARITH_TOK_RE.match(expr, pos)
        if not m:
            break
        pos = m.end()
        if m.group(1) is not None:
            if "." in m.group(1):
                return None
            tokens.append(("NUM", m.group(1)))
        elif m.group(2) is not None:
            if m.group(2) == "/":
                return None
            tokens.append(("OP", m.group(2)))
        elif m.group(3) is not None:
            return None
        if len(tokens) > _MAX_EXPR_TOKENS:
            return None

    if not tokens:
        return None
    # Require at least one operator so a plain number isn't "folded" unnecessarily
    has_op = any(kind == "OP" and val in ("+", "-", "*") for kind, val in tokens)
    if not has_op:
        return None

    idx = 0

    def parse_expr(depth: int) -> int | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH:
            return None
        val = parse_term(depth + 1)
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx][0] == "OP" and tokens[idx][1] in ("+", "-"):
            op = tokens[idx][1]
            idx += 1
            rhs = parse_term(depth + 1)
            if rhs is None:
                return None
            val = val + rhs if op == "+" else val - rhs
            if abs(val) > _MAX_SAFE_INT:
                return None
        return val

    def parse_term(depth: int) -> int | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH:
            return None
        val = parse_unary(depth + 1)
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx][0] == "OP" and tokens[idx][1] == "*":
            idx += 1
            rhs = parse_unary(depth + 1)
            if rhs is None:
                return None
            val = val * rhs
            if abs(val) > _MAX_SAFE_INT:
                return None
        return val

    def parse_unary(depth: int) -> int | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH or idx >= len(tokens):
            return None
        if tokens[idx][0] == "OP" and tokens[idx][1] in ("+", "-"):
            op = tokens[idx][1]
            idx += 1
            val = parse_unary(depth + 1)
            if val is None:
                return None
            return val if op == "+" else -val
        return parse_primary(depth + 1)

    def parse_primary(depth: int) -> int | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH or idx >= len(tokens):
            return None
        kind, val = tokens[idx]
        if kind == "NUM":
            idx += 1
            num = int(val)
            return num if abs(num) <= _MAX_SAFE_INT else None
        if kind == "OP" and val == "(":
            idx += 1
            inner = parse_expr(depth + 1)
            if inner is None or idx >= len(tokens) or tokens[idx] != ("OP", ")"):
                return None
            idx += 1
            return inner
        return None

    result = parse_expr(0)
    if result is None or idx != len(tokens):
        return None
    return result


def _safe_eval_float_expr(expr: str) -> float | None:
    """Safely evaluate a pure arithmetic expression (+, -, *, /, parens, NaN) for rotation checks."""
    tok_re = re.compile(r"\s*(?:(NaN)|(\d+(?:\.\d+)?)|([+\-*/()])|(\S))")
    tokens: list[tuple[str, str]] = []
    pos = 0
    n = len(expr)
    while pos < n:
        m = tok_re.match(expr, pos)
        if not m:
            break
        pos = m.end()
        if m.group(1) is not None:
            tokens.append(("NAN", "NaN"))
        elif m.group(2) is not None:
            tokens.append(("NUM", m.group(2)))
        elif m.group(3) is not None:
            tokens.append(("OP", m.group(3)))
        elif m.group(4) is not None:
            return None
        if len(tokens) > _MAX_EXPR_TOKENS:
            return None

    if not tokens:
        return None

    idx = 0

    def parse_expr(depth: int) -> float | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH:
            return None
        val = parse_term(depth + 1)
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx][0] == "OP" and tokens[idx][1] in ("+", "-"):
            op = tokens[idx][1]
            idx += 1
            rhs = parse_term(depth + 1)
            if rhs is None:
                return None
            val = val + rhs if op == "+" else val - rhs
        return val

    def parse_term(depth: int) -> float | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH:
            return None
        val = parse_unary(depth + 1)
        if val is None:
            return None
        while idx < len(tokens) and tokens[idx][0] == "OP" and tokens[idx][1] in ("*", "/"):
            op = tokens[idx][1]
            idx += 1
            rhs = parse_unary(depth + 1)
            if rhs is None:
                return None
            if op == "*":
                val *= rhs
            elif rhs == 0.0:
                val = math.nan
            else:
                val /= rhs
        return val

    def parse_unary(depth: int) -> float | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH or idx >= len(tokens):
            return None
        if tokens[idx][0] == "OP" and tokens[idx][1] in ("+", "-"):
            op = tokens[idx][1]
            idx += 1
            val = parse_unary(depth + 1)
            if val is None:
                return None
            return val if op == "+" else -val
        return parse_primary(depth + 1)

    def parse_primary(depth: int) -> float | None:
        nonlocal idx
        if depth > _MAX_RECURSION_DEPTH or idx >= len(tokens):
            return None
        kind, val = tokens[idx]
        if kind == "NAN":
            idx += 1
            return math.nan
        if kind == "NUM":
            idx += 1
            return float(val)
        if kind == "OP" and val == "(":
            idx += 1
            inner = parse_expr(depth + 1)
            if inner is None or idx >= len(tokens) or tokens[idx] != ("OP", ")"):
                return None
            idx += 1
            return inner
        return None

    result = parse_expr(0)
    if result is None or idx != len(tokens):
        return None
    return result


def _fold_bracket_and_arg_ints(code_chunk: str) -> tuple[str, bool]:
    """Fold pure integer arithmetic inside `[...]` and `(...)` arguments within a code segment."""
    changed = False

    def fold_bracket(m: re.Match[str]) -> str:
        nonlocal changed
        inner = m.group(1)
        if not any(op in inner for op in ("+", "-", "*")):
            return m.group(0)
        # Skip single negative integer like [-1]
        stripped = inner.strip()
        if re.fullmatch(r"[+-]?\d+", stripped):
            return m.group(0)
        val = _safe_eval_int_expr(stripped)
        if val is not None:
            changed = True
            return f"[{val}]"
        return m.group(0)

    def fold_paren(m: re.Match[str]) -> str:
        nonlocal changed
        inner = m.group(1)
        if not any(op in inner for op in ("+", "-", "*")):
            return m.group(0)
        parts = inner.split(",")
        new_parts: list[str] = []
        part_changed = False
        for part in parts:
            stripped = part.strip()
            if stripped and not re.fullmatch(r"[+-]?\d+", stripped):
                val = _safe_eval_int_expr(stripped)
                if val is not None:
                    lead = part[: len(part) - len(part.lstrip())]
                    trail = part[len(part.rstrip()) :]
                    new_parts.append(f"{lead}{val}{trail}")
                    part_changed = True
                    continue
            new_parts.append(part)
        if part_changed:
            changed = True
            return "(" + ",".join(new_parts) + ")"
        return m.group(0)

    # Fold innermost bracketed/parenthesized expressions (no nested brackets/parens inside match)
    out = re.sub(r"\[([^\[\]()]+)\]", fold_bracket, code_chunk)
    out = re.sub(r"\(([^()\[\]]+)\)", fold_paren, out)
    return out, changed


def _pass_normalize_numbers(code: str) -> tuple[str, bool]:
    segments = _scan_js_segments(code)
    out: list[str] = []
    any_changed = False

    for seg in segments:
        if seg.kind != "code":
            out.append(seg.text)
            continue

        txt = seg.text
        orig = txt
        txt = _HEX_NUM_RE.sub(lambda m: str(int(m.group(1), 16)), txt)
        txt = _OCT_NUM_RE.sub(lambda m: str(int(m.group(1), 8)), txt)
        txt = _BIN_NUM_RE.sub(lambda m: str(int(m.group(1), 2)), txt)
        txt = _LEGACY_OCT_RE.sub(lambda m: str(int(m.group(1), 8)), txt)
        txt, folded = _fold_bracket_and_arg_ints(txt)
        if txt != orig or folded:
            any_changed = True
        out.append(txt)

    return "".join(out), any_changed


# ---------------------------------------------------------------------------
# Pass 3: String Array & Lookup Table Resolution (obfuscator.io safe static)
# ---------------------------------------------------------------------------


def _decode_custom_base64(encoded: str, alphabet: str) -> str | None:
    """Decode a base64 string using a custom 64/65-character alphabet (obfuscator.io style)."""
    if len(alphabet) < 64:
        return None
    pad_char = alphabet[64] if len(alphabet) >= 65 else "="
    lookup = {ch: idx for idx, ch in enumerate(alphabet[:64])}
    cleaned = encoded.rstrip(pad_char)
    buf = 0
    bits = 0
    raw = bytearray()
    for ch in cleaned:
        val = lookup.get(ch)
        if val is None:
            if ch.isspace():
                continue
            return None
        buf = (buf << 6) | val
        bits += 6
        if bits >= 8:
            bits -= 8
            raw.append((buf >> bits) & 0xFF)
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _js_parse_int(value: str) -> float:
    m = _PARSEINT_LEAD_RE.match(value)
    if not m:
        return math.nan
    return float(int(m.group(1), 10))


def _find_matching_delimiter(
    segments: list[_Segment],
    open_pos: int,
    open_ch: str,
    close_ch: str,
) -> int | None:
    """Find matching closing delimiter offset in the source, respecting lexical segments."""
    depth = 0
    for seg in segments:
        if seg.end <= open_pos:
            continue
        if seg.kind != "code":
            continue
        start_idx = max(0, open_pos - seg.start)
        txt = seg.text
        for k in range(start_idx, len(txt)):
            c = txt[k]
            if c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return seg.start + k
    return None


def _parse_string_array_at(
    code: str,
    segments: list[_Segment],
    bracket_pos: int,
) -> tuple[list[str], int] | None:
    """Parse `[ 's1', 's2', ... ]` starting at `bracket_pos` using lexical segments."""
    close_pos = _find_matching_delimiter(segments, bracket_pos, "[", "]")
    if close_pos is None:
        return None

    values: list[str] = []
    expect_value = True
    for seg in segments:
        if seg.end <= bracket_pos + 1:
            continue
        if seg.start >= close_pos:
            break
        if seg.kind == "comment":
            continue
        if seg.kind == "string":
            if not expect_value:
                return None
            values.append(_decode_js_string_value(seg.text))
            expect_value = False
            continue
        if seg.kind == "code":
            s_off = max(0, (bracket_pos + 1) - seg.start)
            e_off = min(len(seg.text), close_pos - seg.start)
            chunk = seg.text[s_off:e_off]
            for ch in chunk:
                if ch.isspace():
                    continue
                if ch == ",":
                    if expect_value:
                        return None
                    expect_value = True
                else:
                    return None
            continue
        return None

    if not values:
        return None
    return values, close_pos


def _extract_code_only(code: str, segments: list[_Segment], start: int, end: int) -> str:
    """Return code text in [start, end) with strings/comments/regexes masked by spaces."""
    parts: list[str] = []
    for seg in segments:
        if seg.end <= start:
            continue
        if seg.start >= end:
            break
        s = max(start, seg.start)
        e = min(end, seg.end)
        if seg.kind == "code":
            parts.append(code[s:e])
        else:
            parts.append(" " * (e - s))
    return "".join(parts)


def _discover_string_arrays(
    code: str,
    segments: list[_Segment],
) -> dict[str, _StringArrayDef]:
    """Detect top-level string arrays and obfuscator.io self-redefining array functions."""
    arrays: dict[str, _StringArrayDef] = {}
    masked = _extract_code_only(code, segments, 0, len(code))

    # 1. Self-redefining / getter array functions: function _0x1234() { ... }
    fn_re = re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(\s*\)\s*\{")
    for m in fn_re.finditer(masked):
        fn_name = m.group(1)
        brace_pos = m.end() - 1
        close_brace = _find_matching_delimiter(segments, brace_pos, "{", "}")
        if close_brace is None:
            continue
        body_masked = masked[brace_pos + 1 : close_brace]
        # Look for local string array literal inside body
        local_arr_m = re.search(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[",
            body_masked,
        )
        direct_ret_m = re.search(r"\breturn\s*\[", body_masked)
        parsed: tuple[list[str], int] | None = None
        if local_arr_m:
            local_name = local_arr_m.group(1)
            bracket_pos = brace_pos + 1 + local_arr_m.end() - 1
            if re.search(rf"\breturn\s+{re.escape(local_name)}\b", body_masked):
                parsed = _parse_string_array_at(code, segments, bracket_pos)
        elif direct_ret_m:
            bracket_pos = brace_pos + 1 + direct_ret_m.end() - 1
            parsed = _parse_string_array_at(code, segments, bracket_pos)

        if parsed is not None:
            values, _ = parsed
            arrays[fn_name] = _StringArrayDef(
                name=fn_name,
                values=list(values),
                def_span=(m.start(), close_brace + 1),
                is_function=True,
            )

    # 2. Direct variable string arrays: const/let/var _0x1234 = ['...', '...'];
    var_arr_re = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[")
    for m in var_arr_re.finditer(masked):
        arr_name = m.group(1)
        # Skip local arrays already owned by a getter function
        if any(a.def_span[0] <= m.start() < a.def_span[1] for a in arrays.values()):
            continue
        bracket_pos = m.end() - 1
        parsed = _parse_string_array_at(code, segments, bracket_pos)
        if parsed is None:
            continue
        values, close_bracket = parsed
        end_pos = close_bracket + 1
        if end_pos < len(code) and code[end_pos] == ";":
            end_pos += 1
        arrays[arr_name] = _StringArrayDef(
            name=arr_name,
            values=list(values),
            def_span=(m.start(), end_pos),
            is_function=False,
        )

    return arrays


def _detect_b64_alphabet(code: str, segments: list[_Segment], start: int, end: int) -> str | None:
    """Detect a custom base64 alphabet string or `atob(` inside an accessor function."""
    for seg in segments:
        if seg.end <= start:
            continue
        if seg.start >= end:
            break
        if seg.kind == "string":
            val = _decode_js_string_value(seg.text)
            if (
                len(val) in (64, 65)
                and len(set(val[:64])) == 64
                and all(c.isalnum() or c in "+/=-_" for c in val)
            ):
                return val
    body_code = _extract_code_only(code, segments, start, end)
    if re.search(r"\batob\s*\(", body_code):
        return _STD_B64_ALPHABET
    return None


def _extract_param_offset(body_masked: str, param_name: str, array_ref: str) -> int:
    """Extract offset adjustment applied to `param_name` (e.g. `a = a - 256` -> -256)."""
    esc_p = re.escape(param_name)
    esc_a = re.escape(array_ref)

    # Pattern: a = a - 256  /  a = a + 10
    m = re.search(rf"\b{esc_p}\s*=\s*{esc_p}\s*([+-])\s*([+-]?\d+)\b", body_masked)
    if m:
        num = int(m.group(2))
        return -num if m.group(1) == "-" else num

    # Pattern: a -= 256  /  a += 10
    m = re.search(rf"\b{esc_p}\s*([+-])=\s*([+-]?\d+)\b", body_masked)
    if m:
        num = int(m.group(2))
        return -num if m.group(1) == "-" else num

    # Pattern: arr[a - 256] / arr[a + 10]
    m = re.search(rf"\b{esc_a}\s*\[\s*{esc_p}\s*([+-])\s*([+-]?\d+)\s*\]", body_masked)
    if m:
        num = int(m.group(2))
        return -num if m.group(1) == "-" else num

    return 0


def _discover_accessors(
    code: str,
    segments: list[_Segment],
    arrays: dict[str, _StringArrayDef],
) -> dict[str, _AccessorDef]:
    """Detect obfuscator.io accessor functions, variable aliases, and forwarding wrappers."""
    accessors: dict[str, _AccessorDef] = {}
    if not arrays:
        return accessors

    masked = _extract_code_only(code, segments, 0, len(code))

    # Match both `function foo(a, b) {` and `const foo = function(a, b) {`
    fn_patterns = [
        re.compile(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{"),
        re.compile(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*function\s*\(([^)]*)\)\s*\{"
        ),
    ]

    for pat in fn_patterns:
        for m in pat.finditer(masked):
            fn_name = m.group(1)
            if fn_name in arrays:
                continue
            params = [p.strip() for p in m.group(2).split(",") if p.strip()]
            if not params:
                continue
            brace_pos = m.end() - 1
            close_brace = _find_matching_delimiter(segments, brace_pos, "{", "}")
            if close_brace is None:
                continue
            body_masked = masked[brace_pos + 1 : close_brace]

            matched_array: str | None = None
            local_arr_ref: str | None = None

            for arr_name, arr_def in arrays.items():
                esc = re.escape(arr_name)
                if arr_def.is_function:
                    # Check `const c = _0x1234();` or `_0x1234()[idx]`
                    loc_m = re.search(
                        rf"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*{esc}\s*\(\s*\)",
                        body_masked,
                    )
                    if loc_m:
                        matched_array = arr_name
                        local_arr_ref = loc_m.group(1)
                        break
                    if re.search(rf"\b{esc}\s*\(\s*\)\s*\[", body_masked):
                        matched_array = arr_name
                        local_arr_ref = arr_name
                        break
                else:
                    if re.search(rf"\b{esc}\s*\[", body_masked):
                        matched_array = arr_name
                        local_arr_ref = arr_name
                        break

            if matched_array is None or local_arr_ref is None:
                continue

            # Check for self-redefining inner function: fn_name = function(d, e) { ... }
            idx_param = params[0]
            offset_body = body_masked
            inner_m = re.search(
                rf"\b{re.escape(fn_name)}\s*=\s*function\s*\(([^)]*)\)\s*\{{",
                body_masked,
            )
            if inner_m:
                inner_params = [p.strip() for p in inner_m.group(1).split(",") if p.strip()]
                if inner_params:
                    idx_param = inner_params[0]
                    offset_body = body_masked[inner_m.end() :]

            # Require the array lookup to actually index using `idx_param` (not a constant index)
            esc_arr = re.escape(local_arr_ref)
            esc_param = re.escape(idx_param)
            uses_param_index = bool(
                re.search(
                    rf"\b{esc_arr}(?:\s*\(\s*\))?\s*\[\s*{esc_param}(?:\s*[+-]\s*[+-]?\d+)?\s*\]",
                    offset_body,
                )
            )
            if not uses_param_index:
                continue

            offset = _extract_param_offset(offset_body, idx_param, local_arr_ref)
            b64_alpha = _detect_b64_alphabet(code, segments, brace_pos, close_brace)
            accessors[fn_name] = _AccessorDef(
                name=fn_name,
                array_name=matched_array,
                offset=offset,
                b64_alphabet=b64_alpha,
                param_index=0,
                def_span=(m.start(), close_brace + 1),
            )

    # Discover aliases and simple forwarding wrappers iteratively (up to 3 hops)
    alias_re = re.compile(
        r"(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*(?=[;,)\n])"
    )
    fwd_re = re.compile(
        r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*\{\s*return\s+"
        r"([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*;?\s*\}"
    )

    for _ in range(3):
        added = False
        for m in alias_re.finditer(masked):
            alias_name, target_name = m.group(1), m.group(2)
            if target_name in accessors and alias_name not in accessors and alias_name not in arrays:
                base = accessors[target_name]
                accessors[alias_name] = _AccessorDef(
                    name=alias_name,
                    array_name=base.array_name,
                    offset=base.offset,
                    b64_alphabet=base.b64_alphabet,
                    param_index=base.param_index,
                    def_span=None,
                )
                added = True

        for m in fwd_re.finditer(masked):
            wrap_name = m.group(1)
            target_name = m.group(3)
            if target_name not in accessors or wrap_name in accessors or wrap_name in arrays:
                continue
            w_params = [p.strip() for p in m.group(2).split(",") if p.strip()]
            call_args = [a.strip() for a in m.group(4).split(",") if a.strip()]
            base = accessors[target_name]
            if base.param_index >= len(call_args):
                continue
            arg_expr = call_args[base.param_index]
            arg_m = re.fullmatch(
                r"([A-Za-z_$][\w$]*)(?:\s*([+-])\s*([+-]?\d+))?",
                arg_expr,
            )
            if not arg_m or arg_m.group(1) not in w_params:
                continue
            p_idx = w_params.index(arg_m.group(1))
            delta = 0
            if arg_m.group(2) and arg_m.group(3):
                val = int(arg_m.group(3))
                delta = -val if arg_m.group(2) == "-" else val
            accessors[wrap_name] = _AccessorDef(
                name=wrap_name,
                array_name=base.array_name,
                offset=base.offset + delta,
                b64_alphabet=base.b64_alphabet,
                param_index=p_idx,
                def_span=(m.start(), m.end()),
            )
            added = True

        if not added:
            break

    return accessors


def _resolve_accessor_value(
    arr_values: list[str],
    accessor: _AccessorDef,
    raw_idx: int,
    rotation: int = 0,
) -> str | None:
    if not arr_values:
        return None
    idx = raw_idx + accessor.offset
    if idx < 0 or idx >= len(arr_values):
        return None
    actual_idx = (idx + rotation) % len(arr_values)
    val = arr_values[actual_idx]
    if accessor.b64_alphabet is not None:
        decoded = _decode_custom_base64(val, accessor.b64_alphabet)
        if decoded is None:
            return None
        return decoded
    return val


def _apply_rotations(
    code: str,
    segments: list[_Segment],
    arrays: dict[str, _StringArrayDef],
    accessors: dict[str, _AccessorDef],
) -> tuple[list[tuple[int, int]], bool]:
    """Detect and statically apply safe bounded array rotation loops.

    Returns `(rotation_spans, any_rotated)`.
    """
    rotation_spans: list[tuple[int, int]] = []
    any_rotated = False
    if not arrays:
        return rotation_spans, False

    masked = _extract_code_only(code, segments, 0, len(code))

    # Pattern 1: IIFE rotation `(function(p_arr, p_target) { ... }(arrName, targetNum))`
    # or `(function(p_arr, p_target) { ... })(arrName, targetNum)`
    # or `!function(p_arr, p_target) { ... }(arrName, targetNum)`
    iife_re = re.compile(
        r"(?:\(\s*|!\s*|\+\s*)?function\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*([A-Za-z_$][\w$]*)\s*\)\s*\{"
    )
    for m in iife_re.finditer(masked):
        p_target = m.group(2)
        brace_pos = m.end() - 1
        close_brace = _find_matching_delimiter(segments, brace_pos, "{", "}")
        if close_brace is None:
            continue

        tail = masked[close_brace + 1 : min(len(masked), close_brace + 160)]
        call_m = re.match(
            r"\s*\)?\s*\(\s*([A-Za-z_$][\w$]*)\s*,\s*([+-]?\d+)\s*\)\s*\)?\s*;?",
            tail,
        )
        if not call_m:
            continue

        arr_name = call_m.group(1)
        if arr_name not in arrays:
            continue
        target_num = int(call_m.group(2))
        arr_def = arrays[arr_name]
        if not arr_def.values:
            continue

        iife_end = close_brace + 1 + call_m.end()
        body_code = code[brace_pos + 1 : close_brace]
        body_masked = masked[brace_pos + 1 : close_brace]

        has_push_shift = bool(
            re.search(r"""(?:\.\s*push|\[\s*['"]push['"]\s*\])\s*\([^)]*(?:\.\s*shift|\[\s*['"]shift['"]\s*\])""", body_code)
        )
        if not has_push_shift:
            continue

        # Sub-case 1A: obfuscator.io parseInt checksum stop expression
        if "parseInt" in body_masked and re.search(rf"===?\s*{re.escape(p_target)}\b|\b{re.escape(p_target)}\s*===?", body_masked):
            # Find expression assigned to comparison variable
            cmp_m = re.search(
                rf"\bif\s*\(\s*([A-Za-z_$][\w$]*)\s*===?\s*{re.escape(p_target)}\s*\)",
                body_masked,
            )
            checksum_expr: str | None = None
            if cmp_m:
                cmp_var = cmp_m.group(1)
                assign_m = re.search(
                    rf"\b(?:const|let|var)\s+{re.escape(cmp_var)}\s*=\s*([^;]+);",
                    body_masked,
                )
                if assign_m:
                    checksum_expr = assign_m.group(1).strip()

            if checksum_expr:
                # Build local accessor map inside this IIFE
                local_accessors = dict(accessors)
                for loc_m in re.finditer(
                    r"(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\b",
                    body_masked,
                ):
                    if loc_m.group(2) in local_accessors:
                        local_accessors[loc_m.group(1)] = local_accessors[loc_m.group(2)]

                pi_call_re = re.compile(
                    r"\bparseInt\s*\(\s*([A-Za-z_$][\w$]*)\s*\(\s*([+-]?\d+)(?:\s*,\s*[^)]+)?\)\s*\)"
                )
                calls = list(pi_call_re.finditer(checksum_expr))
                if calls and all(c.group(1) in local_accessors for c in calls):
                    n_vals = len(arr_def.values)
                    max_steps = min(n_vals, _MAX_ROTATION_STEPS)
                    found_rot: int | None = None
                    for r in range(max_steps):
                        def _sub_pi(
                            cm: re.Match[str],
                            rot: int = r,
                            acc_map: dict[str, _AccessorDef] = local_accessors,
                            values: list[str] = arr_def.values,
                        ) -> str:
                            acc = acc_map[cm.group(1)]
                            s = _resolve_accessor_value(values, acc, int(cm.group(2)), rot)
                            if s is None:
                                return "NaN"
                            parsed_v = _js_parse_int(s)
                            if math.isnan(parsed_v):
                                return "NaN"
                            return str(int(parsed_v)) if parsed_v.is_integer() else str(parsed_v)

                        eval_str = pi_call_re.sub(_sub_pi, checksum_expr)
                        val = _safe_eval_float_expr(eval_str)
                        if val is not None and math.isfinite(val) and abs(val - target_num) < 1e-9:
                            found_rot = r
                            break

                    if found_rot is not None:
                        if found_rot > 0:
                            arr_def.values = arr_def.values[found_rot:] + arr_def.values[:found_rot]
                            any_rotated = True
                        rotation_spans.append((m.start(), iife_end))
                        continue

        # Sub-case 1B: Fixed-count rotation loop `while (--n)` / `while (n--)`
        rot_count: int | None = None
        if re.search(r"\bwhile\s*\(\s*--\s*[A-Za-z_$][\w$]*\s*\)", body_masked):
            if re.search(rf"\+\+\s*{re.escape(p_target)}\b", body_masked):
                rot_count = max(0, target_num)
            else:
                rot_count = max(0, target_num - 1)
        elif re.search(r"\bwhile\s*\(\s*[A-Za-z_$][\w$]*\s*--\s*\)", body_masked):
            rot_count = max(0, target_num)
        else:
            for_m = re.search(
                r"\bfor\s*\([^;]*;\s*[A-Za-z_$][\w$]*\s*<\s*([A-Za-z_$][\w$]*|\d+)\s*;",
                body_masked,
            )
            if for_m:
                bound = for_m.group(1)
                rot_count = target_num if bound == p_target else (int(bound) if bound.isdigit() else None)

        if rot_count is not None and rot_count >= 0:
            shift = rot_count % len(arr_def.values)
            if shift > 0:
                arr_def.values = arr_def.values[shift:] + arr_def.values[:shift]
                any_rotated = True
            rotation_spans.append((m.start(), iife_end))

    # Pattern 2: Standalone `for (let i = 0; i < N; i++) { arr.push(arr.shift()); }`
    for arr_name, arr_def in arrays.items():
        if not arr_def.values:
            continue
        esc = re.escape(arr_name)
        standalone_for = re.compile(
            rf"\bfor\s*\(\s*(?:let|var|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*0\s*;\s*\1\s*<\s*(\d+)\s*;\s*(?:\+\+\1|\1\+\+)\s*\)\s*\{{[^}}]*\b{esc}\s*(?:\.\s*push|\[\s*['\"]push['\"]\s*\])\s*\(\s*{esc}\s*(?:\.\s*shift|\[\s*['\"]shift['\"]\s*\])\s*\(\s*\)\s*\)\s*;?\s*\}}"
        )
        for sm in standalone_for.finditer(code):
            if any(s <= sm.start() < e for s, e in rotation_spans):
                continue
            rot_count = int(sm.group(2))
            shift = rot_count % len(arr_def.values)
            if shift > 0:
                arr_def.values = arr_def.values[shift:] + arr_def.values[:shift]
                any_rotated = True
            rotation_spans.append((sm.start(), sm.end()))

    return rotation_spans, any_rotated


def _is_in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    return any(s <= pos < e for s, e in spans)


def _is_array_mutated_outside(
    code: str,
    segments: list[_Segment],
    arr_name: str,
    excluded_spans: list[tuple[int, int]],
) -> bool:
    """Return True if `arr_name` is mutated outside definition/rotation spans."""
    masked = _extract_code_only(code, segments, 0, len(code))
    esc = re.escape(arr_name)
    mut_re = re.compile(
        rf"\b{esc}\s*(?:\[[^\]]+\]\s*(?:=(?!=)|[+-]=|\+\+|--)|\.\s*(?:push|pop|shift|unshift|splice|reverse|sort)\s*\()"
    )
    return any(not _is_in_spans(m.start(), excluded_spans) for m in mut_re.finditer(masked))


def _pass_resolve_string_arrays(
    code: str,
) -> tuple[str, int, int, list[str]]:
    """Pass 3: Resolve string arrays, accessors, rotations, and inline string literals."""
    segments = _scan_js_segments(code)
    arrays = _discover_string_arrays(code, segments)
    if not arrays:
        return code, 0, 0, []

    accessors = _discover_accessors(code, segments, arrays)
    rotation_spans, any_rotated = _apply_rotations(code, segments, arrays, accessors)

    excluded_spans: list[tuple[int, int]] = []
    for arr_def in arrays.values():
        excluded_spans.append(arr_def.def_span)
    for acc_def in accessors.values():
        if acc_def.def_span is not None:
            excluded_spans.append(acc_def.def_span)
    excluded_spans.extend(rotation_spans)

    # Filter out direct arrays that are mutated in user code (only for direct indexing)
    immutable_direct_arrays = {
        name
        for name, adef in arrays.items()
        if not adef.is_function and not _is_array_mutated_outside(code, segments, name, excluded_spans)
    }

    # Collect non-overlapping replacements: (start, end, replacement_str, array_name, used_b64)
    replacements: list[tuple[int, int, str, str, bool]] = []

    # 1. Accessor calls: _0x5678(258) or _0x5678(258, 'unused')
    if accessors:
        acc_names_sorted = sorted(accessors.keys(), key=len, reverse=True)
        acc_pat = re.compile(
            r"(?<![.\w$])(" + "|".join(re.escape(n) for n in acc_names_sorted) + r")\s*\("
        )
        for seg in segments:
            if seg.kind != "code":
                continue
            for m in acc_pat.finditer(seg.text):
                abs_start = seg.start + m.start()
                if _is_in_spans(abs_start, excluded_spans):
                    continue
                # Skip function declarations like `function _0x5678(`
                prefix = code[max(0, abs_start - 16) : abs_start]
                if re.search(r"\bfunction\s+$", prefix):
                    continue
                open_paren = seg.start + m.end() - 1
                close_paren = _find_matching_delimiter(segments, open_paren, "(", ")")
                if close_paren is None:
                    continue
                args_text = code[open_paren + 1 : close_paren]
                # Split top-level args carefully
                arg_parts = _split_top_level_args(args_text)
                acc = accessors[m.group(1)]
                if acc.param_index >= len(arg_parts):
                    continue
                idx_str = arg_parts[acc.param_index].strip()
                raw_idx: int | None = None
                if re.fullmatch(r"[+-]?\d+", idx_str):
                    raw_idx = int(idx_str)
                else:
                    raw_idx = _safe_eval_int_expr(idx_str)
                if raw_idx is None:
                    continue
                arr_def = arrays[acc.array_name]
                resolved = _resolve_accessor_value(arr_def.values, acc, raw_idx)
                if resolved is None:
                    continue
                replacements.append(
                    (
                        abs_start,
                        close_paren + 1,
                        _encode_js_string_value(resolved, '"'),
                        acc.array_name,
                        acc.b64_alphabet is not None,
                    )
                )

    # 2. Direct array indexing: _0x1234[2]
    if immutable_direct_arrays:
        arr_names_sorted = sorted(immutable_direct_arrays, key=len, reverse=True)
        idx_pat = re.compile(
            r"(?<![.\w$])("
            + "|".join(re.escape(n) for n in arr_names_sorted)
            + r")\s*\[\s*([+-]?\d+)\s*\]"
        )
        for seg in segments:
            if seg.kind != "code":
                continue
            for m in idx_pat.finditer(seg.text):
                abs_start = seg.start + m.start()
                abs_end = seg.start + m.end()
                if _is_in_spans(abs_start, excluded_spans):
                    continue
                # Ensure not LHS of assignment or ++/--
                after = code[abs_end : abs_end + 8].lstrip()
                if after.startswith(("++", "--")) or (
                    after.startswith("=") and not after.startswith("==")
                ):
                    continue
                arr_name = m.group(1)
                idx_val = int(m.group(2))
                arr_def = arrays[arr_name]
                if 0 <= idx_val < len(arr_def.values):
                    replacements.append(
                        (
                            abs_start,
                            abs_end,
                            _encode_js_string_value(arr_def.values[idx_val], '"'),
                            arr_name,
                            False,
                        )
                    )

    if not replacements:
        return code, 0, 0, []

    # Sort and drop overlapping spans (keep outer/first)
    replacements.sort(key=lambda r: (r[0], -(r[1] - r[0])))
    filtered: list[tuple[int, int, str, str, bool]] = []
    last_end = -1
    for rep in replacements:
        if rep[0] >= last_end:
            filtered.append(rep)
            last_end = rep[1]

    out: list[str] = []
    cursor = 0
    resolved_arrays: set[str] = set()
    used_b64 = False
    for start, end, repl, arr_name, is_b64 in filtered:
        out.append(code[cursor:start])
        out.append(repl)
        cursor = end
        resolved_arrays.add(arr_name)
        if is_b64:
            used_b64 = True
    out.append(code[cursor:])

    transforms = ["string_array_resolution"]
    if any_rotated:
        transforms.append("string_array_rotation")
    if used_b64:
        transforms.append("string_array_base64")

    return "".join(out), len(resolved_arrays), len(filtered), transforms


def _split_top_level_args(args_text: str) -> list[str]:
    """Split a call's argument list on top-level commas, respecting quotes and nesting."""
    parts: list[str] = []
    start = 0
    depth = 0
    i = 0
    n = len(args_text)
    while i < n:
        ch = args_text[i]
        if ch in ("'", '"'):
            i = _scan_quoted(args_text, i)
            continue
        if ch == "`":
            i = _scan_template(args_text, i)
            continue
        if ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(args_text[start:i])
            start = i + 1
        i += 1
    parts.append(args_text[start:])
    return parts


# ---------------------------------------------------------------------------
# Pass 4: Constant String Concatenation Folding
# ---------------------------------------------------------------------------


_PREV_DISALLOW_CONCAT_OPS = frozenset({"*", "/", "%", "**", "!", "~", ".", "?."})
_PREV_DISALLOW_CONCAT_KW = frozenset({"typeof", "void", "delete"})
_NEXT_DISALLOW_CONCAT_PREFIXES = (".", "?.", "[", "(", "*", "/", "%", "**", "++", "--")


def _last_code_token(text: str) -> tuple[str | None, str | None]:
    """Return (last_token, second_last_token) from a code snippet."""
    tok_re = re.compile(
        r"(?:\*\*|\?\.|\+\+|--|=>|[A-Za-z_$][\w$]*|\d+(?:\.\d+)?|[+\-*/%!~&|^=<>?:;,.\[\](){}])"
    )
    toks = tok_re.findall(text)
    if not toks:
        return None, None
    if len(toks) == 1:
        return toks[-1], None
    return toks[-1], toks[-2]


def _can_fold_concat_before(segments: list[_Segment], idx: int) -> bool:
    """Ensure the token before `segments[idx]` does not bind tighter than `+`."""
    for k in range(idx - 1, -1, -1):
        seg = segments[k]
        if seg.kind == "comment":
            continue
        if seg.kind == "code":
            if not seg.text.strip():
                continue
            last_tok, prev_tok = _last_code_token(seg.text)
            if last_tok is None:
                continue
            if last_tok in _PREV_DISALLOW_CONCAT_OPS or last_tok in _PREV_DISALLOW_CONCAT_KW:
                return False
            # Guard unary `+` / `-` (e.g. `+"1" + "2"`)
            if last_tok in ("+", "-"):
                if prev_tok is None or prev_tok not in (")", "]") and not (
                    prev_tok[0].isalnum() or prev_tok[0] in ("_", "$")
                ):
                    return False
                if prev_tok in _REGEX_PREFIX_KEYWORDS:
                    return False
            return True
        return True
    return True


def _can_fold_concat_after(segments: list[_Segment], idx: int) -> bool:
    """Ensure the token after `segments[idx]` does not bind tighter than `+`."""
    for k in range(idx + 1, len(segments)):
        seg = segments[k]
        if seg.kind == "comment":
            continue
        if seg.kind == "code":
            stripped = seg.text.lstrip()
            if not stripped:
                continue
            return all(not stripped.startswith(pfx) for pfx in _NEXT_DISALLOW_CONCAT_PREFIXES)
        return True
    return True


_GROUPING_PAREN_PREV_TOKENS = frozenset(
    {"=", "+", "(", "[", ",", ":", "?", ";", "{", "return", "=>", "&&", "||", "??"}
)


def _unwrap_grouped_string_literals(code: str) -> tuple[str, bool]:
    """Unwrap pure grouping parens around a single string literal like `("abc")` -> `"abc"`."""
    segments = _scan_js_segments(code)
    out: list[str] = []
    changed = False
    i = 0
    n = len(segments)
    while i < n:
        if (
            i + 2 < n
            and segments[i].kind == "code"
            and segments[i + 1].kind == "string"
            and segments[i + 2].kind == "code"
        ):
            left = segments[i].text
            str_seg = segments[i + 1].text
            right = segments[i + 2].text
            l_stripped = left.rstrip()
            r_stripped = right.lstrip()
            if (
                l_stripped.endswith("(")
                and r_stripped.startswith(")")
                and len(str_seg) >= 2
                and str_seg[-1] == str_seg[0]
                and _decode_js_string_value(str_seg) != "use strict"
            ):
                before_paren = l_stripped[:-1]
                prev_ctx = before_paren if before_paren.strip() else (out[-1] if out else "")
                prev_tok, _ = _last_code_token(prev_ctx)
                if prev_tok is None or prev_tok in _GROUPING_PAREN_PREV_TOKENS:
                    out.append(before_paren + str_seg)
                    ws_len = len(right) - len(r_stripped)
                    remainder = right[ws_len + 1 :]
                    segments[i + 2] = _Segment(
                        "code",
                        segments[i + 2].start + ws_len + 1,
                        segments[i + 2].end,
                        remainder,
                    )
                    changed = True
                    i += 2
                    continue
        out.append(segments[i].text)
        i += 1
    return "".join(out), changed


def _pass_fold_string_concat(code: str) -> tuple[str, bool]:
    """Iteratively fold `"a" + "b"` -> `"ab"` up to `_MAX_FOLD_PASSES` passes."""
    any_folded = False
    current = code

    for _ in range(_MAX_FOLD_PASSES):
        segments = _scan_js_segments(current)
        out: list[str] = []
        pass_changed = False
        i = 0
        n = len(segments)

        while i < n:
            seg = segments[i]
            if (
                seg.kind == "string"
                and len(seg.text) >= 2
                and seg.text[-1] == seg.text[0]
                and _can_fold_concat_before(segments, i)
            ):
                # Greedily fold a chain: str0 + str1 + str2 ...
                chain_val = _decode_js_string_value(seg.text)
                quote = seg.text[0]
                end_i = i
                j = i
                while j + 2 < n:
                    mid = segments[j + 1]
                    nxt = segments[j + 2]
                    if (
                        mid.kind == "code"
                        and mid.text.strip() == "+"
                        and nxt.kind == "string"
                        and len(nxt.text) >= 2
                        and nxt.text[-1] == nxt.text[0]
                        and _can_fold_concat_after(segments, j + 2)
                    ):
                        chain_val += _decode_js_string_value(nxt.text)
                        end_i = j + 2
                        j += 2
                    else:
                        break
                if end_i > i:
                    out.append(_encode_js_string_value(chain_val, quote))
                    pass_changed = True
                    any_folded = True
                    i = end_i + 1
                    continue

            out.append(seg.text)
            i += 1

        next_code = "".join(out)
        if pass_changed:
            unwrapped, did_unwrap = _unwrap_grouped_string_literals(next_code)
            current = unwrapped if did_unwrap else next_code
        else:
            break

    return current, any_folded


# ---------------------------------------------------------------------------
# Pass 4b: Object Literal Proxy Folding (obfuscator.io helper objects)
# ---------------------------------------------------------------------------

_PROXY_BINOP_RE = re.compile(
    r"^([A-Za-z_$][\w$]*)\s*"
    r"(===|!==|>>>|\*\*|<<|>>|<=|>=|==|!=|&&|\|\||\bin\b|\binstanceof\b|[+\-*/%^&|<>])"
    r"\s*([A-Za-z_$][\w$]*)$"
)
_PROXY_UNOP_RE = re.compile(r"^(typeof\s+|void\s+|[!~+-])\s*([A-Za-z_$][\w$]*)$")
_PROXY_FN_RE = re.compile(
    r"^function(?:\s+[A-Za-z_$][\w$]*)?\s*\(([^)]*)\)\s*\{\s*return\s+(.+?)\s*;?\s*\}$",
    re.DOTALL,
)
_PROXY_ARROW_BLOCK_RE = re.compile(
    r"^(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*\{\s*return\s+(.+?)\s*;?\s*\}$",
    re.DOTALL,
)
_PROXY_ARROW_EXPR_RE = re.compile(
    r"^(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*(.+)$",
    re.DOTALL,
)
_PROXY_CALL_RE = re.compile(r"^([A-Za-z_$][\w$]*)\s*\(([^()]*)\)$")


@dataclass(slots=True)
class _ProxyEntry:
    kind: str  # "string" | "binop" | "unop" | "call"
    value: str  # raw string literal for "string", operator for "binop"/"unop", "" for "call"
    param_count: int = 0
    arg_order: tuple[int, ...] = ()


@dataclass(slots=True)
class _ProxyObjDef:
    name: str
    entries: dict[str, _ProxyEntry]
    decl_start: int
    decl_end: int
    scope_end: int
    all_foldable: bool
    is_standalone_decl: bool


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        matched_whole = True
        for idx, ch in enumerate(s):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx < len(s) - 1:
                    matched_whole = False
                    break
        if matched_whole and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    return s


def _classify_proxy_value(
    code: str,
    segments: list[_Segment],
    val_start: int,
    val_end: int,
) -> _ProxyEntry | None:
    """Classify an object literal property value as string literal or simple op/call wrapper."""
    # Check if value consists solely of one closed JS string literal (+ whitespace/comments)
    str_segs: list[_Segment] = []
    has_other_code = False
    for seg in segments:
        if seg.end <= val_start:
            continue
        if seg.start >= val_end:
            break
        if seg.kind == "comment":
            continue
        if seg.kind == "string" and seg.start >= val_start and seg.end <= val_end:
            str_segs.append(seg)
            continue
        s = max(val_start, seg.start)
        e = min(val_end, seg.end)
        if seg.kind == "code" and not code[s:e].strip():
            continue
        has_other_code = True
        break

    if not has_other_code and len(str_segs) == 1:
        lit = str_segs[0].text
        if len(lit) >= 2 and lit[0] in ("'", '"') and lit[-1] == lit[0]:
            return _ProxyEntry(kind="string", value=lit)

    raw_val = code[val_start:val_end].strip()
    if not raw_val:
        return None

    # Parse simple function / arrow wrapper
    params_raw: str | None = None
    ret_expr: str | None = None

    m_fn = _PROXY_FN_RE.match(raw_val)
    if m_fn:
        params_raw, ret_expr = m_fn.group(1), m_fn.group(2)
    else:
        m_ab = _PROXY_ARROW_BLOCK_RE.match(raw_val)
        if m_ab:
            params_raw = m_ab.group(1) if m_ab.group(1) is not None else (m_ab.group(2) or "")
            ret_expr = m_ab.group(3)
        else:
            m_ae = _PROXY_ARROW_EXPR_RE.match(raw_val)
            if m_ae and not m_ae.group(3).lstrip().startswith("{"):
                params_raw = m_ae.group(1) if m_ae.group(1) is not None else (m_ae.group(2) or "")
                ret_expr = m_ae.group(3)

    if params_raw is None or ret_expr is None:
        return None

    params = [p.strip() for p in params_raw.split(",") if p.strip()]
    if not params or not all(_VALID_JS_IDENT_RE.fullmatch(p) for p in params):
        return None
    if len(set(params)) != len(params):
        return None

    expr = _strip_outer_parens(ret_expr)

    # 1. Call wrapper: function(f, a, b) { return f(a, b); }
    m_call = _PROXY_CALL_RE.match(expr)
    if m_call and m_call.group(1) == params[0]:
        args_inner = m_call.group(2).strip()
        call_args = [a.strip() for a in args_inner.split(",") if a.strip()] if args_inner else []
        if all(a in params[1:] for a in call_args) and len(call_args) == len(params) - 1:
            order = tuple(params.index(a) for a in call_args)
            return _ProxyEntry(kind="call", value="", param_count=len(params), arg_order=order)

    # 2. Binary operator wrapper: function(a, b) { return a + b; }
    if len(params) == 2:
        m_bin = _PROXY_BINOP_RE.match(expr)
        if m_bin:
            lhs, op, rhs = m_bin.group(1), m_bin.group(2), m_bin.group(3)
            if lhs in params and rhs in params:
                return _ProxyEntry(
                    kind="binop",
                    value=op,
                    param_count=2,
                    arg_order=(params.index(lhs), params.index(rhs)),
                )

    # 3. Unary operator wrapper: function(a) { return !a; }
    if len(params) == 1:
        m_un = _PROXY_UNOP_RE.match(expr)
        if m_un and m_un.group(2) == params[0]:
            return _ProxyEntry(
                kind="unop",
                value=m_un.group(1).strip(),
                param_count=1,
                arg_order=(0,),
            )

    return None


def _parse_proxy_object_literal(
    code: str,
    segments: list[_Segment],
    open_brace: int,
    close_brace: int,
) -> tuple[dict[str, _ProxyEntry], bool]:
    """Parse key-value pairs of an object literal `{ ... }` into foldable `_ProxyEntry` items."""
    # Split [open_brace + 1, close_brace) on top-level commas respecting lexical segments
    prop_spans: list[tuple[int, int]] = []
    depth = 0
    chunk_start = open_brace + 1

    for seg in segments:
        if seg.end <= open_brace + 1:
            continue
        if seg.start >= close_brace:
            break
        if seg.kind != "code":
            continue
        s_off = max(0, (open_brace + 1) - seg.start)
        e_off = min(len(seg.text), close_brace - seg.start)
        txt = seg.text
        for k in range(s_off, e_off):
            ch = txt[k]
            if ch in ("{", "[", "("):
                depth += 1
            elif ch in ("}", "]", ")"):
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                abs_pos = seg.start + k
                prop_spans.append((chunk_start, abs_pos))
                chunk_start = abs_pos + 1
    prop_spans.append((chunk_start, close_brace))

    entries: dict[str, _ProxyEntry] = {}
    all_foldable = True

    for p_start, p_end in prop_spans:
        raw_chunk = code[p_start:p_end]
        if not raw_chunk.strip():
            continue

        # Find property key and first top-level ':' inside [p_start, p_end)
        key_name: str | None = None
        colon_pos: int | None = None
        key_done = False

        for seg in segments:
            if seg.end <= p_start:
                continue
            if seg.start >= p_end:
                break
            if seg.kind == "comment":
                continue
            if not key_done:
                if seg.kind == "string" and seg.start >= p_start and seg.end <= p_end:
                    key_name = _decode_js_string_value(seg.text)
                    key_done = True
                    continue
                if seg.kind == "code":
                    s_off = max(0, p_start - seg.start)
                    e_off = min(len(seg.text), p_end - seg.start)
                    sub = seg.text[s_off:e_off]
                    ws_lead = len(sub) - len(sub.lstrip())
                    rest = sub[ws_lead:]
                    if not rest:
                        continue
                    id_m = re.match(r"([A-Za-z_$][\w$]*)\s*:", rest)
                    if id_m:
                        key_name = id_m.group(1)
                        colon_pos = seg.start + s_off + ws_lead + id_m.end() - 1
                        key_done = True
                        break
                    all_foldable = False
                    break
                all_foldable = False
                break
            else:
                if seg.kind == "code":
                    s_off = max(0, p_start - seg.start)
                    e_off = min(len(seg.text), p_end - seg.start)
                    sub = seg.text[s_off:e_off]
                    ws_lead = len(sub) - len(sub.lstrip())
                    if sub[ws_lead:].startswith(":"):
                        colon_pos = seg.start + s_off + ws_lead
                        break
                    if sub.strip():
                        all_foldable = False
                        break

        if key_name is None or colon_pos is None:
            all_foldable = False
            continue

        entry = _classify_proxy_value(code, segments, colon_pos + 1, p_end)
        if entry is None:
            all_foldable = False
        else:
            entries[key_name] = entry

    return entries, all_foldable


def _find_decl_scope_end(
    code: str,
    segments: list[_Segment],
    decl_pos: int,
    decl_kind: str,
) -> int:
    """Find the end offset of the enclosing lexical scope for a variable declaration."""
    # Track open `{` positions up to decl_pos, noting whether each `{` opens a function body
    brace_stack: list[tuple[int, bool]] = []
    prev_tok: str | None = None
    paren_stack: list[bool] = []

    for seg in segments:
        if seg.start >= decl_pos:
            break
        if seg.kind != "code":
            prev_tok = "LIT"
            continue
        limit = min(len(seg.text), decl_pos - seg.start)
        txt = seg.text[:limit]
        k = 0
        while k < limit:
            ch = txt[k]
            if ch.isspace():
                k += 1
                continue
            if ch.isalpha() or ch in ("_", "$"):
                j = k + 1
                while j < limit and (txt[j].isalnum() or txt[j] in ("_", "$")):
                    j += 1
                prev_tok = txt[k:j]
                k = j
                continue
            if ch == "=" and k + 1 < limit and txt[k + 1] == ">":
                prev_tok = "=>"
                k += 2
                continue
            if ch == "(":
                paren_stack.append(prev_tok == "function")
                prev_tok = "("
                k += 1
                continue
            if ch == ")":
                was_fn = paren_stack.pop() if paren_stack else False
                prev_tok = "FN_PAREN_CLOSE" if was_fn else ")"
                k += 1
                continue
            if ch == "{":
                is_fn = prev_tok in ("FN_PAREN_CLOSE", "=>")
                brace_stack.append((seg.start + k, is_fn))
                prev_tok = "{"
                k += 1
                continue
            if ch == "}":
                if brace_stack:
                    brace_stack.pop()
                prev_tok = "}"
                k += 1
                continue
            prev_tok = ch
            k += 1

    if decl_kind == "var":
        for open_b, is_fn in reversed(brace_stack):
            if is_fn:
                close_b = _find_matching_delimiter(segments, open_b, "{", "}")
                return close_b if close_b is not None else len(code)
        return len(code)

    if brace_stack:
        open_b, _ = brace_stack[-1]
        close_b = _find_matching_delimiter(segments, open_b, "{", "}")
        return close_b if close_b is not None else len(code)
    return len(code)


def _discover_proxy_objects(
    code: str,
    segments: list[_Segment],
) -> list[_ProxyObjDef]:
    """Discover local proxy objects (`const _0xabc = { 'k1': '...', 'k2': fn };`)."""
    masked = _extract_code_only(code, segments, 0, len(code))
    decl_re = re.compile(
        r"(?:\b(const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*=\s*\{"
    )
    proxies: list[_ProxyObjDef] = []

    for m in decl_re.finditer(masked):
        decl_kind = m.group(1) or "var"
        obj_name = m.group(2)
        open_brace = m.end() - 1
        close_brace = _find_matching_delimiter(segments, open_brace, "{", "}")
        if close_brace is None:
            continue

        entries, all_foldable = _parse_proxy_object_literal(code, segments, open_brace, close_brace)
        if not entries:
            continue

        decl_end = close_brace + 1
        while decl_end < len(code) and code[decl_end] in (" ", "\t"):
            decl_end += 1
        has_semi = decl_end < len(code) and code[decl_end] == ";"
        if has_semi:
            decl_end += 1
        is_standalone = bool(m.group(1)) and (
            has_semi or (decl_end < len(code) and code[decl_end] in ("\n", "\r"))
        )
        # Do not mark exported declarations as standalone removable
        prefix = masked[max(0, m.start() - 16) : m.start()].rstrip()
        if prefix.endswith("export") or prefix.endswith("default"):
            is_standalone = False

        scope_end = _find_decl_scope_end(code, segments, m.start(), decl_kind)

        # Cap scope_end if redeclared later in the same scope
        esc = re.escape(obj_name)
        redecl = re.search(rf"\b(?:const|let|var)\s+{esc}\b", masked[decl_end:scope_end])
        if redecl:
            scope_end = decl_end + redecl.start()

        scope_masked = masked[decl_end:scope_end]
        # Skip if the object variable itself is reassigned
        if re.search(rf"(?<![.\w$]){esc}\s*=(?!=)", scope_masked):
            continue

        # Remove any specific property that is mutated or deleted in scope
        mutated_keys: set[str] = set()
        for pm in re.finditer(
            rf"(?<![.\w$]){esc}\s*\.\s*([A-Za-z_$][\w$]*)\s*(?:=(?!=)|[+\-*/%&|^]=|\+\+|--)",
            scope_masked,
        ):
            mutated_keys.add(pm.group(1))
        for dm in re.finditer(
            rf"\bdelete\s+{esc}\s*\.\s*([A-Za-z_$][\w$]*)\b",
            scope_masked,
        ):
            mutated_keys.add(dm.group(1))

        # Bracket property mutations: obj['k'] = ... or delete obj['k']
        scope_raw = code[decl_end:scope_end]
        for bm in re.finditer(
            rf"""(?<![.\w$]){esc}\s*\[\s*(['"])([^'"]+)\1\s*\]\s*(?:=(?!=)|[+\-*/%&|^]=|\+\+|--)""",
            scope_raw,
        ):
            mutated_keys.add(bm.group(2))
        for dbm in re.finditer(
            rf"""\bdelete\s+{esc}\s*\[\s*(['"])([^'"]+)\1\s*\]""",
            scope_raw,
        ):
            mutated_keys.add(dbm.group(2))

        for mk in mutated_keys:
            entries.pop(mk, None)
        if not entries:
            continue

        proxies.append(
            _ProxyObjDef(
                name=obj_name,
                entries=entries,
                decl_start=m.start(),
                decl_end=decl_end,
                scope_end=scope_end,
                all_foldable=all_foldable and not mutated_keys,
                is_standalone_decl=is_standalone,
            )
        )

    return proxies


def _pass_fold_object_proxies(code: str) -> tuple[str, bool]:
    """Pass 4b: Inline obfuscator.io proxy object string & binary/call wrapper properties."""
    any_folded = False
    folded_obj_names: set[str] = set()
    current = code

    for _ in range(_MAX_FOLD_PASSES):
        segments = _scan_js_segments(current)
        proxies = _discover_proxy_objects(current, segments)
        if not proxies:
            break

        masked = _extract_code_only(current, segments, 0, len(current))
        # Build lookup of active names (including simple aliases `const _a = _obj;`)
        # Each entry: (name, proxy_def, active_start, active_end)
        active_bindings: list[tuple[str, _ProxyObjDef, int, int]] = []
        for pdef in proxies:
            active_bindings.append((pdef.name, pdef, pdef.decl_end, pdef.scope_end))
            esc = re.escape(pdef.name)
            for am in re.finditer(
                rf"(?:\b(?:const|let|var)\s+|,\s*)([A-Za-z_$][\w$]*)\s*=\s*{esc}\s*(?=[;,)\n])",
                masked[pdef.decl_end : pdef.scope_end],
            ):
                alias = am.group(1)
                if alias != pdef.name:
                    a_start = pdef.decl_end + am.end()
                    if not re.search(
                        rf"(?<![.\w$]){re.escape(alias)}\s*=(?!=)",
                        masked[a_start : pdef.scope_end],
                    ):
                        active_bindings.append((alias, pdef, a_start, pdef.scope_end))

        # Sort longest name first; collect non-overlapping replacements: (start, end, repl, owner_name)
        replacements: list[tuple[int, int, str, str]] = []
        decl_spans = [(p.decl_start, p.decl_end) for p in proxies]

        # Build fast index of segments by start offset
        seg_count = len(segments)
        for seg_idx, seg in enumerate(segments):
            if seg.kind != "code":
                continue
            for bind_name, pdef, act_start, act_end in active_bindings:
                if seg.end <= act_start or seg.start >= act_end:
                    continue
                if bind_name not in seg.text:
                    continue
                esc_b = re.escape(bind_name)
                for m in re.finditer(rf"(?<![.\w$]){esc_b}(?![\w$])", seg.text):
                    abs_start = seg.start + m.start()
                    if abs_start < act_start or abs_start >= act_end:
                        continue
                    if _is_in_spans(abs_start, decl_spans):
                        continue
                    # Skip `const alias = ...` LHS or `function name(`
                    pre = current[max(0, abs_start - 16) : abs_start]
                    if re.search(r"\b(?:const|let|var|function)\s+$", pre):
                        continue
                    if pre.rstrip().endswith("."):
                        continue

                    after_name = seg.start + m.end()
                    prop_name: str | None = None
                    access_end: int | None = None

                    # Case 1: Dot access `obj.prop`
                    rem_in_seg = seg.text[m.end() :]
                    dot_m = re.match(r"\s*\.\s*([A-Za-z_$][\w$]*)", rem_in_seg)
                    if dot_m:
                        prop_name = dot_m.group(1)
                        access_end = after_name + dot_m.end()
                    else:
                        # Case 2: Bracket access `obj['prop']` or `obj["prop"]`
                        br_m = re.match(r"\s*\[$", rem_in_seg.rstrip())
                        # Check if next segments are string + `]`
                        if (
                            br_m is not None
                            and seg_idx + 2 < seg_count
                            and segments[seg_idx + 1].kind == "string"
                            and segments[seg_idx + 2].kind == "code"
                        ):
                            str_seg = segments[seg_idx + 1]
                            after_seg = segments[seg_idx + 2]
                            after_stripped = after_seg.text.lstrip()
                            if (
                                after_stripped.startswith("]")
                                and len(str_seg.text) >= 2
                                and str_seg.text[-1] == str_seg.text[0]
                            ):
                                prop_name = _decode_js_string_value(str_seg.text)
                                ws_skip = len(after_seg.text) - len(after_stripped)
                                access_end = after_seg.start + ws_skip + 1

                    if prop_name is None or access_end is None:
                        continue
                    entry = pdef.entries.get(prop_name)
                    if entry is None:
                        continue

                    # Guard against assignment LHS
                    after_acc = current[access_end : min(len(current), access_end + 8)].lstrip()
                    if after_acc.startswith(("++", "--")) or (
                        after_acc.startswith("=") and not after_acc.startswith("==")
                    ):
                        continue

                    if entry.kind == "string":
                        replacements.append((abs_start, access_end, entry.value, pdef.name))
                        continue

                    # Wrapper function call: must be followed by `(...)`
                    ws_after = 0
                    while access_end + ws_after < len(current) and current[
                        access_end + ws_after
                    ].isspace():
                        ws_after += 1
                    open_p = access_end + ws_after
                    if open_p >= len(current) or current[open_p] != "(":
                        continue
                    close_p = _find_matching_delimiter(segments, open_p, "(", ")")
                    if close_p is None:
                        continue
                    args_text = current[open_p + 1 : close_p]
                    args = (
                        []
                        if not args_text.strip()
                        else _split_top_level_args(args_text)
                    )
                    if len(args) != entry.param_count:
                        continue

                    if entry.kind == "binop":
                        lhs = args[entry.arg_order[0]].strip()
                        rhs = args[entry.arg_order[1]].strip()
                        repl = f"({lhs} {entry.value} {rhs})"
                    elif entry.kind == "unop":
                        operand = args[entry.arg_order[0]].strip()
                        sp = " " if entry.value in ("typeof", "void") else ""
                        repl = f"({entry.value}{sp}{operand})"
                    else:  # "call"
                        callee = args[0].strip()
                        call_args = ", ".join(args[idx].strip() for idx in entry.arg_order)
                        repl = f"{callee}({call_args})"

                    replacements.append((abs_start, close_p + 1, repl, pdef.name))

        if not replacements:
            break

        # Prefer innermost replacements first or outer non-overlapping; outer non-overlapping
        # with multiple passes cleanly unfolds arbitrary nesting without index conflicts.
        replacements.sort(key=lambda r: (r[0], -(r[1] - r[0])))
        filtered: list[tuple[int, int, str, str]] = []
        last_end = -1
        for rep in replacements:
            if rep[0] >= last_end:
                filtered.append(rep)
                last_end = rep[1]

        out: list[str] = []
        cursor = 0
        for start, end, repl, owner in filtered:
            out.append(current[cursor:start])
            out.append(repl)
            cursor = end
            folded_obj_names.add(owner)
        out.append(current[cursor:])
        current = "".join(out)
        any_folded = True

    if not any_folded:
        return code, False

    # Clean up dead standalone proxy object declarations that have zero remaining references
    segments = _scan_js_segments(current)
    proxies = _discover_proxy_objects(current, segments)
    masked = _extract_code_only(current, segments, 0, len(current))
    dead_spans: list[tuple[int, int]] = []
    for pdef in proxies:
        if (
            pdef.name in folded_obj_names
            and pdef.all_foldable
            and pdef.is_standalone_decl
        ):
            esc = re.escape(pdef.name)
            outside_before = masked[: pdef.decl_start]
            outside_after = masked[pdef.decl_end : pdef.scope_end]
            has_ref = bool(
                re.search(rf"(?<![.\w$]){esc}(?![\w$])", outside_after)
                or re.search(rf"(?<![.\w$]){esc}(?![\w$])", outside_before)
            )
            if not has_ref:
                dead_spans.append((pdef.decl_start, pdef.decl_end))

    if dead_spans:
        dead_spans.sort()
        out = []
        cursor = 0
        for s, e in dead_spans:
            if s >= cursor:
                out.append(current[cursor:s])
                cursor = e
        out.append(current[cursor:])
        current = "".join(out)

    return current, True


# ---------------------------------------------------------------------------
# Pass 4c: Control-Flow Unflattening (obfuscator.io switch-while dispatcher)
# ---------------------------------------------------------------------------

_CFF_WHILE_RE = re.compile(
    r"\b(?:while\s*\(\s*(?:true|!\s*!\s*\[\s*\]|!\s*0|1)\s*\)|for\s*\(\s*;\s*;\s*\))\s*\{"
)
_CFF_SWITCH_EXPR_RE = re.compile(
    r"^\s*([A-Za-z_$][\w$]*)\s*\[\s*([A-Za-z_$][\w$]*)\s*\+\+\s*\]\s*$"
)
_CFF_SPLIT_ORDER_RE = re.compile(
    r"""^\s*(['"])((?:\\.|(?!\1).)*)\1\s*(?:\.\s*split|\[\s*['"]split['"]\s*\])\s*\(\s*(['"])((?:\\.|(?!\3).)*)\3\s*\)\s*$"""
)


def _parse_cff_order_init(code: str, init_expr: str) -> list[str] | None:
    """Parse `'2|0|1|3'.split('|')` or `['2', '0', '1', '3']` into a list of case labels."""
    m = _CFF_SPLIT_ORDER_RE.match(init_expr)
    if m:
        seq_str = _decode_js_string_value(m.group(1) + m.group(2) + m.group(1))
        sep_str = _decode_js_string_value(m.group(3) + m.group(4) + m.group(3))
        if not sep_str:
            return None
        parts = seq_str.split(sep_str)
        return parts if parts else None

    stripped = init_expr.strip()
    if stripped.startswith("[") and stripped.endswith("]"):
        segs = _scan_js_segments(stripped)
        parsed = _parse_string_array_at(stripped, segs, 0)
        if parsed is not None:
            return parsed[0]
    return None


def _find_cff_preamble(
    code: str,
    while_start: int,
    ord_var: str,
    idx_var: str,
) -> tuple[int, list[str]] | None:
    """Locate the immediately preceding order + index declarations for a CFF while-switch loop."""
    win_start = max(0, while_start - 1024)
    window = code[win_start:while_start]
    esc_ord = re.escape(ord_var)
    esc_idx = re.escape(idx_var)

    # Pattern 1: Combined declaration: `const _ord = '2|0|1'.split('|'), _idx = 0;`
    comb_a = re.search(
        rf"\b(?:const|let|var)\s+{esc_ord}\s*=\s*([^;]+?)\s*,\s*{esc_idx}\s*=\s*0\s*;\s*$",
        window,
    )
    if comb_a:
        order = _parse_cff_order_init(code, comb_a.group(1))
        if order:
            return win_start + comb_a.start(), order

    comb_b = re.search(
        rf"\b(?:const|let|var)\s+{esc_idx}\s*=\s*0\s*,\s*{esc_ord}\s*=\s*([^;]+?)\s*;\s*$",
        window,
    )
    if comb_b:
        order = _parse_cff_order_init(code, comb_b.group(1))
        if order:
            return win_start + comb_b.start(), order

    # Pattern 2: Two separate statements: `const _ord = ...; let _idx = 0;` (either order)
    sep_a = re.search(
        rf"\b(?:const|let|var)\s+{esc_ord}\s*=\s*([^;]+?)\s*;\s*(?:const|let|var)\s+{esc_idx}\s*=\s*0\s*;\s*$",
        window,
    )
    if sep_a:
        order = _parse_cff_order_init(code, sep_a.group(1))
        if order:
            return win_start + sep_a.start(), order

    sep_b = re.search(
        rf"\b(?:const|let|var)\s+{esc_idx}\s*=\s*0\s*;\s*(?:const|let|var)\s+{esc_ord}\s*=\s*([^;]+?)\s*;\s*$",
        window,
    )
    if sep_b:
        order = _parse_cff_order_init(code, sep_b.group(1))
        if order:
            return win_start + sep_b.start(), order

    return None


def _parse_switch_cases(
    code: str,
    segments: list[_Segment],
    switch_open: int,
    switch_close: int,
) -> dict[str, str] | None:
    """Parse top-level `case 'N': ...` blocks inside a switch `{ ... }` using balanced scanning."""
    # Find all top-level (depth 0) case/default headers inside (switch_open, switch_close)
    headers: list[tuple[int, int, str | None]] = []  # (header_start, body_start, label_or_None)
    brace_d = 0
    paren_d = 0
    bracket_d = 0
    seg_count = len(segments)

    for seg_idx, seg in enumerate(segments):
        if seg.end <= switch_open + 1:
            continue
        if seg.start >= switch_close:
            break
        if seg.kind != "code":
            continue
        s_off = max(0, (switch_open + 1) - seg.start)
        e_off = min(len(seg.text), switch_close - seg.start)
        txt = seg.text
        k = s_off
        while k < e_off:
            ch = txt[k]
            if ch == "{":
                brace_d += 1
                k += 1
                continue
            if ch == "}":
                brace_d = max(0, brace_d - 1)
                k += 1
                continue
            if ch == "(":
                paren_d += 1
                k += 1
                continue
            if ch == ")":
                paren_d = max(0, paren_d - 1)
                k += 1
                continue
            if ch == "[":
                bracket_d += 1
                k += 1
                continue
            if ch == "]":
                bracket_d = max(0, bracket_d - 1)
                k += 1
                continue

            if brace_d == 0 and paren_d == 0 and bracket_d == 0 and (ch.isalpha() or ch in ("_", "$")):
                j = k + 1
                while j < e_off and (txt[j].isalnum() or txt[j] in ("_", "$")):
                    j += 1
                word = txt[k:j]
                abs_word_start = seg.start + k
                if word == "default":
                    rest = txt[j:e_off]
                    dm = re.match(r"\s*:", rest)
                    if dm:
                        headers.append((abs_word_start, seg.start + j + dm.end(), None))
                        k = j + dm.end()
                        continue
                elif word == "case":
                    rest = txt[j:e_off]
                    # Numeric case label: `case 0:`
                    nm = re.match(r"\s*([+-]?\d+)\s*:", rest)
                    if nm:
                        headers.append((abs_word_start, seg.start + j + nm.end(), nm.group(1)))
                        k = j + nm.end()
                        continue
                    # String case label in next segment: `case '0':`
                    if (
                        not rest.strip()
                        and seg_idx + 2 < seg_count
                        and segments[seg_idx + 1].kind == "string"
                        and segments[seg_idx + 2].kind == "code"
                    ):
                        str_seg = segments[seg_idx + 1]
                        after_seg = segments[seg_idx + 2]
                        cm = re.match(r"\s*:", after_seg.text)
                        if cm and len(str_seg.text) >= 2 and str_seg.text[-1] == str_seg.text[0]:
                            label = _decode_js_string_value(str_seg.text)
                            headers.append((abs_word_start, after_seg.start + cm.end(), label))
                            k = e_off
                            continue
                k = j
                continue
            k += 1

    if not headers:
        return None

    cases: dict[str, str] = {}
    for idx, (_h_start, b_start, case_label) in enumerate(headers):
        if case_label is None:
            continue
        b_end = headers[idx + 1][0] if idx + 1 < len(headers) else switch_close
        cases[case_label] = code[b_start:b_end]
    return cases


def _clean_cff_case_body(
    body: str,
    ord_var: str,
    idx_var: str,
) -> tuple[str, bool] | None:
    """Validate and strip trailing top-level `continue;`/`break;` from a CFF case body.

    Returns `(cleaned_body, breaks_loop)` or `None` if unsafe to unflatten.
    """
    segs = _scan_js_segments(body)
    masked = _extract_code_only(body, segs, 0, len(body))

    # Bail out if dispatcher state variables are modified inside a case
    if re.search(rf"(?<![.\w$])(?:{re.escape(ord_var)}|{re.escape(idx_var)})\b", masked):
        return None

    # Locate trailing `continue;` or `break;` at depth 0
    trimmed_end = len(body)
    while trimmed_end > 0 and body[trimmed_end - 1].isspace():
        trimmed_end -= 1

    breaks_loop = False
    tail_m = re.search(r"\b(continue|break)\s*;?\s*$", masked[:trimmed_end])
    if tail_m:
        kw = tail_m.group(1)
        kw_pos = tail_m.start()
        # Verify keyword is at brace/paren/bracket depth 0 and preceded by statement boundary
        prefix_masked = masked[:kw_pos]
        b_d = prefix_masked.count("{") - prefix_masked.count("}")
        p_d = prefix_masked.count("(") - prefix_masked.count(")")
        k_d = prefix_masked.count("[") - prefix_masked.count("]")
        pre_tok, _ = _last_code_token(prefix_masked)
        if b_d == 0 and p_d == 0 and k_d == 0 and (pre_tok is None or pre_tok in (";", "}")):
            trimmed_end = kw_pos
            if kw == "break":
                breaks_loop = True

    cleaned = body[:trimmed_end].strip()
    if cleaned:
        # Ensure no remaining top-level `continue` (outside nested braces) exists
        c_segs = _scan_js_segments(cleaned)
        c_masked = _extract_code_only(cleaned, c_segs, 0, len(cleaned))
        depth = 0
        pos = 0
        n = len(c_masked)
        while pos < n:
            ch = c_masked[pos]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif depth == 0 and (ch.isalpha() or ch in ("_", "$")):
                j = pos + 1
                while j < n and (c_masked[j].isalnum() or c_masked[j] in ("_", "$")):
                    j += 1
                if c_masked[pos:j] == "continue":
                    return None
                pos = j
                continue
            pos += 1

    return cleaned, breaks_loop


def _pass_unflatten_control_flow(code: str) -> tuple[str, bool]:
    """Pass 4c: Reconstruct linear code from obfuscator.io switch-while CFF dispatchers."""
    any_unflattened = False
    current = code

    for _ in range(_MAX_FOLD_PASSES):
        segments = _scan_js_segments(current)
        masked = _extract_code_only(current, segments, 0, len(current))
        replacements: list[tuple[int, int, str]] = []

        for wm in _CFF_WHILE_RE.finditer(masked):
            while_start = wm.start()
            while_open = wm.end() - 1
            while_close = _find_matching_delimiter(segments, while_open, "{", "}")
            if while_close is None:
                continue

            # Expect `switch (<ord>[<idx>++]) { ... } break;` inside while body
            body_masked = masked[while_open + 1 : while_close]
            sw_m = re.match(r"\s*switch\s*\(", body_masked)
            if not sw_m:
                continue
            sw_paren_open = while_open + 1 + sw_m.end() - 1
            sw_paren_close = _find_matching_delimiter(segments, sw_paren_open, "(", ")")
            if sw_paren_close is None:
                continue

            sw_expr = masked[sw_paren_open + 1 : sw_paren_close]
            expr_m = _CFF_SWITCH_EXPR_RE.match(sw_expr)
            if not expr_m:
                continue
            ord_var, idx_var = expr_m.group(1), expr_m.group(2)

            # Find switch `{ ... }`
            after_paren = masked[sw_paren_close + 1 : while_close]
            ob_m = re.match(r"\s*\{", after_paren)
            if not ob_m:
                continue
            switch_open = sw_paren_close + 1 + ob_m.end() - 1
            switch_close = _find_matching_delimiter(segments, switch_open, "{", "}")
            if switch_close is None or switch_close >= while_close:
                continue

            # Expect `break;` after switch closing brace before while closing brace
            post_switch = masked[switch_close + 1 : while_close].strip()
            if not re.fullmatch(r"break\s*;?", post_switch):
                continue

            preamble = _find_cff_preamble(current, while_start, ord_var, idx_var)
            if preamble is None:
                continue
            decl_start, order = preamble

            cases = _parse_switch_cases(current, segments, switch_open, switch_close)
            if not cases or not all(lbl in cases for lbl in order):
                continue

            reconstructed_parts: list[str] = []
            safe = True
            for lbl in order:
                cleaned_res = _clean_cff_case_body(cases[lbl], ord_var, idx_var)
                if cleaned_res is None:
                    safe = False
                    break
                cleaned_body, breaks_loop = cleaned_res
                if cleaned_body:
                    reconstructed_parts.append(cleaned_body)
                if breaks_loop:
                    break
            if not safe:
                continue

            # Check if ord_var / idx_var are used after the while loop; keep declarations if so
            after_while = masked[while_close + 1 :]
            replace_start = decl_start
            if re.search(
                rf"(?<![.\w$])(?:{re.escape(ord_var)}|{re.escape(idx_var)})\b",
                after_while,
            ):
                replace_start = while_start

            replacements.append((replace_start, while_close + 1, "\n".join(reconstructed_parts)))

        if not replacements:
            break

        replacements.sort(key=lambda r: (r[0], -(r[1] - r[0])))
        filtered: list[tuple[int, int, str]] = []
        last_end = -1
        for rep in replacements:
            if rep[0] >= last_end:
                filtered.append(rep)
                last_end = rep[1]

        out: list[str] = []
        cursor = 0
        for s, e, repl in filtered:
            out.append(current[cursor:s])
            out.append(repl)
            cursor = e
        out.append(current[cursor:])
        current = "".join(out)
        any_unflattened = True

    return current, any_unflattened


# ---------------------------------------------------------------------------
# Pass 5: Bracket-to-Dot Property Normalization
# ---------------------------------------------------------------------------


def _is_valid_dot_target_before(code_before: str) -> bool:
    stripped = code_before.rstrip()
    if not stripped:
        return False
    if stripped[-1] in (")", "]"):
        return True
    m = re.search(r"([A-Za-z_$][\w$]*)$", stripped)
    if not m:
        return False
    word = m.group(1)
    if word == "this":
        return True
    return word not in _NO_DOT_BEFORE_BRACKET_KEYWORDS


def _pass_bracket_to_dot(code: str) -> tuple[str, bool]:
    """Convert `obj["prop"]` -> `obj.prop` when `prop` is a valid non-reserved JS identifier."""
    segments = _scan_js_segments(code)
    out: list[str] = []
    any_changed = False
    i = 0
    n = len(segments)

    while i < n:
        # Look for: code ending with `[` + string + code starting with `]`
        if (
            i + 2 < n
            and segments[i].kind == "code"
            and segments[i + 1].kind == "string"
            and segments[i + 2].kind == "code"
        ):
            left = segments[i].text
            str_seg = segments[i + 1].text
            right = segments[i + 2].text

            l_stripped = left.rstrip()
            r_stripped = right.lstrip()
            if (
                l_stripped.endswith("[")
                and r_stripped.startswith("]")
                and len(str_seg) >= 2
                and str_seg[-1] == str_seg[0]
            ):
                before_bracket = l_stripped[:-1]
                target_ctx = before_bracket if before_bracket.strip() else (out[-1] if out else "")
                prop = _decode_js_string_value(str_seg)
                if (
                    _VALID_JS_IDENT_RE.fullmatch(prop)
                    and prop not in _JS_RESERVED_WORDS
                    and _is_valid_dot_target_before(target_ctx)
                ):
                    # Preserve everything in `left` before the `[` (trimmed trailing space before `[`)
                    out.append(before_bracket.rstrip() + "." + prop)
                    # Consume the leading `]` from segments[i + 2] and keep its remainder
                    ws_len = len(right) - len(r_stripped)
                    remainder = right[ws_len + 1 :]
                    segments[i + 2] = _Segment(
                        "code",
                        segments[i + 2].start + ws_len + 1,
                        segments[i + 2].end,
                        remainder,
                    )
                    any_changed = True
                    i += 2
                    continue

        out.append(segments[i].text)
        i += 1

    return "".join(out), any_changed


# ---------------------------------------------------------------------------
# Pass 6: Lexical-Safe Beautifier
# ---------------------------------------------------------------------------


def _pass_beautify_js(code: str) -> tuple[str, bool]:
    """Format JS with indentation and newlines around `{`, `}`, `;` without altering literals."""
    if not code.strip():
        return code, False

    segments = _scan_js_segments(code)
    lines: list[str] = []
    cur: list[str] = []
    indent = 0
    paren_depth = 0
    for_header_depth: int | None = None
    last_word = ""

    def emit_line() -> None:
        line = "".join(cur).strip()
        cur.clear()
        if line:
            lines.append(("  " * indent) + line)

    def current_text_ends_with_space() -> bool:
        if not cur:
            return True
        return cur[-1][-1].isspace()

    for seg in segments:
        if seg.kind in ("string", "template", "regex"):
            cur.append(seg.text)
            last_word = ""
            continue

        if seg.kind == "comment":
            if seg.text.startswith("//"):
                if cur and not current_text_ends_with_space():
                    cur.append(" ")
                cur.append(seg.text)
                emit_line()
            else:
                if cur and not current_text_ends_with_space():
                    cur.append(" ")
                cur.append(seg.text)
                cur.append(" ")
            last_word = ""
            continue

        # Code segment
        txt = seg.text
        k = 0
        m = len(txt)
        while k < m:
            ch = txt[k]

            if ch in ("\n", "\r"):
                # Preserve explicit line breaks if current line has meaningful content
                # Wait: only collapse whitespace to single space inside expressions;
                # break if line ends cleanly or avoid gluing ASI statements together.
                if cur:
                    stripped = "".join(cur).rstrip()
                    if stripped and stripped[-1] not in ("(", "[", ",", "+", "-", "*", "/", "=", ":", "?", "&", "|", "."):
                        emit_line()
                    elif not current_text_ends_with_space():
                        cur.append(" ")
                last_word = ""
                k += 1
                continue

            if ch.isspace():
                if cur and not current_text_ends_with_space():
                    cur.append(" ")
                k += 1
                continue

            if ch.isalpha() or ch in ("_", "$"):
                j = k + 1
                while j < m and (txt[j].isalnum() or txt[j] in ("_", "$")):
                    j += 1
                word = txt[k:j]
                if cur and cur[-1] and (cur[-1][-1].isalnum() or cur[-1][-1] in ("_", "$")):
                    cur.append(" ")
                cur.append(word)
                last_word = word
                k = j
                continue

            if ch == "(":
                if last_word == "for" and for_header_depth is None:
                    for_header_depth = paren_depth + 1
                paren_depth += 1
                cur.append("(")
                last_word = ""
                k += 1
                continue

            if ch == ")":
                if for_header_depth is not None and paren_depth == for_header_depth:
                    for_header_depth = None
                paren_depth = max(0, paren_depth - 1)
                cur.append(")")
                last_word = ""
                k += 1
                continue

            if ch == "{":
                # Keep empty `{}` together when immediately closed
                rest = txt[k + 1 :].lstrip()
                if rest.startswith("}"):
                    ws_skip = len(txt[k + 1 :]) - len(rest)
                    if cur and not current_text_ends_with_space() and cur[-1][-1] not in ("(", "[", "{"):
                        cur.append(" ")
                    cur.append("{}")
                    last_word = ""
                    k = k + 1 + ws_skip + 1
                    continue

                if cur and not current_text_ends_with_space() and cur[-1][-1] not in ("(", "[", "{"):
                    cur.append(" ")
                cur.append("{")
                emit_line()
                indent += 1
                last_word = ""
                k += 1
                continue

            if ch == "}":
                emit_line()
                indent = max(0, indent - 1)
                cur.append("}")
                # Peek ahead: keep `});`, `},`, `};`, `} else`, `} catch`, `} finally` cleanly
                rest = txt[k + 1 :].lstrip()
                if rest.startswith((";", ",", ")")):
                    last_word = ""
                    k += 1
                    continue
                if re.match(r"^(?:else|catch|finally)\b", rest):
                    cur.append(" ")
                    last_word = ""
                    k += 1
                    continue
                emit_line()
                last_word = ""
                k += 1
                continue

            if ch == ";":
                cur.append(";")
                if for_header_depth is not None:
                    cur.append(" ")
                else:
                    emit_line()
                last_word = ""
                k += 1
                continue

            cur.append(ch)
            last_word = ""
            k += 1

    emit_line()
    formatted = "\n".join(lines)
    return formatted, formatted != code


# ---------------------------------------------------------------------------
# Pass 7: Business Signal Extraction
# ---------------------------------------------------------------------------


def _extract_business_signals(code: str) -> JsBusinessSignals:
    segments = _scan_js_segments(code)

    endpoints: list[str] = []
    headers: list[str] = []
    crypto_hints: list[str] = []
    key_iv_candidates: list[str] = []
    wasm_references: list[str] = []
    suspicious_calls: list[str] = []

    # Collect string & template literal values with their offsets
    string_entries: list[tuple[int, int, str]] = []
    for seg in segments:
        if seg.kind == "string":
            val = _decode_js_string_value(seg.text)
            string_entries.append((seg.start, seg.end, val))
        elif seg.kind == "template":
            inner = seg.text[1:-1] if len(seg.text) >= 2 else seg.text
            string_entries.append((seg.start, seg.end, inner))

    # 1. Endpoints, headers, WASM files, and key/IV candidates from string literals
    for start, end, val in string_entries:
        stripped = val.strip()
        if not stripped:
            continue

        # Full URLs (http/https/ws/wss)
        for url_m in _URL_RE.finditer(stripped):
            endpoints.append(url_m.group(0).rstrip(".,;"))

        # Relative API endpoints
        if (
            stripped.startswith("/")
            and not stripped.startswith("//")
            and not any(stripped.startswith(pfx) for pfx in _NON_ENDPOINT_PREFIXES)
            and (
                _REL_ENDPOINT_RE.fullmatch(stripped)
                or (
                    _GENERIC_REL_PATH_RE.fullmatch(stripped)
                    and not stripped.endswith(
                        (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".woff2")
                    )
                )
            )
        ):
            endpoints.append(stripped)

        # Headers
        if _X_HEADER_RE.fullmatch(stripped):
            headers.append(stripped)
        elif stripped.lower() in _STANDALONE_HEADER_LITERALS:
            # Avoid false positives on generic words unless in header context or exact casing
            ctx_before = code[max(0, start - 80) : start]
            ctx_after = code[end : min(len(code), end + 40)]
            if (
                re.search(r"(?:headers?|setRequestHeader)\b", ctx_before, re.IGNORECASE)
                or re.match(r"^\s*\]?\s*[:=]", ctx_after)
                or stripped in ("Authorization", "Access-Token", "Auth-Token", "Api-Key")
            ):
                headers.append(stripped)
        elif stripped.lower() in _KNOWN_AUTH_HEADERS:
            ctx_before = code[max(0, start - 80) : start]
            if re.search(r"(?:headers?|setRequestHeader)\b", ctx_before, re.IGNORECASE):
                headers.append(stripped)

        # WASM file references
        for wasm_m in _WASM_FILE_RE.finditer(stripped):
            wasm_references.append(wasm_m.group(0))
        if "application/wasm" in stripped.lower():
            wasm_references.append("application/wasm")

        # Key/IV candidates near crypto keywords or key/iv variable names
        if _is_plausible_key_iv(stripped, code, start, end):
            key_iv_candidates.append(stripped)

    # 2. Header keys from `setRequestHeader(...)`, `headers["..."]`, `headers: { ... }`
    masked_code = _extract_code_only(code, segments, 0, len(code))

    for hdr_m in re.finditer(
        r"\bheaders?\s*\.\s*([A-Za-z_$][\w$]*)\b",
        masked_code,
        re.IGNORECASE,
    ):
        prop = hdr_m.group(1)
        if prop.lower() in _KNOWN_AUTH_HEADERS or _X_HEADER_RE.fullmatch(prop):
            headers.append(prop)

    for hdr_block_m in re.finditer(r"\bheaders?\s*[:=]\s*\{", masked_code, re.IGNORECASE):
        brace_pos = hdr_block_m.end() - 1
        close_brace = _find_matching_delimiter(segments, brace_pos, "{", "}")
        if close_brace is None:
            continue
        block_text = code[brace_pos + 1 : close_brace]
        for key_m in re.finditer(r"""(?:['"]([^'"]{2,64})['"]|\b([A-Za-z_][\w-]{1,63})\b)\s*:""", block_text):
            k = key_m.group(1) or key_m.group(2)
            if k and (_X_HEADER_RE.fullmatch(k) or k.lower() in _KNOWN_AUTH_HEADERS):
                headers.append(k)

    # 3. Crypto hints (search full non-comment text: code + strings)
    non_comment = "".join(seg.text if seg.kind != "comment" else " " for seg in segments)
    for label, pat in _CRYPTO_PATTERNS:
        if pat.search(non_comment):
            crypto_hints.append(label)

    # 4. WASM API references in code
    for wm in _WASM_API_RE.finditer(masked_code):
        wasm_references.append(wm.group(0))

    # 5. Suspicious calls in code
    for label, pat in _SUSPICIOUS_CALL_PATTERNS:
        if pat.search(masked_code):
            suspicious_calls.append(label)

    # 6. Exported symbols & function outline (cuts through decoy functions in commercial JS protectors)
    exported_symbols: list[str] = []
    for em in re.finditer(
        r"\b(?:module\.exports\s*=\s*([A-Za-z_$][\w$]*|\{[^}]{1,200}\})|exports\.([A-Za-z_$][\w$]*)\s*=|export\s+(?:default\s+)?(?:async\s+)?(?:function|const|let|var|class)\s+([A-Za-z_$][\w$]*))",
        code,
    ):
        sym = (em.group(1) or em.group(2) or em.group(3) or "").strip()
        if sym.startswith("{") and sym.endswith("}"):
            for member in re.findall(r"\b([A-Za-z_$][\w$]*)\b(?=\s*(?:[:,}]|$))", sym[1:-1]):
                exported_symbols.append(member[:80])
        elif sym:
            exported_symbols.append(sym[:80])

    function_outline: list[str] = []
    for fm in re.finditer(
        r"(?:\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)",
        masked_code,
    ):
        fname = fm.group(1) or fm.group(2)
        if fname and len(function_outline) < 64:
            function_outline.append(fname)

    return JsBusinessSignals(
        endpoints=_dedup_preserve(endpoints),
        headers=_dedup_preserve(headers),
        crypto_hints=_dedup_preserve(crypto_hints),
        key_iv_candidates=_dedup_preserve(key_iv_candidates),
        wasm_references=_dedup_preserve(wasm_references),
        suspicious_calls=_dedup_preserve(suspicious_calls),
        exported_symbols=_dedup_preserve(exported_symbols)[:32],
        function_outline=_dedup_preserve(function_outline)[:48],
    )


_FROM_CHAR_CODE_RE = re.compile(
    r"\bString\.fromCharCode\(\s*((?:0x[0-9a-fA-F]+|\d+)(?:\s*,\s*(?:0x[0-9a-fA-F]+|\d+))*)\s*\)"
)


def _pass_fold_from_char_code(code: str) -> tuple[str, bool]:
    """Fold static integer-argument String.fromCharCode(65, 66, ...) calls into JS string literals."""
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        raw_nums = [tok.strip() for tok in match.group(1).split(",") if tok.strip()]
        if not raw_nums or len(raw_nums) > 512:
            return match.group(0)
        chars: list[str] = []
        for tok in raw_nums:
            try:
                val = int(tok, 0)
            except ValueError:
                return match.group(0)
            if not (0 <= val <= 0x10FFFF):
                return match.group(0)
            chars.append(chr(val))
        changed = True
        escaped = "".join(chars).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
        return f'"{escaped}"'

    out = _FROM_CHAR_CODE_RE.sub(_repl, code)
    return out, changed


def _is_plausible_key_iv(val: str, code: str, start: int, end: int) -> bool:
    """Heuristically identify 16/24/32-char or hex/base64 key/IV literals near crypto context."""
    length = len(val)
    if length < 16 or length > 64:
        return False
    # Exclude URLs, paths, MIME types, whitespace-heavy phrases, or base64 alphabets
    if val.startswith(("http://", "https://", "ws://", "wss://", "/")):
        return False
    if " " in val or "\n" in val or "\t" in val:
        return False
    if val in (_STD_B64_ALPHABET, _OBF_B64_ALPHABET, _STD_B64_ALPHABET[:64], _OBF_B64_ALPHABET[:64]):
        return False
    if not all(0x21 <= ord(c) <= 0x7E for c in val):
        return False

    is_hex_len = length in (16, 24, 32, 48, 64) and bool(_HEX_CANDIDATE_RE.fullmatch(val))
    is_ascii_key_len = length in (16, 24, 32)
    is_b64_key_len = length in (24, 32, 44) and bool(_B64_CANDIDATE_RE.fullmatch(val)) and val.endswith("=")

    if not (is_hex_len or is_ascii_key_len or is_b64_key_len):
        return False

    # Require nearby crypto keyword or key/iv variable assignment context
    ctx_before = code[max(0, start - 240) : start]
    ctx_after = code[end : min(len(code), end + 160)]
    if _KEY_VAR_CONTEXT_RE.search(ctx_before[-60:]):
        return True
    if _CRYPTO_CONTEXT_RE.search(ctx_before) or _CRYPTO_CONTEXT_RE.search(ctx_after):
        # Avoid flagging obvious camelCase/snake_case error identifiers unless hex or directly in parse()
        if is_hex_len or is_b64_key_len:
            return True
        # For 16/24/32-char ASCII strings, require either digits/symbols OR direct parse/key/iv context
        has_digit_or_sym = any(c.isdigit() or not c.isalnum() for c in val)
        direct_parse = bool(
            re.search(
                r"(?:Utf8|Latin1|Hex|Base64)\.parse\s*\(\s*$|(?:\b(?:key|iv|secret|salt|nonce)\b\s*[:=]\s*)$",
                ctx_before[-80:],
                re.IGNORECASE,
            )
        )
        return has_digit_or_sym or direct_parse

    return False


# ---------------------------------------------------------------------------
# Public Entrypoints
# ---------------------------------------------------------------------------


def deobfuscate_js_text(
    code: str,
    *,
    beautify: bool = True,
    max_output_chars: int = 200_000,
) -> JsDeobfResult:
    """Deobfuscate JavaScript / mini-program source safely in pure Python and extract signals."""
    if not isinstance(code, str):
        code = str(code)

    original_size = len(code)
    text = code.lstrip("\ufeff")
    transforms: list[str] = []

    # Pass 1: String escape decoding
    text, changed = _pass_decode_string_escapes(text)
    if changed:
        transforms.append("string_escape_decoding")

    # Pass 2: Hex/Octal numeric normalization + safe integer expression folding
    text, changed = _pass_normalize_numbers(text)
    if changed:
        transforms.append("numeric_normalization")

    text, fcc_changed = _pass_fold_from_char_code(text)
    if fcc_changed:
        transforms.append("from_char_code_folding")

    # Pass 3: String array & lookup table resolution
    text, arrays_resolved, strings_inlined, arr_transforms = _pass_resolve_string_arrays(text)
    transforms.extend(arr_transforms)

    # Pass 4: Object literal proxy folding (obfuscator.io helper objects)
    text, changed = _pass_fold_object_proxies(text)
    if changed:
        transforms.append("object_proxy_fold")

    # Pass 5: Constant string concatenation folding (up to 5 passes)
    text, changed = _pass_fold_string_concat(text)
    if changed:
        transforms.append("constant_string_folding")

    # Pass 6: Control-flow unflattening (switch-while dispatcher reconstruction)
    text, cff_changed = _pass_unflatten_control_flow(text)
    if cff_changed:
        transforms.append("control_flow_unflatten")
        # Re-run proxy + string folding in case unflattening reordered a proxy decl before its uses
        text, p_changed = _pass_fold_object_proxies(text)
        if p_changed and "object_proxy_fold" not in transforms:
            transforms.append("object_proxy_fold")
        text, s_changed = _pass_fold_string_concat(text)
        if s_changed and "constant_string_folding" not in transforms:
            transforms.append("constant_string_folding")

    # Pass 7: Bracket-to-dot property normalization
    text, changed = _pass_bracket_to_dot(text)
    if changed:
        transforms.append("bracket_to_dot_normalization")

    # Pass 8: Lexical-safe beautifier
    if beautify:
        text, changed = _pass_beautify_js(text)
        if changed:
            transforms.append("beautify")

    # Pass 9: Business signal extraction (run before truncation so no tail signals are lost)
    signals = _extract_business_signals(text)

    if max_output_chars < 0:
        max_output_chars = 0
    if len(text) > max_output_chars:
        text = text[:max_output_chars]
        transforms.append("truncated")

    return JsDeobfResult(
        original_size=original_size,
        output_size=len(text),
        transforms_applied=transforms,
        string_arrays_resolved=arrays_resolved,
        strings_inlined=strings_inlined,
        signals=signals,
        deobfuscated_code=text,
        derived_sample_sha256=None,
    )


def deobfuscate_js_file(
    path: Path,
    *,
    beautify: bool = True,
    max_output_chars: int = 200_000,
) -> JsDeobfResult:
    """Read a JavaScript file from disk and deobfuscate it safely in pure Python."""
    raw_bytes = Path(path).read_bytes()
    code = raw_bytes.decode("utf-8", errors="replace")
    return deobfuscate_js_text(code, beautify=beautify, max_output_chars=max_output_chars)
