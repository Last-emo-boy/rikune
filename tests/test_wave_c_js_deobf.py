"""Wave C tests: safe pure-Python JS / mini-program deobfuscator & business signal extractor."""

from __future__ import annotations

from pathlib import Path

from rikune.static.js_deobf import (
    JsBusinessSignals,
    JsDeobfResult,
    deobfuscate_js_file,
    deobfuscate_js_text,
)


def _encode_obf_b64(text: str) -> str:
    """Encode UTF-8 text with obfuscator.io's lowercase-first base64 alphabet."""
    alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
    data = text.encode("utf-8")
    out: list[str] = []
    for i in range(0, len(data), 3):
        chunk = data[i : i + 3]
        b0 = chunk[0]
        b1 = chunk[1] if len(chunk) > 1 else 0
        b2 = chunk[2] if len(chunk) > 2 else 0
        n = (b0 << 16) | (b1 << 8) | b2
        out.append(alphabet[(n >> 18) & 0x3F])
        out.append(alphabet[(n >> 12) & 0x3F])
        out.append(alphabet[(n >> 6) & 0x3F] if len(chunk) > 1 else "=")
        out.append(alphabet[n & 0x3F] if len(chunk) > 2 else "=")
    return "".join(out)


def test_obfuscator_io_realistic_fixture() -> None:
    obf_js = (
        r"function _0x1234(){const _0xabc=['\x68\x74\x74\x70\x73://api.example.com','/api/v2/','auth/sign',"
        r"'signRequest','X-App-Sign','Authorization','0123456789abcdef','a1b2c3d4e5f60718293a4b5c6d7e8f90',"
        r"'encrypt','class'];_0x1234=function(){return _0xabc;};return _0x1234();}"
        r"function _0x5678(idx,unused){const arr=_0x1234();idx=idx-0x100;return arr[idx];}"
        r"function buildAuth(client,payload){const _0xget=_0x5678;"
        r"const endpoint=_0xget(0x100)+_0xget(0x101)+_0xget(0x102);"
        r"const relPath='/api/v2/'+'auth/'+'sign';"
        r"const key=CryptoJS.enc.Utf8.parse(_0xget(0x106));"
        r"const iv=CryptoJS.enc.Hex.parse(_0xget(0x107));"
        r"const sig=CryptoJS.AES[_0xget(0x108)](payload,key,{iv:iv}).toString();"
        r"const headers={};headers[_0xget(0x104)]=sig;headers[_0xget(0x105)]='Bearer '+sig;"
        r"client[_0xget(0x103)](endpoint,relPath,headers);return client[_0xget(0x109)];}"
    )

    res = deobfuscate_js_text(obf_js, beautify=True)

    assert isinstance(res, JsDeobfResult)
    assert isinstance(res.signals, JsBusinessSignals)
    assert res.original_size == len(obf_js)
    assert res.output_size == len(res.deobfuscated_code)
    assert res.derived_sample_sha256 is None

    assert res.string_arrays_resolved == 1
    assert res.strings_inlined == 10
    assert "string_escape_decoding" in res.transforms_applied
    assert "numeric_normalization" in res.transforms_applied
    assert "string_array_resolution" in res.transforms_applied
    assert "constant_string_folding" in res.transforms_applied
    assert "bracket_to_dot_normalization" in res.transforms_applied
    assert "beautify" in res.transforms_applied

    code = res.deobfuscated_code
    # Folded URL & relative endpoint
    assert '"https://api.example.com/api/v2/auth/sign"' in code
    assert "'/api/v2/auth/sign'" in code
    # Bracket-to-dot for valid identifiers; preserved for hyphenated header & reserved keyword
    assert "CryptoJS.AES.encrypt(" in code
    assert "client.signRequest(" in code
    assert 'headers["X-App-Sign"]' in code
    assert 'client["class"]' in code
    # Beautified multi-line indented output
    assert "\n  " in code

    # Extracted business signals
    assert "https://api.example.com/api/v2/auth/sign" in res.signals.endpoints
    assert "/api/v2/auth/sign" in res.signals.endpoints
    assert "X-App-Sign" in res.signals.headers
    assert "Authorization" in res.signals.headers
    assert "CryptoJS" in res.signals.crypto_hints
    assert "AES" in res.signals.crypto_hints
    assert "0123456789abcdef" in res.signals.key_iv_candidates
    assert "a1b2c3d4e5f60718293a4b5c6d7e8f90" in res.signals.key_iv_candidates


def test_rotation_fixed_count_and_parseint_checksum() -> None:
    # 1. Fixed-count rotation loop (push/shift 2 times: ['c', 'd', 'a', 'b'] -> ['a', 'b', 'c', 'd'])
    fixed_rot_js = (
        "const _0xarr=['c','d','https://pay.example.com/v1/checkout','X-Pay-Token'];"
        "(function(a,c){const r=function(n){while(--n){a.push(a.shift());}};r(++c);}(_0xarr,0x2));"
        "function send(h){h[_0xarr[0x1]]='ok';return _0xarr[0x0];}"
    )
    res_fixed = deobfuscate_js_text(fixed_rot_js, beautify=False)
    assert res_fixed.string_arrays_resolved == 1
    assert res_fixed.strings_inlined == 2
    assert "string_array_rotation" in res_fixed.transforms_applied
    assert '"https://pay.example.com/v1/checkout"' in res_fixed.deobfuscated_code
    assert '"X-Pay-Token"' in res_fixed.deobfuscated_code
    assert "https://pay.example.com/v1/checkout" in res_fixed.signals.endpoints
    assert "X-Pay-Token" in res_fixed.signals.headers

    # 2. obfuscator.io parseInt checksum stop-expression rotation
    # Target rotation r=2 makes arr[0]='100abc', arr[1]='200def', arr[2]='/api/v3/secret'
    # parseInt(get(0x100)) / 1 + parseInt(get(0x101)) / 2 == 100 + 100 == 200
    checksum_rot_js = (
        "function _0xtab(){const _0x1=['/api/v3/secret','unused','100abc','200def'];"
        "_0xtab=function(){return _0x1;};return _0xtab();}"
        "function _0xacc(a,b){const t=_0xtab();return _0xacc=function(c,d){c-=0x100;return t[c];},_0xacc(a,b);}"
        "(function(fn,target){const g=_0xacc,a=fn();"
        "while(!![]){try{const v=parseInt(g(0x100))/1+parseInt(g(0x101))/2;"
        "if(v===target)break;else a['push'](a['shift']());}catch(e){a['push'](a['shift']());}}}(_0xtab,0xc8));"
        "const url=_0xacc(0x102);"
    )
    res_chk = deobfuscate_js_text(checksum_rot_js, beautify=False)
    assert res_chk.string_arrays_resolved == 1
    assert res_chk.strings_inlined == 1
    assert "string_array_rotation" in res_chk.transforms_applied
    assert 'const url="/api/v3/secret";' in res_chk.deobfuscated_code
    assert "/api/v3/secret" in res_chk.signals.endpoints


def test_custom_base64_accessor_and_forwarding_wrapper() -> None:
    enc_ep = _encode_obf_b64("/api/v2/miniapp/login")
    enc_hdr = _encode_obf_b64("X-Mini-Signature")
    js = (
        f"const _0xlist=['{enc_ep}','{enc_hdr}'];"
        "function _0xdec(i){i=i-0x20;let s=_0xlist[i];"
        "const alpha='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';"
        "return decode(s,alpha);}"
        "function _0xwrap(a,b){return _0xdec(b-0x10);}"
        "const p=_0xwrap(0,0x30);const hdr=_0xdec(0x21);"
    )
    res = deobfuscate_js_text(js, beautify=False)
    assert res.string_arrays_resolved == 1
    assert res.strings_inlined == 2
    assert "string_array_base64" in res.transforms_applied
    assert 'const p="/api/v2/miniapp/login";' in res.deobfuscated_code
    assert 'const hdr="X-Mini-Signature";' in res.deobfuscated_code
    assert "/api/v2/miniapp/login" in res.signals.endpoints
    assert "X-Mini-Signature" in res.signals.headers


def test_lexical_safety_escapes_numbers_regex_and_for_loops() -> None:
    js = (
        r'const raw="\\x41 \x42 \u0043 \u{44}";'
        r"const re=/0x1a\/foo[\/]bar/gi;"
        r"const tpl=`keep 0x10 and \x41 ${a}`;"
        r"const arrIdx=buf[0x10+0x5]+buf[10-3];"
        r'const strNum="a"+1+2;'
        r"const chain=obj['alpha']['beta'];"
        r"for(let i=0;i<0o10;i++){/* 0x20 */ sum+=i;}"
    )
    res = deobfuscate_js_text(js, beautify=True)
    code = res.deobfuscated_code

    # Escaped backslash stays literal \\x41 while real escapes decode
    assert r'"\\x41 B C D"' in code
    # Regex literal untouched
    assert "/0x1a\\/foo[\\/]bar/gi" in code
    # Template literal untouched
    assert r"`keep 0x10 and \x41 ${a}`" in code
    # Hex/octal normalized & safe index folding
    assert "buf[21]+buf[7]" in code
    assert "i<8;" in code
    # Comment untouched
    assert "/* 0x20 */" in code
    # String + number concat NOT mis-folded into "a"+3
    assert '"a"+1+2' in code
    # Chained bracket-to-dot
    assert "obj.alpha.beta" in code
    # `for` header semicolons kept on a single line
    assert "for(let i=0; i<8; i++) {" in code


def test_signals_wasm_crypto_suspicious_and_file_truncation(tmp_path: Path) -> None:
    js = (
        "const ws='wss://rt.example.org/ws/stream';\n"
        "const wasmUrl='/static/signer.wasm';\n"
        "async function init(buf){\n"
        "  const inst=await WebAssembly.instantiate(buf,{});\n"
        "  const sub=window.crypto.subtle;\n"
        "  const smKey='sm4SecretKey1234';\n"
        "  const digest=SM4.encrypt(smKey);\n"
        "  const dyn=new Function('return '+atob('MQ=='));\n"
        "  eval('void 0');\n"
        "  return {inst,sub,digest,dyn};\n"
        "}\n"
        "// padding " + ("x" * 500) + "\n"
        "const tailUrl='https://tail.example.org/api/v4/report';\n"
    )
    js_path = tmp_path / "miniapp_bundle.js"
    js_path.write_text(js, encoding="utf-8")

    res = deobfuscate_js_file(js_path, beautify=True, max_output_chars=250)
    assert res.output_size == 250
    assert len(res.deobfuscated_code) == 250
    assert "truncated" in res.transforms_applied

    # Signals extracted from FULL deobfuscated text even when output is truncated
    assert "wss://rt.example.org/ws/stream" in res.signals.endpoints
    assert "https://tail.example.org/api/v4/report" in res.signals.endpoints
    assert "WebAssembly.instantiate" in res.signals.wasm_references
    assert "/static/signer.wasm" in res.signals.wasm_references
    assert "crypto.subtle" in res.signals.crypto_hints
    assert "SM4" in res.signals.crypto_hints
    assert "sm4SecretKey1234" in res.signals.key_iv_candidates
    assert "eval" in res.signals.suspicious_calls
    assert "Function" in res.signals.suspicious_calls
    assert "atob" in res.signals.suspicious_calls


def test_resilience_against_malformed_and_non_js_inputs(tmp_path: Path) -> None:
    malformed_samples = [
        "",
        "   \n\t  ",
        'const x = "unterminated string with \\x41',
        "/* unterminated comment with [ { (",
        "const r = /unterminated[regex",
        "const t = `unterminated ${template",
        "}" * 200 + "(" * 200 + "[" * 200,
        "<html><body><h1>Not JS</h1></body></html>",
        '{"json_key": "0x1234", "arr": [1, 2, 3]}',
        "def python_fn(x):\n    return x + 1\n",
        "\x00\x01\x02\x7fELF binary garbage 0x41",
    ]
    for sample in malformed_samples:
        res = deobfuscate_js_text(sample, beautify=True)
        assert isinstance(res, JsDeobfResult)
        assert res.original_size == len(sample)
        assert res.output_size == len(res.deobfuscated_code)

    bin_path = tmp_path / "binary.bin"
    bin_path.write_bytes(b"\x7fELF\x00\xff\xfe\xfd" * 64)
    res_bin = deobfuscate_js_file(bin_path, beautify=True)
    assert isinstance(res_bin, JsDeobfResult)
    assert res_bin.output_size == len(res_bin.deobfuscated_code)
