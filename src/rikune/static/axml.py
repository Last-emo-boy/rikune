"""Pure-Python Android Binary AndroidManifest.xml (AXML) decoder."""

from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape, quoteattr

from pydantic import BaseModel, Field

# Android ResChunk_header types
RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# ResStringPool flags
_UTF8_FLAG = 0x00000100

# Res_value data types
TYPE_NULL = 0x00
TYPE_REFERENCE = 0x01
TYPE_ATTRIBUTE = 0x02
TYPE_STRING = 0x03
TYPE_FLOAT = 0x04
TYPE_DIMENSION = 0x05
TYPE_FRACTION = 0x06
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_FIRST_COLOR_INT = 0x1C
TYPE_LAST_COLOR_INT = 0x1F

_MAX_APK_MANIFEST_BYTES = 32 * 1024 * 1024
_MAX_STRING_COUNT = 1_000_000
_MAX_ATTR_COUNT = 4096
_MAX_XML_PREVIEW_CHARS = 65_536

_ANDROID_NS = "http://schemas.android.com/apk/res/android"

# Fallback map from Android public resource IDs to canonical attribute names
_RESOURCE_ID_NAMES: dict[int, str] = {
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x01010018: "authorities",
    0x01010027: "scheme",
    0x01010028: "host",
    0x01010029: "port",
    0x0101002A: "path",
    0x0101002B: "pathPrefix",
    0x0101002C: "pathPattern",
    0x0101020C: "minSdkVersion",
    0x0101021B: "versionCode",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
}

_COMPONENT_TAGS: dict[str, str] = {
    "activity": "activities",
    "activity-alias": "activities",
    "service": "services",
    "receiver": "receivers",
    "provider": "providers",
}


class AndroidManifestInfo(BaseModel):
    package: str | None = None
    version_name: str | None = None
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    application_name: str | None = None
    debuggable: bool = False
    permissions: list[str] = Field(default_factory=list)
    activities: list[dict[str, Any]] = Field(default_factory=list)
    services: list[dict[str, Any]] = Field(default_factory=list)
    receivers: list[dict[str, Any]] = Field(default_factory=list)
    providers: list[dict[str, Any]] = Field(default_factory=list)
    deep_links: list[str] = Field(default_factory=list)
    xml_preview: str = ""


def _read_utf8_len(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos >= end:
        raise ValueError("Truncated UTF-8 string length in AXML string pool")
    first = data[pos]
    pos += 1
    if first & 0x80:
        if pos >= end:
            raise ValueError("Truncated 2-byte UTF-8 string length in AXML string pool")
        second = data[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_utf16_len(data: bytes, pos: int, end: int) -> tuple[int, int]:
    if pos + 2 > end:
        raise ValueError("Truncated UTF-16 string length in AXML string pool")
    first = int(struct.unpack_from("<H", data, pos)[0])
    pos += 2
    if first & 0x8000:
        if pos + 2 > end:
            raise ValueError("Truncated 4-byte UTF-16 string length in AXML string pool")
        second = int(struct.unpack_from("<H", data, pos)[0])
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _parse_string_pool(data: bytes, chunk_start: int, header_size: int, chunk_size: int) -> list[str]:
    chunk_end = chunk_start + chunk_size
    if header_size < 28 or chunk_size < 28 or chunk_end > len(data):
        raise ValueError("Invalid or truncated AXML string pool header")

    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<5I", data, chunk_start + 8
    )
    if string_count > _MAX_STRING_COUNT:
        raise ValueError(f"Unreasonable AXML string count: {string_count}")

    offsets_start = chunk_start + header_size
    offsets_end = offsets_start + string_count * 4
    if offsets_end > chunk_end:
        raise ValueError("Truncated AXML string pool offset table")

    is_utf8 = bool(flags & _UTF8_FLAG)
    data_base = chunk_start + strings_start
    if string_count > 0 and (data_base < offsets_end or data_base > chunk_end):
        raise ValueError("Invalid AXML string pool data offset")

    strings: list[str] = []
    for i in range(string_count):
        rel_off = int(struct.unpack_from("<I", data, offsets_start + i * 4)[0])
        pos = data_base + rel_off
        if pos < data_base or pos >= chunk_end:
            raise ValueError(f"Out-of-bounds AXML string offset at index {i}")
        if is_utf8:
            _utf16_chars, pos = _read_utf8_len(data, pos, chunk_end)
            utf8_bytes, pos = _read_utf8_len(data, pos, chunk_end)
            if pos + utf8_bytes > chunk_end:
                raise ValueError(f"Truncated UTF-8 string payload at index {i}")
            raw = data[pos : pos + utf8_bytes]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_utf16_len(data, pos, chunk_end)
            byte_len = char_len * 2
            if pos + byte_len > chunk_end:
                raise ValueError(f"Truncated UTF-16LE string payload at index {i}")
            raw = data[pos : pos + byte_len]
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return strings


def _get_string(strings: list[str], idx: int) -> str:
    if 0 <= idx < len(strings):
        return strings[idx]
    return ""


def _decode_attr_value(
    data_type: int,
    raw_u32: int,
    raw_value_idx: int,
    strings: list[str],
) -> tuple[Any, str]:
    """Return (typed_python_value, xml_display_string)."""
    if data_type == TYPE_STRING:
        text = _get_string(strings, raw_u32)
        if not text and raw_value_idx >= 0:
            text = _get_string(strings, raw_value_idx)
        return text, text
    if data_type == TYPE_INT_DEC:
        signed = struct.unpack("<i", struct.pack("<I", raw_u32))[0]
        return int(signed), str(signed)
    if data_type == TYPE_INT_HEX:
        return int(raw_u32), f"0x{raw_u32:x}"
    if data_type == TYPE_INT_BOOLEAN:
        val = raw_u32 != 0
        return val, "true" if val else "false"
    if data_type == TYPE_REFERENCE:
        text = f"@0x{raw_u32:08x}"
        return text, text
    if data_type == TYPE_ATTRIBUTE:
        text = f"?0x{raw_u32:08x}"
        return text, text
    if data_type == TYPE_FLOAT:
        fval = struct.unpack("<f", struct.pack("<I", raw_u32))[0]
        return float(fval), f"{fval:g}"
    if TYPE_FIRST_COLOR_INT <= data_type <= TYPE_LAST_COLOR_INT:
        text = f"#{raw_u32:08x}"
        return text, text
    if data_type == TYPE_NULL:
        if raw_value_idx >= 0:
            text = _get_string(strings, raw_value_idx)
            return text, text
        return None, ""
    if raw_value_idx >= 0:
        text = _get_string(strings, raw_value_idx)
        return text, text
    return int(raw_u32), f"0x{raw_u32:x}"


def _as_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1"):
            return True
        if low in ("false", "0"):
            return False
    return None


def _build_deep_link(attrs: dict[str, Any]) -> str | None:
    scheme = attrs.get("scheme")
    if not isinstance(scheme, str) or not scheme:
        return None
    host = attrs.get("host") if isinstance(attrs.get("host"), str) else ""
    port = attrs.get("port")
    port_str = f":{port}" if port is not None and str(port) != "" else ""
    path = (
        attrs.get("path")
        or attrs.get("pathPrefix")
        or attrs.get("pathPattern")
        or ""
    )
    path_str = str(path) if path else ""
    if host:
        return f"{scheme}://{host}{port_str}{path_str}"
    if path_str:
        return f"{scheme}://{path_str}"
    return f"{scheme}://"


def parse_axml_bytes(data: bytes) -> AndroidManifestInfo:
    """Decode Android Binary XML (AXML) bytes into an AndroidManifestInfo model."""
    if len(data) < 8:
        raise ValueError("Input too short to be an Android Binary XML document")

    root_type, root_header_size, root_size = struct.unpack_from("<HHI", data, 0)
    if root_type != RES_XML_TYPE:
        raise ValueError(f"Invalid AXML chunk type: 0x{root_type:04x} (expected 0x0003)")
    if root_header_size < 8 or root_size < root_header_size:
        raise ValueError("Invalid AXML root header dimensions")
    if root_size > len(data):
        raise ValueError(
            f"Truncated AXML document: header declares {root_size} bytes, got {len(data)}"
        )

    strings: list[str] = []
    resource_map: list[int] = []
    ns_uri_to_prefix: dict[str, str] = {_ANDROID_NS: "android"}

    info = AndroidManifestInfo()
    seen_permissions: set[str] = set()
    seen_deep_links: set[str] = set()

    # Tracking nested elements and component / intent-filter context
    elem_stack: list[str] = []
    current_component: dict[str, Any] | None = None
    in_intent_filter = False
    current_filter: dict[str, list[str]] | None = None

    xml_lines: list[str] = []
    xml_len = 0

    def append_xml(line: str) -> None:
        nonlocal xml_len
        if xml_len >= _MAX_XML_PREVIEW_CHARS:
            return
        remaining = _MAX_XML_PREVIEW_CHARS - xml_len
        chunk = line[:remaining]
        xml_lines.append(chunk)
        xml_len += len(chunk)

    pos = root_header_size
    end = root_size

    while pos + 8 <= end:
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if header_size < 8 or chunk_size < header_size:
            raise ValueError(
                f"Malformed AXML chunk at offset 0x{pos:x}: "
                f"type=0x{chunk_type:04x}, header={header_size}, size={chunk_size}"
            )
        chunk_end = pos + chunk_size
        if chunk_end > end:
            raise ValueError(
                f"Truncated AXML chunk at offset 0x{pos:x}: "
                f"chunk ends at 0x{chunk_end:x}, document ends at 0x{end:x}"
            )

        if chunk_type == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos, header_size, chunk_size)

        elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
            map_start = pos + header_size
            count = (chunk_end - map_start) // 4
            if count > 0:
                resource_map = list(struct.unpack_from(f"<{count}I", data, map_start))

        elif chunk_type == RES_XML_START_NAMESPACE_TYPE:
            ext = pos + header_size
            if ext + 8 <= chunk_end:
                prefix_idx, uri_idx = struct.unpack_from("<ii", data, ext)
                prefix = _get_string(strings, prefix_idx)
                uri = _get_string(strings, uri_idx)
                if uri and prefix:
                    ns_uri_to_prefix[uri] = prefix

        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            ext = pos + header_size
            if ext + 20 > chunk_end:
                raise ValueError(f"Truncated AXML start element at offset 0x{pos:x}")
            (
                _elem_ns_idx,
                elem_name_idx,
                attr_start,
                attr_size,
                attr_count,
                _id_idx,
                _class_idx,
                _style_idx,
            ) = struct.unpack_from("<iiHHHHHH", data, ext)
            if attr_count > _MAX_ATTR_COUNT:
                raise ValueError(f"Unreasonable AXML attribute count: {attr_count}")
            if attr_count > 0 and attr_size < 20:
                raise ValueError(f"Invalid AXML attribute entry size: {attr_size}")

            tag_name = _get_string(strings, elem_name_idx)
            attrs_base = ext + attr_start
            if attr_count > 0 and attrs_base + attr_count * attr_size > chunk_end:
                raise ValueError(f"Truncated AXML attributes at offset 0x{pos:x}")

            attrs: dict[str, Any] = {}
            xml_attr_parts: list[str] = []

            for i in range(attr_count):
                a_off = attrs_base + i * attr_size
                a_ns_idx, a_name_idx, a_raw_idx = struct.unpack_from("<iii", data, a_off)
                _val_size, _res0, data_type, raw_u32 = struct.unpack_from("<HBBI", data, a_off + 12)

                attr_name = _get_string(strings, a_name_idx)
                if not attr_name and 0 <= a_name_idx < len(resource_map):
                    attr_name = _RESOURCE_ID_NAMES.get(resource_map[a_name_idx], "")
                if not attr_name:
                    attr_name = f"attr_{a_name_idx}"

                typed_val, display_val = _decode_attr_value(
                    data_type, raw_u32, a_raw_idx, strings
                )
                attrs[attr_name] = typed_val

                ns_uri = _get_string(strings, a_ns_idx) if a_ns_idx >= 0 else ""
                prefix = ns_uri_to_prefix.get(ns_uri, "")
                qualified = f"{prefix}:{attr_name}" if prefix else attr_name
                xml_attr_parts.append(f"{qualified}={quoteattr(display_val)}")

            indent = "  " * len(elem_stack)
            if xml_attr_parts:
                append_xml(f"{indent}<{tag_name} {' '.join(xml_attr_parts)}>\n")
            else:
                append_xml(f"{indent}<{tag_name}>\n")

            # Semantic extraction
            if tag_name == "manifest":
                if isinstance(attrs.get("package"), str):
                    info.package = attrs["package"]
                if attrs.get("versionName") is not None:
                    info.version_name = str(attrs["versionName"])
                if "versionCode" in attrs:
                    info.version_code = _as_int(attrs["versionCode"])

            elif tag_name == "uses-sdk":
                if "minSdkVersion" in attrs:
                    info.min_sdk = _as_int(attrs["minSdkVersion"])
                if "targetSdkVersion" in attrs:
                    info.target_sdk = _as_int(attrs["targetSdkVersion"])

            elif tag_name in ("uses-permission", "uses-permission-sdk-23"):
                perm = attrs.get("name")
                if isinstance(perm, str) and perm and perm not in seen_permissions:
                    seen_permissions.add(perm)
                    info.permissions.append(perm)

            elif tag_name == "application":
                app_name = attrs.get("name")
                if isinstance(app_name, str) and app_name:
                    info.application_name = app_name
                dbg = _as_bool(attrs.get("debuggable"))
                if dbg is not None:
                    info.debuggable = dbg

            elif tag_name in _COMPONENT_TAGS:
                comp: dict[str, Any] = {
                    "name": str(attrs.get("name", "")),
                }
                exported = _as_bool(attrs.get("exported"))
                if exported is not None:
                    comp["exported"] = exported
                if isinstance(attrs.get("permission"), str) and attrs["permission"]:
                    comp["permission"] = attrs["permission"]
                if isinstance(attrs.get("authorities"), str) and attrs["authorities"]:
                    comp["authorities"] = attrs["authorities"]
                if isinstance(attrs.get("targetActivity"), str) and attrs["targetActivity"]:
                    comp["target_activity"] = attrs["targetActivity"]
                target_list: list[dict[str, Any]] = getattr(info, _COMPONENT_TAGS[tag_name])
                target_list.append(comp)
                current_component = comp

            elif tag_name == "intent-filter" and current_component is not None:
                in_intent_filter = True
                current_filter = {"actions": [], "categories": [], "data": []}

            elif in_intent_filter and current_filter is not None:
                if tag_name == "action":
                    act_name = attrs.get("name")
                    if isinstance(act_name, str) and act_name:
                        current_filter["actions"].append(act_name)
                elif tag_name == "category":
                    cat_name = attrs.get("name")
                    if isinstance(cat_name, str) and cat_name:
                        current_filter["categories"].append(cat_name)
                elif tag_name == "data":
                    deep_link = _build_deep_link(attrs)
                    if deep_link:
                        current_filter["data"].append(deep_link)
                        if deep_link not in seen_deep_links:
                            seen_deep_links.add(deep_link)
                            info.deep_links.append(deep_link)

            elem_stack.append(tag_name)

        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            ext = pos + header_size
            tag_name = ""
            if ext + 8 <= chunk_end:
                _end_ns_idx, end_name_idx = struct.unpack_from("<ii", data, ext)
                tag_name = _get_string(strings, end_name_idx)
            if elem_stack:
                popped = elem_stack.pop()
                if not tag_name:
                    tag_name = popped
            indent = "  " * len(elem_stack)
            if tag_name:
                append_xml(f"{indent}</{tag_name}>\n")

            if tag_name == "intent-filter" and in_intent_filter:
                if current_component is not None and current_filter is not None:
                    filters = current_component.setdefault("intent_filters", [])
                    filters.append(current_filter)
                in_intent_filter = False
                current_filter = None
            elif tag_name in _COMPONENT_TAGS:
                current_component = None
                in_intent_filter = False
                current_filter = None

        elif chunk_type == RES_XML_CDATA_TYPE:
            ext = pos + header_size
            if ext + 4 <= chunk_end:
                cdata_idx = int(struct.unpack_from("<i", data, ext)[0])
                text = _get_string(strings, cdata_idx)
                if text:
                    indent = "  " * len(elem_stack)
                    append_xml(f"{indent}{escape(text)}\n")

        pos = chunk_end

    info.xml_preview = "".join(xml_lines).rstrip("\n")
    return info


def parse_apk_manifest(path: Path) -> AndroidManifestInfo:
    """Extract and decode AndroidManifest.xml from an Android APK archive."""
    if not path.is_file():
        raise FileNotFoundError(f"APK file not found: {path}")
    try:
        with zipfile.ZipFile(path, "r") as zf:
            try:
                manifest_info = zf.getinfo("AndroidManifest.xml")
            except KeyError as exc:
                raise FileNotFoundError(f"AndroidManifest.xml not found in APK: {path}") from exc
            if manifest_info.file_size > _MAX_APK_MANIFEST_BYTES:
                raise ValueError(
                    f"AndroidManifest.xml exceeds maximum size ({manifest_info.file_size} bytes)"
                )
            raw = zf.read(manifest_info)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid APK archive: {path}") from exc

    return parse_axml_bytes(raw)
