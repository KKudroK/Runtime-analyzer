"""Family identification from captured metadata and owned function exports.

No target path is opened and no name/path hint is promoted to a claim. Every
registered family is checked, including after another family has matched.
"""
from __future__ import annotations

import json
import re
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any

GO_MAGIC = b"\xff Go buildinf:"
MAX_METADATA_SCAN = 4 << 20
GO_VERSION = re.compile(r"go\d+\.\d+(?:\.\d+)?(?:(?:rc|beta)\d+)?")


@lru_cache(maxsize=1)
def _rules() -> tuple[dict[str, Any], ...]:
    document = json.loads((Path(__file__).parent / "data" / "families.json").read_text(encoding="utf-8"))
    return tuple(document["plugins"])


FAMILY_PLUGINS = _rules()


def _eligible(symbol: dict[str, Any], *, function: bool = True) -> bool:
    return bool(symbol.get("defined") and symbol.get("stored") and symbol.get("address_in_module")
                and 0 < symbol.get("section_index", 0) < 0xFF00
                and (not function or symbol.get("symbol_type") == 2))


def score_symbol_sets(module: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Pure scoring for independent negative calibration; never reads a Core."""
    names = {s["name"] for s in module.get("symbols", []) if _eligible(s)}
    object_names = {s["name"] for s in module.get("symbols", [])
                    if _eligible(s, function=False) and s.get("symbol_type") == 1}
    scores = {}
    for rule in _rules():
        grouped = {group: sorted(n for n in names if re.fullmatch(pattern, n))
                   for group, pattern in rule["groups"].items()}
        matched = sorted({name for values in grouped.values() for name in values})
        scores[rule["family"]] = {
            "matched": len(matched), "matched_names": matched, "minimum": rule["minimum"],
            "anchor_groups_met": [name for name, values in grouped.items() if values],
            "anchor_groups_required": rule["groups_required"], "groups": grouped,
            "object_anchors_met": sorted(object_names & set(rule.get("required_objects", []))),
            "object_anchors_required": rule.get("required_objects", []),
        }
    return scores


def _threshold(family: str, default: int, thresholds: dict[str, Any] | None) -> int:
    value = (thresholds or {}).get(family, default)
    if isinstance(value, dict):
        value = value.get("minimum", default)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"Invalid symbol threshold for {family}")
    return max(default, value)


def _location(core: Any, address: int, raw: bytes, kind: str) -> dict[str, Any]:
    return core.loc(va=address, length=len(raw), raw=raw, kind=kind)


def _py_version(raw: bytes) -> str:
    value = int.from_bytes(raw, "little")
    major, minor, micro = (value >> 24) & 255, (value >> 16) & 255, (value >> 8) & 255
    stage, serial = (value >> 4) & 15, value & 15
    if value >> 32 or major not in (2, 3) or minor > 99 or micro > 99 or stage not in (10, 11, 12, 15):
        raise ValueError("Invalid Py_Version encoding")
    if stage == 15 and serial:
        raise ValueError("Invalid final Py_Version serial")
    suffix = {10: "a", 11: "b", 12: "rc", 15: ""}[stage]
    return f"{major}.{minor}.{micro}" + (f"{suffix}{serial}" if suffix else "")


def _go_buildinfo(core: Any, address: int) -> dict[str, Any]:
    header = core.va(address, 32)
    if header[:14] != GO_MAGIC or address % 16 or header[14] not in (4, 8) or header[15] & ~3:
        raise ValueError("Invalid Go buildinfo header")
    pointer_size, flags = header[14], header[15]
    if pointer_size != core.word:
        raise ValueError("Go metadata pointer size differs from Core")
    if flags & 2:
        # Decode bounded length prefixes without reading a whole package list.
        # Large real Go module metadata is common and not a malformed header.
        def length_at(at: int, maximum: int) -> tuple[int, int]:
            number = 0
            for count in range(10):
                value = core.va(address + at + count, 1)[0]
                number |= (value & 127) << (7 * count)
                if not value & 128:
                    if number > maximum:
                        raise ValueError("Go metadata length exceeds budget")
                    return number, at + count + 1
            raise ValueError("Unterminated Go metadata length")
        length, at = length_at(32, 256)
        version_raw = core.va(address + at, length)
        module_length, module_at = length_at(at + length, 1 << 20)
        version = version_raw.decode("ascii")
        if not GO_VERSION.fullmatch(version):
            raise ValueError("Unsupported Go version syntax")
        prefix = core.va(address, at + length)
        evidence = [_location(core, address, prefix, "go.buildinfo.inline_version")]
        if module_length:
            if module_length < 33:
                raise ValueError("Invalid Go module framing length")
            ending_address = address + module_at + module_length - 17
            ending = core.va(ending_address, 17)
            if ending[0] != 10:
                raise ValueError("Invalid Go module framing")
            evidence.append(_location(core, ending_address, ending, "go.buildinfo.module_framing"))
    else:
        endian = ">" if flags & 1 else "<"
        fmt = endian + ("I" if pointer_size == 4 else "Q")
        string_header = struct.unpack_from(fmt, header, 16)[0]
        pointers = core.va(string_header, pointer_size * 2)
        string_address, length = struct.unpack(endian + ("II" if pointer_size == 4 else "QQ"), pointers)
        if not 0 < length <= 256:
            raise ValueError("Invalid Go version string length")
        text = core.va(string_address, length)
        version = text.decode("ascii")
        if not GO_VERSION.fullmatch(version):
            raise ValueError("Unsupported Go version syntax")
        evidence = [_location(core, address, header, "go.buildinfo.header"),
                    _location(core, string_header, pointers, "go.version.string_header"),
                    _location(core, string_address, text, "go.version.string")]
    return {"family": "go", "kind": "go_buildinfo", "version": version, "scope": "implementation",
            "evidence": evidence, "semantic_status": "metadata_not_initialization"}


def _go_pc_header(core: Any, address: int) -> dict[str, Any]:
    if (core.bits, core.endian) != (64, "<"):
        raise ValueError("Go pcHeader reader supports ELF64 little endian")
    raw = core.va(address, 72)
    magic = struct.unpack_from("<I", raw)[0]
    if magic not in (0xFFFFFFF0, 0xFFFFFFF1) or raw[4:6] != b"\0\0" or raw[6] not in (1, 2, 4) or raw[7] != 8:
        raise ValueError("Invalid Go pcHeader")
    nfunc, nfiles, text, names, cu, files, pctab, pcln = struct.unpack_from("<8Q", raw, 8)
    if not (0 < nfunc <= 2_000_000 and 0 < nfiles <= 2_000_000 and 72 <= names <= cu <= files <= pctab <= pcln < 1 << 30):
        raise ValueError("Invalid Go table bounds")
    def executable(value: int) -> bool:
        return any(s["flags"] & 1 and s["va"] <= value < s["va"] + s["memsz"] for s in core.loads)
    if not executable(text):
        raise ValueError("Go textStart is not executable")
    count = min(nfunc, 8)
    table = core.va(address + pcln, count * 8)
    previous = -1
    for index in range(count):
        entry, offset = struct.unpack_from("<II", table, index * 8)
        if entry < previous or not nfunc * 8 <= offset <= 1 << 30 or not executable(text + entry):
            raise ValueError("Invalid Go function entry")
        entry_again, name_offset = struct.unpack("<Ii", core.va(address + pcln + offset, 8))
        if entry != entry_again or not 0 <= name_offset < cu - names:
            raise ValueError("Invalid Go function/name linkage")
        name = core.read_cstring(address + names + name_offset, 256)
        if not name or any(x < 32 or x >= 127 for x in name):
            raise ValueError("Invalid Go function name")
        previous = entry
    return {"family": "go", "kind": "go_pc_header", "version": None, "scope": "implementation",
            "layout_hint": "go1.20+" if magic == 0xFFFFFFF1 else "go1.18",
            "evidence": [_location(core, address, raw, "go.pc_header"),
                         _location(core, address + pcln, table, "go.function_table.sample")],
            "semantic_status": "metadata_not_initialization"}


def _metadata_chunks(core: Any, module: dict[str, Any]):
    """Bounded module-owned, non-executable captured bytes, writable first."""
    budget = MAX_METADATA_SCAN
    seen = set()
    headers = sorted((p for p in module.get("phdrs", []) if p["type"] == 1 and not p["flags"] & 1),
                     key=lambda p: not bool(p["flags"] & 2))
    for header in headers:
        low, high = module["bias"] + header["va"], module["bias"] + header["va"] + header["memsz"]
        for segment in core.loads:
            start, end = max(low, segment["va"]), min(high, segment["va"] + segment["filesz"])
            if start >= end or (start, end) in seen:
                continue
            seen.add((start, end))
            while start < end and budget:
                size = min(256 << 10, end - start, budget)
                raw = core.va(start, size)
                yield start, raw
                budget -= size
                start += max(1, size - 72) if start + size < end else size
            if not budget:
                return


def _metadata(core: Any, module: dict[str, Any]) -> tuple[list, list]:
    rows = {s["name"]: s for s in module.get("symbols", []) if _eligible(s, function=False)}
    claims, rejected = [], []
    version_symbol = rows.get("Py_Version")
    if version_symbol and version_symbol.get("symbol_type") == 1 and version_symbol.get("size") in (4, 8):
        try:
            raw = core.va(version_symbol["address"], version_symbol["size"])
            value = _py_version(raw if core.endian == "<" else raw[::-1])
            # A numeric object alone is insufficient. A separate owned CPython
            # API function is required, but missing root bytes must not erase
            # an otherwise observed version needed by the layout selector.
            python_api = score_symbol_sets(module)["cpython"]["matched"]
            if python_api:
                claims.append({"family": "cpython", "kind": "cpython_py_version", "version": value,
                               "scope": "implementation", "evidence": list(version_symbol.get("evidence", [])) +
                               [_location(core, version_symbol["address"], raw, "cpython.Py_Version")],
                               "semantic_status": "metadata_not_initialization"})
        except (ValueError, OSError, UnicodeError) as error:
            rejected.append({"family": "cpython", "kind": "Py_Version", "reason": str(error)})
    root = rows.get("_PyRuntime")
    if root:
        try:
            prefix = core.va(root["address"], 24)
            if prefix[:8] == b"xdebugpy":
                value = _py_version(prefix[8:16])
                free_threaded = int.from_bytes(prefix[16:24], "little")
                if not value.startswith("3.13.") or free_threaded not in (0, 1):
                    raise ValueError("Unsupported CPython debug-offset header")
                claims.append({"family": "cpython", "kind": "cpython_debug_offsets_header", "version": value,
                               "scope": "implementation", "free_threaded": bool(free_threaded),
                               "evidence": [_location(core, root["address"], prefix, "cpython.debug_offsets.header")],
                               "semantic_status": "metadata_header_not_layout_validation"})
        except (ValueError, OSError, UnicodeError) as error:
            rejected.append({"family": "cpython", "kind": "debug_offsets", "reason": str(error)})
    seen = set()
    for address, raw in _metadata_chunks(core, module):
        for needle, reader in ((GO_MAGIC, _go_buildinfo), (b"\xf1\xff\xff\xff\0\0", _go_pc_header),
                               (b"\xf0\xff\xff\xff\0\0", _go_pc_header)):
            cursor = 0
            while len(seen) < 32:
                index = raw.find(needle, cursor)
                if index < 0:
                    break
                cursor = index + 1
                target = address + index
                if target in seen:
                    continue
                seen.add(target)
                try:
                    claims.append(reader(core, target))
                except (ValueError, OSError, UnicodeError, struct.error) as error:
                    rejected.append({"family": "go", "kind": reader.__name__, "address": target, "reason": str(error)})
    return claims, rejected[:32]


def identify_families(core: Any, module: dict[str, Any], thresholds: dict[str, Any] | None = None) -> dict[str, Any]:
    scores = score_symbol_sets(module)
    claims, checks = [], []
    eligible = {s["name"]: s for s in module.get("symbols", []) if _eligible(s)}
    for rule in _rules():
        family = rule["family"]
        score = scores[family]
        minimum = _threshold(family, rule["minimum"], thresholds)
        object_anchors = set(score["object_anchors_required"]) <= set(score["object_anchors_met"])
        matched = (score["matched"] >= minimum and len(score["anchor_groups_met"]) >= rule["groups_required"]
                   and object_anchors)
        checks.append({"family": family, "unit": "symbol_set", "status": "run", "matched": matched,
                       "count": score["matched"], "minimum": minimum, "names": score["matched_names"],
                       "anchor_groups_met": score["anchor_groups_met"], "anchor_groups_required": rule["groups_required"],
                       "object_anchors_met": score["object_anchors_met"], "object_anchors_required": score["object_anchors_required"]})
        if matched:
            evidence = [e for name in score["matched_names"][:16] for e in eligible[name].get("evidence", [])]
            evidence.extend(e for s in module.get("symbols", []) if s["name"] in score["object_anchors_met"] for e in s.get("evidence", []))
            claims.append({"family": family, "kind": "defined_function_symbol_set", "plugin_kind": rule["kind"],
                           "precision": rule.get("precision", "implementation"),
                           "matched": score["matched"], "minimum": minimum, "names": score["matched_names"],
                           "evidence": evidence, "semantic_status": "implementation_api_not_initialization"})
    metadata, rejected = _metadata(core, module)
    claims.extend(metadata)
    for family in (rule["family"] for rule in _rules()):
        checks.append({"family": family, "unit": "metadata", "status": "run" if family in ("cpython", "go") else "not_supported",
                       "matched": any(c["family"] == family for c in metadata)})
    families = sorted({c["family"] for c in claims})
    relationships = []
    if "luajit" in families and "lua" in families:
        families.remove("lua")
        relationships.append({"family": "lua", "relation": "compatible_api", "implementation": "luajit"})
        for claim in claims:
            if claim["family"] == "lua":
                claim["accepted_as_implementation"] = False
                claim["reason"] = "Lua API is also provided by the identified LuaJIT implementation"
    if "pypy" in families and "cpython" in families:
        # PyPy compatibility APIs can expose CPython-like exports. Preserve the
        # overlap for audit; do not send this module to a CPython layout reader.
        families.remove("cpython")
        relationships.append({"family": "cpython", "relation": "compatible_api", "implementation": "pypy"})
        for claim in claims:
            if claim["family"] == "cpython":
                claim["accepted_as_implementation"] = False
                claim["reason"] = "PyPy implementation exports take precedence over its CPython compatibility API"
    hints = []
    for value in re.findall(r"(?<!\d)(\d+\.\d+(?:\.\d+)?)(?!\d)", module.get("path") or "")[:8]:
        hints.append({"value": value, "source": "module_path", "role": "untrusted_order_only"})
    versions = [dict(c) for c in metadata if c.get("version")]
    return {"families": families, "claims": claims, "checks": checks, "conflict": len(families) > 1,
            "relationships": relationships, "version_observations": versions, "hints": hints,
            "metadata_rejections": rejected, "symbol_scores": scores,
            "scope": "captured implementation evidence; runtime initialization is evaluated separately"}
