"""Bounded layout-readiness probes, without specialized object recovery.

A connected layout proves only the documented pointer relationships observed
in this Core. It is not a guarantee about unvisited fields or arbitrary builds.
"""
from __future__ import annotations

import struct
from typing import Any

from .profiles import DEBUG_OFFSET_BYTES, DEBUG_OFFSET_FIELDS, DEBUG_OFFSET_SOURCE, STATIC_PROFILES

MAX_READ_BYTES = 2 << 20
MAX_EVIDENCE = 1024
MAX_INTERPRETERS = 16
MAX_THREADS = 128
MAX_FRAMES = 32
TRACE_REFS_EXPORTS = {"PyModule_Create2TraceRefs", "PyModule_FromDefAndSpec2TraceRefs"}


class LayoutMismatch(ValueError):
    def __init__(self, message: str, reason: str = "no_layout_match"):
        super().__init__(message)
        self.reason = reason


class _Reader:
    def __init__(self, core: Any):
        self.core = core
        self.evidence: list[dict[str, Any]] = []
        self.cache: dict[tuple[int, int], bytes] = {}
        self.bytes_read = 0

    def read(self, address: int, size: int, kind: str) -> bytes:
        key = (address, size)
        if key in self.cache:
            return self.cache[key]
        if size < 0 or self.bytes_read + size > MAX_READ_BYTES:
            raise LayoutMismatch("Layout byte budget exhausted", "budget_exhausted")
        try:
            raw = self.core.va(address, size)
        except (ValueError, OSError, EOFError) as error:
            raise LayoutMismatch(f"Captured bytes unavailable at {address:#x}: {error}", "bytes_missing") from error
        if len(raw) != size:
            raise LayoutMismatch("Short captured-memory read", "bytes_missing")
        self.bytes_read += size
        self.cache[key] = raw
        cursor, used = address, 0
        while used < size:
            segment = next((s for s in self.core.loads if s["va"] <= cursor < s["va"] + s["filesz"]), None)
            if segment is None:
                raise LayoutMismatch("Evidence crosses missing captured bytes", "bytes_missing")
            take = min(size - used, segment["va"] + segment["filesz"] - cursor)
            if len(self.evidence) < MAX_EVIDENCE:
                self.evidence.append(self.core.loc(va=cursor, length=take, raw=raw[used:used + take], kind=kind))
            used += take
            cursor += take
        return raw

    def integer(self, address: int, size: int = 8, signed: bool = False, kind: str = "layout.field") -> int:
        return int.from_bytes(self.read(address, size, kind), "little", signed=signed)

    def pointer(self, address: int, *, nullable: bool = False, alignment: int = 8) -> int:
        value = self.integer(address)
        if value == 0 and nullable:
            return 0
        if not value or value % alignment or value >= 1 << 63:
            raise LayoutMismatch("Null, misaligned or non-user pointer")
        self.read(value, 1, "layout.pointer_target")
        return value

    def text(self, address: int, limit: int = 64) -> str:
        raw = bytearray()
        for index in range(limit):
            value = self.read(address + index, 1, "layout.type_name")
            if value == b"\0":
                try:
                    return raw.decode("ascii")
                except UnicodeError as error:
                    raise LayoutMismatch("Non-ASCII type name") from error
            raw.extend(value)
        raise LayoutMismatch("Type name is not terminated inside the bound")


def _symbols(module: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {s["name"]: s for s in module.get("symbols", []) if s.get("defined") and s.get("stored")
            and s.get("address_in_module") and 0 < s.get("section_index", 0) < 0xFF00}


def _validate_types(reader: _Reader, symbols: dict, offsets: dict) -> None:
    required = {"PyType_Type": "type", "PyDict_Type": "dict", "PyCode_Type": "code", "PyUnicode_Type": "str"}
    if any(name not in symbols for name in required):
        raise LayoutMismatch("Required independently exported built-in type symbols are unavailable")
    metatype = symbols["PyType_Type"]["address"]
    for name, expected in required.items():
        address = symbols[name]["address"]
        if reader.pointer(address + offsets["object_type"]) != metatype:
            raise LayoutMismatch("Built-in type/metatype pointer mismatch")
        if reader.text(reader.pointer(address + offsets["type_name"], alignment=1)) != expected:
            raise LayoutMismatch("Built-in type name does not match the independently resolved export")
        if "type_basicsize" in offsets:
            size = reader.integer(address + offsets["type_basicsize"], signed=True)
            if not 16 <= size <= 1 << 20:
                raise LayoutMismatch("Implausible built-in type basic size")


def _frame(reader: _Reader, address: int, offsets: dict, symbols: dict, allow_cstack: bool = False) -> dict | None:
    seen = set()
    while address:
        if address in seen or len(seen) >= MAX_FRAMES or address % 8:
            raise LayoutMismatch("Frame list cycle, bound or alignment mismatch")
        seen.add(address)
        owner = reader.integer(address + offsets["frame_owner"], 1)
        if owner == 3 and allow_cstack:
            address = reader.pointer(address + offsets["frame_previous"], nullable=True)
            continue
        if owner not in (0, 1, 2):
            raise LayoutMismatch("Unsupported interpreter-frame owner")
        code = reader.pointer(address + offsets["frame_code"])
        if reader.pointer(code + offsets["object_type"]) != symbols["PyCode_Type"]["address"]:
            raise LayoutMismatch("Frame executable does not point to an independently resolved code type")
        return {"address": address, "code_address": code, "owner": owner}
    return None


def _static_graph(reader: _Reader, root: int, symbols: dict, profile: dict) -> dict:
    offsets = profile["offsets"]
    if reader.integer(root + offsets["runtime_initialized"], 4) != 1:
        raise LayoutMismatch("Runtime is not initialized", "not_initialized")
    _validate_types(reader, symbols, offsets)
    head = reader.pointer(root + offsets["runtime_interpreters_head"])
    main = reader.pointer(root + offsets["runtime_interpreters_main"])
    interpreters, threads, frames = [], [], []
    seen, current = set(), head
    while current:
        if current in seen or len(seen) >= MAX_INTERPRETERS:
            raise LayoutMismatch("Interpreter cycle or bound")
        seen.add(current)
        if reader.pointer(current + offsets["interp_runtime"]) != root:
            raise LayoutMismatch("Interpreter/runtime backlink mismatch")
        ident = reader.integer(current + offsets["interp_id"], signed=True)
        if not 0 <= ident <= 1_000_000 or reader.integer(current + offsets["interp_initialized"], 4) != 1:
            raise LayoutMismatch("Interpreter initialization/ID invariant failed")
        thread = reader.pointer(current + offsets["interp_threads_head"])
        interpreters.append({"address": current, "id": ident})
        thread_seen, previous = set(), 0
        while thread:
            if thread in thread_seen or len(thread_seen) >= MAX_THREADS:
                raise LayoutMismatch("Thread cycle or bound")
            thread_seen.add(thread)
            if reader.pointer(thread + offsets["thread_interp"]) != current or reader.pointer(thread + offsets["thread_prev"], nullable=True) != previous:
                raise LayoutMismatch("Thread/interpreter or previous backlink mismatch")
            native = reader.integer(thread + offsets["thread_native_id"])
            if not 0 < native < 1 << 32:
                raise LayoutMismatch("Implausible native thread ID")
            cframe = reader.pointer(thread + offsets["thread_cframe"])
            current_frame = reader.pointer(cframe + offsets["cframe_current_frame"], nullable=True)
            frame = _frame(reader, current_frame, offsets, symbols)
            if frame:
                frames.append(frame)
            threads.append({"address": thread, "interpreter": current, "native_tid": native,
                            "core_note_tid_match": any(t.get("tid") == native for t in getattr(reader.core, "threads", []))})
            previous, thread = thread, reader.pointer(thread + offsets["thread_next"], nullable=True)
        current = reader.pointer(current + offsets["interp_next"], nullable=True)
    if main not in seen or not threads or not frames:
        raise LayoutMismatch("Main interpreter, linked thread or typed current frame is absent")
    return {"runtime": root, "interpreters": interpreters, "threads": threads, "frames": frames}


def _debug_schema(reader: _Reader, root: int) -> tuple[dict, str, bool]:
    raw = reader.read(root, DEBUG_OFFSET_BYTES, "cpython.debug_offsets")
    if raw[:8] != b"xdebugpy":
        raise LayoutMismatch("Debug-offset header not present")
    version, free_threaded = struct.unpack_from("<QQ", raw, 8)
    major, minor, micro = (version >> 24) & 255, (version >> 16) & 255, (version >> 8) & 255
    if version >> 32 or (major, minor) != (3, 13) or free_threaded not in (0, 1):
        raise LayoutMismatch("Unsupported diagnostic schema or build discriminator")
    table, at = {}, 24
    for group, names in DEBUG_OFFSET_FIELDS.items():
        keys = names.split()
        values = struct.unpack_from("<" + "Q" * len(keys), raw, at)
        at += len(keys) * 8
        fields = dict(zip(keys, values))
        if not 8 <= fields["size"] <= 1 << 28:
            raise LayoutMismatch(f"Invalid {group} structure size")
        if any(value >= fields["size"] for key, value in fields.items() if key != "size"):
            raise LayoutMismatch(f"Offset outside {group} structure")
        table[group] = fields
    for group, field in (("runtime_state", "interpreters_head"), ("runtime_state", "finalizing"),
                         ("interpreter_state", "threads_head"), ("thread_state", "interp"),
                         ("thread_state", "current_frame"), ("interpreter_frame", "executable"),
                         ("pyobject", "ob_type"), ("type_object", "tp_name")):
        value = table[group][field]
        if value % 8 or value + 8 > table[group]["size"]:
            raise LayoutMismatch("Diagnostic pointer offset alignment/bounds mismatch")
    if table["runtime_state"]["size"] < DEBUG_OFFSET_BYTES + 20:
        raise LayoutMismatch("Runtime size is smaller than its diagnostic prefix")
    return table, f"{major}.{minor}.{micro}", bool(free_threaded)


def _debug_graph(reader: _Reader, root: int, symbols: dict, table: dict) -> dict:
    flags = [reader.integer(root + DEBUG_OFFSET_BYTES + 4 * i, 4) for i in range(5)]
    if any(value not in (0, 1) for value in flags):
        raise LayoutMismatch("Invalid initialization flag values")
    if not all(flags[index] for index in (0, 2, 3, 4)):
        raise LayoutMismatch("Runtime initialization is incomplete", "not_initialized")
    if reader.pointer(root + table["runtime_state"]["finalizing"], nullable=True):
        raise LayoutMismatch("Runtime is finalizing")
    offsets = {"object_type": table["pyobject"]["ob_type"], "type_name": table["type_object"]["tp_name"],
               "frame_code": table["interpreter_frame"]["executable"], "frame_previous": table["interpreter_frame"]["previous"],
               "frame_owner": table["interpreter_frame"]["owner"]}
    _validate_types(reader, symbols, offsets)
    current = reader.pointer(root + table["runtime_state"]["interpreters_head"])
    interpreters, threads, frames, seen = [], [], [], set()
    while current:
        if current in seen or len(seen) >= MAX_INTERPRETERS:
            raise LayoutMismatch("Interpreter cycle or bound")
        seen.add(current)
        ident = reader.integer(current + table["interpreter_state"]["id"], signed=True)
        if not 0 <= ident < 1 << 40:
            raise LayoutMismatch("Invalid interpreter ID")
        thread = reader.pointer(current + table["interpreter_state"]["threads_head"])
        interpreters.append({"address": current, "id": ident})
        previous, thread_seen = 0, set()
        while thread:
            if thread in thread_seen or len(thread_seen) >= MAX_THREADS:
                raise LayoutMismatch("Thread cycle or bound")
            thread_seen.add(thread)
            if reader.pointer(thread + table["thread_state"]["interp"]) != current or reader.pointer(thread + table["thread_state"]["prev"], nullable=True) != previous:
                raise LayoutMismatch("Thread/interpreter or previous backlink mismatch")
            native = reader.integer(thread + table["thread_state"]["native_thread_id"])
            if not 0 < native < 1 << 32:
                raise LayoutMismatch("Invalid native thread ID")
            current_frame = reader.pointer(thread + table["thread_state"]["current_frame"], nullable=True)
            frame = _frame(reader, current_frame, offsets, symbols, allow_cstack=True)
            if frame:
                frames.append(frame)
            threads.append({"address": thread, "interpreter": current, "native_tid": native,
                            "core_note_tid_match": any(t.get("tid") == native for t in getattr(reader.core, "threads", []))})
            previous, thread = thread, reader.pointer(thread + table["thread_state"]["next"], nullable=True)
        current = reader.pointer(current + table["interpreter_state"]["next"], nullable=True)
    if not interpreters or not threads or not frames:
        raise LayoutMismatch("No linked interpreter/thread/typed-frame graph")
    return {"runtime": root, "interpreters": interpreters, "threads": threads, "frames": frames}


def _result(reason: str, *, candidates: list | None = None, evidence: list | None = None, initialized: bool | None = None) -> dict:
    return {"status": "unsupported", "reason": reason, "layout": None, "candidates": candidates or [],
            "evidence": evidence or [], "initialized": initialized,
            "safe_mode": {"status": "not_run", "reason": "outside_reader_scope"}}


def _ordered_profiles(observations: list | None) -> list[dict]:
    """Hints affect work order only; every eligible layout is still checked."""
    prefixes = {".".join(str(item.get("version", "")).split(".")[:2])
                for item in observations or [] if item.get("version")}
    return sorted(STATIC_PROFILES,
                  key=lambda profile: ".".join(profile["source_version"].split(".")[:2]) not in prefixes)


def select_layout(core: Any, module: dict[str, Any], family: str, version_observations: list | None = None) -> dict[str, Any]:
    """Select only a layout whose relational probe passes; never execute an analyzer."""
    if family != "cpython":
        return _result("no_analyzer")
    if (core.bits, core.machine, core.endian) != (64, 62, "<"):
        return _result("unsupported_abi")
    symbols = _symbols(module)
    root_symbol = symbols.get("_PyRuntime")
    if root_symbol is None:
        raw_root = next((s for s in module.get("symbols", []) if s.get("name") == "_PyRuntime" and s.get("defined")), None)
        return _result("bytes_missing" if raw_root and not raw_root.get("stored") else "no_layout_match")
    root = root_symbol["address"]
    reader = _Reader(core)
    candidates = []
    try:
        prefix = reader.read(root, 24, "cpython.runtime_prefix")
    except LayoutMismatch as error:
        return _result(error.reason, evidence=reader.evidence)
    if prefix[:8] == b"xdebugpy":
        try:
            table, version, free_threaded = _debug_schema(reader, root)
            if free_threaded:
                return _result("unsupported_build", candidates=[{"id": "cp313-debug-offsets", "reason": "free_threaded_not_supported"}], evidence=reader.evidence)
            graph = _debug_graph(reader, root, symbols, table)
            layout = {"id": "cp313-debug-offsets", "match": "exact", "schema_version_observed": version,
                      "source": DEBUG_OFFSET_SOURCE, "offsets": table, "roots": graph,
                      "capabilities": ["runtime_interpreter_thread_frame_layout"],
                      "support": {"declared": "CPython3.13 Linux amd64 GIL-enabled diagnostic schema", "not_claimed": "all CPython3.13 builds or every deep object field"}}
            return {"status": "exact", "reason": None, "layout": layout, "candidates": [{"id": layout["id"], "status": "passed"}],
                    "evidence": reader.evidence, "initialized": True,
                    "safe_mode": {"status": "not_run", "reason": "outside_reader_scope"}}
        except LayoutMismatch as error:
            return _result(error.reason, candidates=[{"id": "cp313-debug-offsets", "status": "failed", "detail": str(error)}],
                           evidence=reader.evidence, initialized=False if error.reason == "not_initialized" else None)
    # Initialization is read independently, before built-in types may have been
    # populated. This preserves not_initialized rather than hiding it behind a
    # failed type validator. Invalid flag patterns are not called uninitialized.
    flags = struct.unpack_from("<5I", prefix)
    if all(value in (0, 1) for value in flags) and flags[4] == 0:
        return _result("not_initialized", candidates=[{"id": p["id"], "status": "not_run", "reason": "runtime_not_initialized"} for p in STATIC_PROFILES],
                       evidence=reader.evidence, initialized=False)
    if TRACE_REFS_EXPORTS & set(symbols):
        return _result("unsupported_build", evidence=reader.evidence)
    passed = []
    for profile in _ordered_profiles(version_observations):
        expected_size = profile["runtime_symbol_size"]
        if expected_size is not None and root_symbol.get("size") != expected_size:
            candidates.append({"id": profile["id"], "status": "failed", "reason": "root_symbol_shape_mismatch"})
            continue
        candidate_reader = _Reader(core)
        try:
            graph = _static_graph(candidate_reader, root, symbols, profile)
            layout = {"id": profile["id"], "match": "exact", "offsets": profile["offsets"], "roots": graph,
                      "sources": profile["sources"], "capabilities": ["runtime_interpreter_thread_frame_layout"],
                      "support": {"declared": profile["declared_scope"], "previously_validated_versions": profile["previously_validated_versions"],
                                  "source_version": profile["source_version"], "not_claimed": "all patches or custom debug/TraceRefs builds"}}
            passed.append((layout, candidate_reader.evidence))
            candidates.append({"id": profile["id"], "status": "passed"})
        except LayoutMismatch as error:
            candidates.append({"id": profile["id"], "status": "failed", "reason": error.reason, "detail": str(error)})
        reader.evidence.extend(candidate_reader.evidence[:max(0, MAX_EVIDENCE - len(reader.evidence))])
    if len(passed) == 1:
        layout, _ = passed[0]
        return {"status": "exact", "reason": None, "layout": layout, "candidates": candidates, "evidence": reader.evidence,
                "initialized": True, "safe_mode": {"status": "not_run", "reason": "outside_reader_scope"}}
    if len(passed) > 1:
        # Different field maps must not become a convenient broad 'range'. A
        # future compatible-range policy needs a separately tested projection.
        return _result("ambiguous_layout_matches", candidates=candidates, evidence=reader.evidence)
    reasons = {candidate.get("reason") for candidate in candidates}
    reason = "bytes_missing" if "bytes_missing" in reasons else "no_layout_match"
    return _result(reason, candidates=candidates, evidence=reader.evidence)
