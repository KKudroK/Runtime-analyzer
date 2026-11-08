"""타입 객체 해독과 표준 라이브러리 자원 해석 (이전 typed_objects.py + resource_views.py).

1. decode_struct: 호출자가 준 객체 주소와 타입 설명자 주소로, Core 안의
   StructType.Fields를 그대로 읽어 필드 값을 해독한다. 객체를 *찾지* 않고, 힙
   슬롯이 할당됐다고 추론하지 않는다. 필드 오프셋은 대상 소스가 아니라 Core의
   타입 설명자에서 온다 (layout_source = in_core_abi_struct_descriptor).
2. interpret_resources: 이미 해독된 타입 객체 안에서 bufio.Reader/Writer,
   net.netFD, exec.Cmd, bytes.Buffer의 유효 범위와 값에 뜻을 붙인다.
   bufio 범위는 현재 버퍼 상태일 뿐 전송이나 수신을 증명하지 않는다.
   exec.Cmd.Process.Pid는 대상 PID 네임스페이스 값이다.

레이아웃 근거: go1.27.3 internal/abi/type.go (Type, StructType, StructField,
SliceType, PtrType, ArrayType, Name).
"""
from __future__ import annotations

import struct

from ..indexing.type_index import TypeIndexError, _descriptor, _uvarint
from ..profile import TYPE_OFFSETS, private_layout_eligible


class ObjectDecodeError(ValueError):
    """The bytes do not match this Go 1.27.3 typed object layout."""


def _name_at(core, address: int) -> tuple[str, dict]:
    """Decode the absolute ``abi.Name.Bytes`` pointer of a StructField."""
    if address == 0 or not core.is_stored(address, 8):
        raise ObjectDecodeError("StructField.Name bytes missing")
    lead = core.va(address, 8)
    length, width = _uvarint(lead, 1)
    if not 0 < length <= 4096 or not core.is_stored(address, 1 + width + length):
        raise ObjectDecodeError("StructField.Name length invalid or bytes missing")
    raw = core.va(address, 1 + width + length)
    try:
        value = raw[1 + width:].decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise ObjectDecodeError("StructField.Name is not UTF-8") from exc
    if not value or any(ord(ch) < 32 for ch in value):
        raise ObjectDecodeError("StructField.Name contains control bytes")
    return value, core.loc(va=address, length=len(raw), raw=raw,
                           kind="Go127_struct_field_name")


def _type(core, module: dict, address: int) -> dict:
    layout = module["layout"]
    base = layout["all_type_data_range"][0]
    end = layout["all_type_data_range"][1]
    if address % 8 or not base <= address < end:
        raise ObjectDecodeError(f"type pointer 0x{address:x} outside module type data")
    try:
        return _descriptor(core, base, end, end, address)
    except (TypeIndexError, ValueError) as exc:
        raise ObjectDecodeError(f"type descriptor 0x{address:x} rejected: {exc}") from exc


def _section(core, address: int) -> dict | None:
    for segment in core.loads:
        if segment["va"] <= address < segment["va"] + segment["filesz"]:
            return {"start": segment["va"], "end_stored": segment["va"] + segment["filesz"],
                    "flags": segment["flags"]}
    return None


def _bytes_value(raw: bytes, *, max_preview: int = 256) -> dict:
    result = {"length": len(raw), "hex_preview": raw[:max_preview].hex(),
              "preview_truncated": len(raw) > max_preview}
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        text = None
    if text and sum(c.isprintable() or c in "\r\n\t" for c in text) * 10 >= len(text) * 9:
        result["utf8_preview"] = text[:max_preview]
    return result


def _read_value(core, module: dict, typ: dict, address: int, *,
                max_value_bytes: int, depth: int, visited: set[tuple[int, int]]) -> dict:
    """Interpret one field by kind, leaving unsupported kinds as raw bytes."""
    size, kind = typ["value_size"], typ["kind"]
    if size < 0 or size > (1 << 24) or not core.is_stored(address, size):
        return {"status": "evidence_missing", "reason": "typed field bytes not stored"}
    if kind in ("ptr", "chan", "unsafe.Pointer") and size == 8:
        pointer = struct.unpack("<Q", core.va(address, 8))[0]
        result = {"status": "decoded", "pointer_va": pointer,
                  "value_location": core.loc(va=address, length=8,
                                             kind="Go127_typed_pointer_field")}
        if kind == "ptr" and pointer and depth > 0 and (pointer, typ["descriptor_va"]) not in visited:
            try:
                elem_va = struct.unpack("<Q", core.va(
                    typ["descriptor_va"] + TYPE_OFFSETS["element_type"], 8))[0]
                elem = _type(core, module, elem_va)
                if elem["kind"] == "struct":
                    result["pointee"] = decode_struct(
                        core, module, elem_va, pointer,
                        max_value_bytes=max_value_bytes, depth=depth - 1,
                        visited=visited | {(pointer, typ["descriptor_va"])})
            except (ObjectDecodeError, ValueError) as exc:
                result["pointee"] = {"status": "unresolved", "reason": str(exc)}
        return result
    if kind == "slice" and size == 24:
        raw = core.va(address, 24)
        data, length, capacity = struct.unpack("<3Q", raw)
        result = {"status": "decoded", "data_va": data, "length": length,
                  "capacity": capacity,
                  "value_location": core.loc(va=address, length=24, raw=raw,
                                             kind="Go127_slice_header")}
        if length > capacity or capacity > (1 << 32):
            return {**result, "status": "invalid", "reason": "slice len/cap invalid"}
        elem_va = struct.unpack("<Q", core.va(
            typ["descriptor_va"] + TYPE_OFFSETS["element_type"], 8))[0]
        try:
            elem = _type(core, module, elem_va)
            result["element_type"] = elem["name"]
            result["element_size"] = elem["value_size"]
        except ObjectDecodeError as exc:
            return {**result, "status": "unresolved", "reason": str(exc)}
        total = length * elem["value_size"]
        if total > max_value_bytes:
            return {**result, "backing_status": "size_limit",
                    "requested_bytes": total}
        if length and (data == 0 or not core.is_stored(data, total)):
            return {**result, "backing_status": "evidence_missing"}
        if elem["kind"] == "uint8" and length:
            backing = core.va(data, length)
            result["backing"] = {
                **_bytes_value(backing),
                "location": core.loc(va=data, length=length, raw=backing,
                                     kind="Go127_byte_slice_backing")}
        elif elem["kind"] == "ptr" and length and length <= 1024:
            raw_backing = core.va(data, total)
            pointers = [struct.unpack_from("<Q", raw_backing, i * 8)[0]
                        for i in range(length)]
            result["backing"] = {"pointer_values_va": pointers,
                                  "location": core.loc(va=data, length=total,
                                                       raw=raw_backing,
                                                       kind="Go127_pointer_slice_backing")}
        elif elem["kind"] == "string" and length and length <= 1024:
            raw_backing = core.va(data, total)
            strings = []
            for i in range(length):
                value_ptr, value_len = struct.unpack_from("<2Q", raw_backing, i * 16)
                item = {"header_va": data + i * 16, "data_va": value_ptr,
                        "length": value_len,
                        "header_location": core.loc(
                            va=data + i * 16, length=16,
                            raw=raw_backing[i * 16:i * 16 + 16],
                            kind="Go127_string_slice_item_header")}
                if value_len <= max_value_bytes and core.is_stored(value_ptr, value_len):
                    item_bytes = core.va(value_ptr, value_len)
                    item["value"] = _bytes_value(item_bytes)
                    item["data_location"] = core.loc(
                        va=value_ptr, length=value_len, raw=item_bytes,
                        kind="Go127_string_slice_item_backing")
                else:
                    item["status"] = "evidence_missing_or_size_limit"
                strings.append(item)
            result["backing"] = {"strings": strings,
                                  "location": core.loc(va=data, length=total,
                                                       raw=raw_backing,
                                                       kind="Go127_string_slice_backing")}
        elif length:
            result["backing_status"] = "typed_element_decoder_not_implemented"
        return result
    if kind == "string" and size == 16:
        raw = core.va(address, 16)
        data, length = struct.unpack("<2Q", raw)
        result = {"status": "decoded", "data_va": data, "length": length,
                  "value_location": core.loc(va=address, length=16, raw=raw,
                                             kind="Go127_string_header")}
        if length > max_value_bytes:
            return {**result, "backing_status": "size_limit"}
        if length and not core.is_stored(data, length):
            return {**result, "backing_status": "evidence_missing"}
        if length:
            backing = core.va(data, length)
            result["backing"] = {
                **_bytes_value(backing),
                "location": core.loc(va=data, length=length, raw=backing,
                                     kind="Go127_string_backing")}
        return result
    if kind == "interface" and size == 16:
        raw = core.va(address, 16)
        word0, word1 = struct.unpack("<2Q", raw)
        result = {"status": "decoded_header_only", "type_or_itab_va": word0,
                  "data_va": word1,
                  "value_location": core.loc(va=address, length=16, raw=raw,
                                             kind="Go127_interface_header")}
        if word0 == 0:
            return {**result, "interface_state": "nil" if word1 == 0 else "invalid_nil_pair"}
        # A nonempty interface's first word is *ITab, whereas an empty
        # interface's first word is *Type.  Match both pointers against the
        # validated metadata range and never treat an arbitrary first word
        # as a concrete implementation.
        if typ["member_count"] == 0:
            try:
                concrete = _type(core, module, word0)
                return {**result, "status": "concrete_type_validated",
                        "concrete_type": concrete["name"],
                        "concrete_type_va": word0,
                        "type_evidence": concrete["evidence"]}
            except ObjectDecodeError as exc:
                return {**result, "reason": str(exc)}
        begin, end = module["layout"]["itab_range"]
        if not begin <= word0 <= end - 32 or not core.is_stored(word0, 32):
            return {**result, "reason": "ITab outside stored static range; dynamic ITab not decoded"}
        itab = core.va(word0, 32)
        inter_va, concrete_va, type_hash = struct.unpack_from("<QQI", itab)
        if inter_va != typ["descriptor_va"]:
            return {**result, "reason": "ITab interface type does not match field type"}
        try:
            concrete = _type(core, module, concrete_va)
        except ObjectDecodeError as exc:
            return {**result, "reason": str(exc)}
        if concrete["type_hash"] != type_hash:
            return {**result, "reason": "ITab hash does not match concrete type"}
        result = {**result, "status": "concrete_type_validated",
                "concrete_type": concrete["name"],
                "concrete_type_va": concrete_va,
                "itab_va": word0,
                "itab_evidence": core.loc(va=word0, length=32, raw=itab,
                                          kind="Go127_live_interface_ITab"),
                "type_evidence": concrete["evidence"],
                "meaning": "object carries this interface implementation; a method invocation is not proven"}
        if (depth > 0 and concrete["kind"] == "ptr" and word1 and
                (word1, concrete_va) not in visited):
            try:
                elem_va = struct.unpack("<Q", core.va(
                    concrete_va + TYPE_OFFSETS["element_type"], 8))[0]
                elem = _type(core, module, elem_va)
                if elem["kind"] == "struct":
                    result["pointee"] = decode_struct(
                        core, module, elem_va, word1,
                        max_value_bytes=max_value_bytes, depth=depth - 1,
                        visited=visited | {(word1, concrete_va)})
            except (ObjectDecodeError, ValueError) as exc:
                result["pointee"] = {"status": "unresolved", "reason": str(exc)}
        return result
    if kind == "array" and 0 < size <= max_value_bytes:
        elem_va, _slice_va, length = struct.unpack(
            "<3Q", core.va(typ["descriptor_va"] + TYPE_OFFSETS["element_type"], 24))
        try:
            elem = _type(core, module, elem_va)
        except ObjectDecodeError:
            elem = None
        if elem and elem["kind"] == "uint8" and length == size:
            raw = core.va(address, size)
            return {"status": "decoded", "array_length": length,
                    "element_type": "uint8", "value": _bytes_value(raw),
                    "value_location": core.loc(va=address, length=size, raw=raw,
                                               kind="Go127_byte_array")}
    if kind in ("int", "uint", "int64", "uint64", "uintptr") and size == 8:
        raw = core.va(address, 8)
        return {"status": "decoded", "integer": struct.unpack("<Q", raw)[0],
                "value_location": core.loc(va=address, length=8, raw=raw,
                                           kind="Go127_integer_field")}
    if kind == "struct" and depth > 0 and (address, typ["descriptor_va"]) not in visited:
        try:
            return {"status": "decoded", "pointee": decode_struct(
                core, module, typ["descriptor_va"], address,
                max_value_bytes=max_value_bytes, depth=depth - 1,
                visited=visited | {(address, typ["descriptor_va"])})}
        except (ObjectDecodeError, ValueError) as exc:
            return {"status": "unresolved", "reason": str(exc)}
    raw = core.va(address, min(size, max_value_bytes))
    return {"status": "raw_only", "raw": _bytes_value(raw),
            "value_location": core.loc(va=address, length=len(raw), raw=raw,
                                       kind="Go127_uninterpreted_typed_field")}


def decode_struct(core, module: dict, type_va: int, object_va: int, *,
                  max_value_bytes: int = 1 << 20, depth: int = 1,
                  visited: set[tuple[int, int]] | None = None) -> dict:
    """Validate a StructType and decode its field bytes from an object VA.

    ``status=decoded_bytes`` means layout and bytes agree; it does not mean
    allocated, reachable, executed, or malicious.  The object location is
    preserved even when one field cannot be interpreted.
    """
    if not 0 <= depth <= 6 or not 1 <= max_value_bytes <= (1 << 24):
        raise ValueError("invalid object decode limits")
    typ = _type(core, module, type_va)
    if typ["kind"] != "struct":
        raise ObjectDecodeError(f"{typ['name']} is {typ['kind']}, not struct")
    if typ["value_size"] > max_value_bytes or not core.is_stored(object_va, typ["value_size"]):
        raise ObjectDecodeError("object bytes unavailable or over limit")
    ptr, count, capacity = struct.unpack("<3Q", core.va(
        type_va + TYPE_OFFSETS["struct_fields_slice"], 24))
    field_bytes = TYPE_OFFSETS["struct_field_record_bytes"]
    if count != typ["member_count"] or count > capacity or count > 1024 or \
            (count and (ptr % 8 or not core.is_stored(ptr, count * field_bytes))):
        raise ObjectDecodeError("StructType.Fields slice invalid or missing")
    fields = []
    seen = set() if visited is None else visited
    for index in range(count):
        field_va = ptr + index * field_bytes
        raw = core.va(field_va, field_bytes)
        name_ptr, field_type_va, offset = struct.unpack("<3Q", raw)
        try:
            name, name_loc = _name_at(core, name_ptr)
            field_type = _type(core, module, field_type_va)
            if offset + field_type["value_size"] > typ["value_size"]:
                raise ObjectDecodeError("field extends beyond object size")
            value = _read_value(core, module, field_type, object_va + offset,
                                max_value_bytes=max_value_bytes, depth=depth,
                                visited=seen)
            fields.append({"index": index, "name": name, "offset": offset,
                           "type": field_type["name"], "type_kind": field_type["kind"],
                           "type_va": field_type_va, "value": value,
                           "locations": [core.loc(va=field_va, length=24, raw=raw,
                                                  kind="Go127_struct_field_descriptor"),
                                         name_loc]})
        except (ObjectDecodeError, ValueError) as exc:
            fields.append({"index": index, "offset": offset,
                           "status": "unresolved", "reason": str(exc),
                           "locations": [core.loc(va=field_va, length=24, raw=raw,
                                                  kind="Go127_struct_field_descriptor")]})
    raw_object = core.va(object_va, typ["value_size"])
    return {"status": "decoded_bytes", "type": typ["name"],
            "layout_source": "in_core_abi_struct_descriptor",
            "layout_fallback_used": False,
            "type_va": type_va, "object_va": object_va,
            "object_size": typ["value_size"],
            "object_mapping": _section(core, object_va),
            "fields": fields,
            "locations": [*typ["evidence"],
                          core.loc(va=object_va, length=len(raw_object), raw=raw_object,
                                   kind="Go127_typed_object_bytes")],
            "allocation": "not_assessed", "execution": "not_established"}


# ---- 표준 라이브러리 자원 해석 (이전 resource_views.py) ----


def _field(obj: dict | None, name: str) -> dict | None:
    if not isinstance(obj, dict):
        return None
    return next((row for row in obj.get("fields", []) if row.get("name") == name), None)


def _pointee(field: dict | None) -> dict | None:
    return field.get("value", {}).get("pointee") if field else None


def _integer(field: dict | None) -> int | None:
    value = field.get("value", {}) if field else {}
    return value.get("integer") if value.get("status") == "decoded" else None


def _text(raw: bytes) -> dict:
    result = {"byte_length": len(raw), "hex": raw.hex()}
    try:
        decoded = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return result
    if all(ch.isprintable() or ch in "\r\n\t" for ch in decoded):
        result["utf8"] = decoded
    return result


def _bounded_buffer(core, obj: dict, *, start_field: str | None,
                    end_field: str | None, meaning: str, kind: str) -> dict:
    buf_field = _field(obj, "buf")
    if buf_field is None:
        return {"status": "unresolved", "reason": "buf field absent"}
    buf = buf_field.get("value", {})
    start = _integer(_field(obj, start_field)) if start_field else 0
    end = _integer(_field(obj, end_field)) if end_field else buf.get("length")
    if buf.get("status") != "decoded" or start is None or end is None:
        return {"status": "unresolved", "reason": "buffer slice or index unavailable"}
    data, length = buf.get("data_va"), buf.get("length")
    if data is None or length is None or not 0 <= start <= end <= length:
        return {"status": "invalid", "reason": "buf index outside slice length"}
    if not core.is_stored(data + start, end - start):
        return {"status": "evidence_missing", "reason": "valid range absent from Core"}
    raw = core.va(data + start, end - start)
    index_evidence = [f["value"]["value_location"] for f in
                      (_field(obj, start_field), _field(obj, end_field))
                      if f and f.get("value", {}).get("value_location")]
    return {"status": "decoded", "range": [start, end],
            "backing_data_va": data, "value": _text(raw),
            "locations": [buf["value_location"], *index_evidence,
                          core.loc(va=data + start, length=len(raw), raw=raw,
                                   kind=kind)],
            "meaning": meaning}


def _net_fd(netfd: dict) -> dict | None:
    """Read a validated net.netFD regardless of the application root type."""
    pfd = _pointee(_field(netfd, "pfd"))
    sysfd = _field(pfd, "Sysfd")
    if sysfd is None or _integer(sysfd) is None:
        return None
    return {"status": "decoded", "sysfd": _integer(sysfd),
            "netfd_va": netfd.get("object_va"),
            "locations": [sysfd["value"].get("value_location")],
            "meaning": "process-local file descriptor from typed netFD; socket state needs kernel correlation"}


def _typed_nodes(root: dict):
    """Follow only already-decoded typed fields, with cycle and depth bounds."""
    queue = [(root, 0)]
    seen = set()
    while queue:
        obj, depth = queue.pop()
        if not isinstance(obj, dict) or obj.get("status") != "decoded_bytes":
            continue
        identity = (obj.get("type"), obj.get("object_va"))
        if identity in seen:
            continue
        seen.add(identity)
        yield obj
        if depth >= 8 or len(seen) >= 4096:
            continue
        for field in obj.get("fields", []):
            child = _pointee(field)
            if child:
                queue.append((child, depth + 1))


def interpret_resources(core, obj: dict) -> list[dict]:
    """Interpret known standard-library objects under any typed app root.

    This still depends on an analyst-supplied root type in `go127_objects.py`;
    once reached, no `main.ReceiverState` or other fixture name is required.
    """
    results = []
    for current in _typed_nodes(obj):
        typ = current["type"]
        base = {"typed_object_va": current.get("object_va"),
                "typed_object_type": typ,
                "layout_source": current.get("layout_source"),
                "layout_fallback_used": current.get("layout_fallback_used")}
        if typ == "bufio.Reader":
            results.append({"kind": "bufio_unread_bytes", **base,
                            **_bounded_buffer(core, current, start_field="r",
                                              end_field="w",
                                              meaning="Reader has filled these bytes but its r index has not consumed them",
                                              kind="Go127_bufio_reader_unread")})
        elif typ == "bufio.Writer":
            results.append({"kind": "bufio_pending_lower_layer_bytes", **base,
                            **_bounded_buffer(core, current, start_field=None,
                                              end_field="n",
                                              meaning="Writer has not passed these bytes to its lower layer",
                                              kind="Go127_bufio_writer_buffered")})
        elif typ == "net.netFD":
            fd = _net_fd(current)
            if fd:
                results.append({"kind": "netfd", **base, **fd})
        elif typ == "exec.Cmd":
            process = _pointee(_field(current, "Process"))
            pid = _field(process, "Pid")
            if pid and _integer(pid) is not None:
                results.append({"kind": "exec_cmd_child_pid", **base,
                                "status": "decoded",
                                "pid_in_target_namespace": _integer(pid),
                                "locations": [pid["value"].get("value_location")],
                                "meaning": "exec.Cmd.Process.Pid; host PID equality is not assumed"})
        elif typ == "bytes.Buffer":
            results.append({"kind": "bytes_buffer_available_bytes", **base,
                            **_bounded_buffer(core, current, start_field="off",
                                              end_field=None,
                                              meaning="bytes.Buffer readable range",
                                              kind="Go127_bytes_buffer_readable")})
    return results


def _pointer_method_receiver(function: str) -> str | None:
    """Return the exact static pointer-type name implied by a Go method frame.

    For example, ``os.(*File).Read`` implies ``*os.File``.  This is compiler
    metadata about the *function*, not a source variable name.  Method-value
    wrappers and malformed names are deliberately left unresolved.
    """
    if not isinstance(function, str) or function.endswith("-fm"):
        return None
    marker = function.rfind(".(*")
    if marker <= 0:
        return None
    close = function.find(").", marker + 3)
    if close < 0 or close + 2 >= len(function):
        return None
    # The closure inside `(*T).Method.func1` has its own arguments.  Its
    # ArgInfo offset zero is not necessarily the method's receiver.
    method = function[close + 2:]
    if "." in method or not method:
        return None
    package = function[:marker]
    receiver = function[marker + 3:close]
    if not package or not receiver or any(c in receiver for c in "() "):
        return None
    return f"*{package}.{receiver}"


def decode_live_method_receivers(core, recovery: dict, profile: dict,
                                 type_index: dict, frame_storage: dict, *,
                                 max_receivers: int = 128,
                                 depth: int = 2) -> dict:
    """Decode pointer method receivers observed in live argument spill slots.

    Five independent conditions must hold: a validated Go 1.27 private
    profile, an unwound frame with ArgInfo offset zero, an ArgLiveInfo live
    bit, a matching GC argument pointer-map slot, and an exact static pointer
    descriptor in that frame's module.  The object fields are read from Core
    bytes via its own StructType descriptor.  The result is a *candidate*
    receiver value from a captured spill; it does not establish heap
    allocation, a source variable name, resource activity, or call history.

    An unavailable, nil, stale, or ambiguous candidate remains in
    ``unresolved`` with a reason.  Limits bound both reading and JSON size.
    """
    if not 1 <= max_receivers <= 10_000 or not 0 <= depth <= 4:
        raise ValueError("receiver decode limits out of range")
    if not private_layout_eligible(profile, core):
        return {"schema": "kkudrok-go127-method-receivers/1",
                "status": "layout_unsupported", "receivers": [],
                "unresolved": [], "reason": "validated Go 1.27.3 private layout required"}
    if frame_storage.get("status") not in ("bounded_complete", "partial"):
        return {"schema": "kkudrok-go127-method-receivers/1",
                "status": "evidence_missing", "receivers": [],
                "unresolved": [], "reason": "validated frame storage required"}
    modules = {m["address"]: m for m in recovery.get("modules", ())
               if isinstance(m.get("address"), int)}
    descriptors: dict[tuple[int, str], list[dict]] = {}
    for module in type_index.get("modules", ()):
        module_va = module.get("module_va")
        for row in module.get("descriptors", ()):
            if row.get("kind") == "ptr":
                descriptors.setdefault((module_va, row.get("name")), []).append(row)
    gc_slots = {(row.get("goid"), row.get("frame_depth"), row.get("slot_va")):
                row for row in frame_storage.get("pointer_slots", ())
                if row.get("status") == "pointer_bytes_observed"
                and row.get("kind") == "argument_pointer_slot"}
    receivers, unresolved = [], []
    seen: set[tuple[int, int, int]] = set()
    budget_reached = False
    for component in frame_storage.get("argument_components", ()):
        if component.get("kind") != "input_argument_component" or \
                component.get("offset_from_fp") != 0 or \
                component.get("aggregate_depth") != 0:
            continue
        pointer_name = _pointer_method_receiver(component.get("function"))
        if pointer_name is None:
            continue
        identity = (component.get("goid"), component.get("frame_depth"),
                    component.get("slot_va"))
        if identity in seen:
            continue
        seen.add(identity)
        if len(receivers) + len(unresolved) >= max_receivers:
            budget_reached = True
            break
        base = {"goid": component.get("goid"),
                "frame_depth": component.get("frame_depth"),
                "function": component.get("function"),
                "function_entry": component.get("function_entry"),
                "module_va": component.get("module_va"),
                "receiver_pointer_type": pointer_name,
                "slot_va": component.get("slot_va"),
                "liveness": component.get("liveness"),
                "locations": component.get("locations", [])}

        def reject(reason: str) -> None:
            unresolved.append({**base, "status": "unresolved", "reason": reason})

        if component.get("size") != 8 or component.get("status") != "captured_component":
            reject("receiver spill is not a captured 8-byte pointer")
            continue
        if component.get("liveness") not in ("live_spill_slot",
                                              "always_live_by_ArgLiveInfo"):
            reject("ArgLiveInfo does not validate this spill as live")
            continue
        raw_hex = component.get("value_hex")
        try:
            raw = bytes.fromhex(raw_hex)
            if len(raw) != 8:
                raise ValueError("wrong width")
            pointer = struct.unpack("<Q", raw)[0]
        except (TypeError, ValueError):
            reject("captured receiver pointer bytes invalid")
            continue
        if pointer == 0:
            reject("nil receiver pointer")
            continue
        gc_slot = gc_slots.get(identity)
        if gc_slot is None or gc_slot.get("pointer_va") != pointer:
            reject("GC argument pointer map does not corroborate spill pointer")
            continue
        module_va = component.get("module_va")
        module = modules.get(module_va)
        if module is None or "layout" not in module:
            reject("frame module layout missing")
            continue
        matches = descriptors.get((module_va, pointer_name), [])
        if len(matches) != 1:
            reject("exact static pointer descriptor absent or ambiguous in frame module")
            continue
        pointer_type = matches[0]
        try:
            descriptor_va = pointer_type["descriptor_va"]
            if not core.is_stored(descriptor_va + TYPE_OFFSETS["element_type"], 8):
                raise ObjectDecodeError("pointer element descriptor bytes missing")
            elem_va = struct.unpack("<Q", core.va(
                descriptor_va + TYPE_OFFSETS["element_type"], 8))[0]
            elem = _type(core, module, elem_va)
            if elem["kind"] != "struct" or elem["name"] != pointer_name[1:]:
                raise ObjectDecodeError("pointer element does not match method receiver struct")
            obj = decode_struct(core, module, elem_va, pointer, depth=depth)
        except (ObjectDecodeError, ValueError, KeyError, TypeError) as exc:
            reject(f"receiver object layout or bytes unresolved: {exc}")
            continue
        receivers.append({**base, "status": "typed_receiver_spill_candidate",
                          "receiver_object_va": pointer,
                          "pointer_type_va": descriptor_va,
                          "struct_type_va": elem_va,
                          "receiver_type_origin":
                              "compiler_method_symbol_plus_exact_in_core_pointer_descriptor",
                          "object": obj,
                          "locations": [*base["locations"],
                                        *gc_slot.get("locations", []),
                                        *pointer_type.get("evidence", [])],
                          "evidence_axes": {
                              "frame": "validated_pcsp_unwound_frame",
                              "slot_liveness": component["liveness"],
                              "pointer_slot": "ArgInfo_and_GC_argument_map_correlated",
                              "layout": "in_core_abi_struct_descriptor",
                              "allocation": "not_assessed",
                              "resource_activity": "not_established"}})
    return {"schema": "kkudrok-go127-method-receivers/1",
            "status": "partial" if budget_reached or frame_storage["status"] == "partial"
            else "bounded_complete",
            "receivers": receivers, "unresolved": unresolved,
            "counts": {"typed_receiver_candidates": len(receivers),
                       "unresolved": len(unresolved)},
            "budget_reached": budget_reached,
            "limits": ["A live spill candidate is not a source variable name or call history.",
                       "Typed bytes alone do not prove allocation or resource activity.",
                       "Register-only values and non-pointer arguments remain unresolved."]}
