"""Go frame pointer slots and stack objects from compiler-emitted funcdata.

This is a GC layout view, not a source-level variable/argument decoder.  Go's
register ABI can carry values absent from the stack; a pointer bit identifies
one live pointer *slot* at a safe PC, not a named variable.  Source:
go1.27.3 runtime/stkframe.go:getStackMap, runtime/symtab.go:funcdata and
stackmapdata, runtime/stack.go:stackObjectRecord.
"""
from __future__ import annotations

import struct

from ..core_flow.metadata import Probe
from ..profile import (ARGINFO_ENCODING, FUNC_OFFSETS, FUNCDATA_INDEX,
                       PCDATA_INDEX, private_layout_eligible)


_FUNCDATA_ARGS_POINTER_MAPS = FUNCDATA_INDEX["args_pointer_maps"]
_FUNCDATA_LOCALS_POINTER_MAPS = FUNCDATA_INDEX["locals_pointer_maps"]
_FUNCDATA_STACK_OBJECTS = FUNCDATA_INDEX["stack_objects"]
_FUNCDATA_ARG_INFO = FUNCDATA_INDEX["arg_info"]
_FUNCDATA_ARG_LIVE = FUNCDATA_INDEX["arg_live_info"]
_PCDATA_STACK_MAP_INDEX = PCDATA_INDEX["stack_map"]
_PCDATA_ARG_LIVE_INDEX = PCDATA_INDEX["arg_live"]
_MAX_MAP_BYTES = 2 << 20
_TRACE_ARGS_MAX_LEN = ARGINFO_ENCODING["max_bytes"]


def _u32(core, address: int) -> int | None:
    if not core.is_stored(address, 4):
        return None
    return struct.unpack("<I", core.va(address, 4))[0]


def _funcdata_va(core, frame: dict, module: dict, index: int) -> tuple[int | None, str]:
    desc = frame["function_descriptor_va"]
    if not core.is_stored(desc + FUNC_OFFSETS["npcdata"],
                          FUNC_OFFSETS["variable_tables"] - FUNC_OFFSETS["npcdata"]):
        return None, "_func variable table header missing"
    npcdata = _u32(core, desc + FUNC_OFFSETS["npcdata"])
    nfuncdata = core.va(desc + FUNC_OFFSETS["nfuncdata"], 1)[0]
    if npcdata is None or npcdata > 512 or nfuncdata > 128:
        return None, "_func table count implausible"
    if index >= nfuncdata:
        return None, "funcdata index absent"
    offset_va = desc + FUNC_OFFSETS["variable_tables"] + npcdata * 4 + index * 4
    offset = _u32(core, offset_va)
    if offset is None:
        return None, "funcdata offset bytes missing"
    if offset == 0xffffffff:
        return None, "funcdata entry nil"
    gofunc = module.get("layout", {}).get("gofunc")
    if not gofunc:
        return None, "moduledata.gofunc unavailable"
    return gofunc + offset, "available"


def _map_index(core, probe: Probe, frame: dict, module: dict) -> tuple[int | None, str]:
    desc = frame["function_descriptor_va"]
    npcdata = _u32(core, desc + FUNC_OFFSETS["npcdata"])
    if npcdata is None or npcdata > 512 or npcdata <= _PCDATA_STACK_MAP_INDEX:
        return None, "PCDATA_StackMapIndex unavailable"
    offset = _u32(core, desc + FUNC_OFFSETS["variable_tables"] +
                  _PCDATA_STACK_MAP_INDEX * 4)
    if not offset:
        return None, "PCDATA_StackMapIndex table absent"
    target = frame["pc"] if frame["pc"] == frame["function_entry"] else frame["pc"] - 1
    try:
        value = probe.pcvalue(module["pc_header"], offset,
                              frame["function_entry"], target)
    except ValueError as exc:
        return None, f"PCDATA decode failed: {exc}"
    if value < 0:
        # The Go runtime can fall back to map 0 at prologues; this offline
        # analyzer does not assume a safe point when the table says -1.
        return None, "no live stack map at captured PC"
    return value, "available"


def _stackmap(core, address: int, index: int) -> tuple[dict | None, str]:
    if not core.is_stored(address, 8):
        return None, "stackmap header bytes missing"
    count, nbit = struct.unpack("<ii", core.va(address, 8))
    if count <= 0 or nbit < 0 or count > 8192 or nbit > 65536:
        return None, "stackmap count/width implausible"
    width = (nbit + 7) // 8
    total = count * width
    if total > _MAX_MAP_BYTES or not 0 <= index < count:
        return None, "stackmap budget or selected index invalid"
    bitmap_va = address + 8 + index * width
    if not core.is_stored(bitmap_va, width):
        return None, "selected bitmap bytes missing"
    data = core.va(bitmap_va, width)
    return {"count": count, "nbit": nbit, "index": index,
            "data": data, "bitmap_va": bitmap_va,
            "location": core.loc(va=bitmap_va, length=width,
                                 kind="Go127_frame_pointer_bitmap")}, "available"


def _pointer_slots(core, frame: dict, bitmap: dict, group: str,
                   *, max_slots: int) -> list[dict]:
    nbit = bitmap["nbit"]
    base = (frame["varp"] - nbit * 8 if group == "local_pointer_slot"
            else frame["argp"])
    rows = []
    for bit in range(nbit):
        if len(rows) >= max_slots:
            break
        if not bitmap["data"][bit // 8] & (1 << (bit % 8)):
            continue
        slot = base + bit * 8
        # Argument/return area can be above this frame's fp.  It still must
        # lie in the captured goroutine stack, checked by caller below.
        if slot < frame["sp"] or slot + 8 > frame["stack_hi"]:
            continue
        value = (struct.unpack("<Q", core.va(slot, 8))[0]
                 if core.is_stored(slot, 8) else None)
        rows.append({"kind": group, "goid": frame["goid"],
                     "frame_depth": frame["depth"],
                     "function": frame["function"], "slot_va": slot,
                     "pointer_va": value, "bit_index": bit,
                     "status": "slot_bytes_missing" if value is None else
                               "nil_pointer" if value == 0 else
                               "pointer_bytes_observed",
                     "locations": [bitmap["location"]] + ([
                         core.loc(va=slot, length=8,
                                  kind="Go127_frame_pointer_slot")]
                         if value is not None else [])})
    return rows


def _stack_objects(core, frame: dict, module: dict, *, max_objects: int) -> tuple[list[dict], str]:
    address, status = _funcdata_va(core, frame, module, _FUNCDATA_STACK_OBJECTS)
    if address is None:
        return [], status
    if not core.is_stored(address, 8):
        return [], "stack object record count missing"
    count = struct.unpack("<Q", core.va(address, 8))[0]
    if count > max_objects:
        return [], "stack object count exceeds budget"
    if not core.is_stored(address + 8, count * 16):
        return [], "stack object records missing"
    rows = []
    for index in range(count):
        rec_va = address + 8 + index * 16
        off, size, ptr_bytes, gcdata_off = struct.unpack("<iiiI", core.va(rec_va, 16))
        base = frame["varp"] if off < 0 else frame["argp"]
        object_va = base + off
        if not 0 < size <= 1 << 20 or not 0 <= ptr_bytes <= size:
            continue
        if object_va < frame["sp"] or object_va + size > frame["stack_hi"]:
            # Not allocated yet at this captured PC.
            continue
        rows.append({"goid": frame["goid"], "frame_depth": frame["depth"],
                     "function": frame["function"], "object_va": object_va,
                     "size": size, "pointer_bytes": ptr_bytes,
                     "gc_bitmap_va": module["layout"]["rodata"] + gcdata_off,
                     "stored": core.is_stored(object_va, size),
                     "status": "compiler_stack_object_record",
                     "location": core.loc(va=rec_va, length=16,
                                          kind="Go127_stack_object_record")})
    return rows, "available"


def _arg_components(core, probe: Probe, frame: dict,
                    module: dict) -> tuple[list[dict], str]:
    """Decode compiler traceback ArgInfo, preserving unknown/stale liveness.

    This stream covers *input* argument components only, at offsets from FP.
    It is not DWARF and contains neither source names nor register-only values.
    """
    address, status = _funcdata_va(core, frame, module, _FUNCDATA_ARG_INFO)
    if address is None:
        return [], status
    live_info, _ = _funcdata_va(core, frame, module, _FUNCDATA_ARG_LIVE)
    start_offset = (core.va(live_info, 1)[0]
                    if live_info is not None and core.is_stored(live_info, 1)
                    else 0xff)
    live_index = None
    live_table_offset_va = None
    npcdata = _u32(core, frame["function_descriptor_va"] + FUNC_OFFSETS["npcdata"])
    if npcdata is not None and npcdata > _PCDATA_ARG_LIVE_INDEX:
        live_table_offset_va = (frame["function_descriptor_va"] +
                                FUNC_OFFSETS["variable_tables"] +
                                _PCDATA_ARG_LIVE_INDEX * 4)
        live_table = _u32(core, live_table_offset_va)
        if live_table:
            target = (frame["pc"] if frame["pc"] == frame["function_entry"]
                      else frame["pc"] - 1)
            try:
                live_index = probe.pcvalue(module["pc_header"], live_table,
                                            frame["function_entry"], target)
            except ValueError:
                pass
    entries, depth, slot_index, cursor = [], 0, 0, 0
    while cursor < _TRACE_ARGS_MAX_LEN:
        if not core.is_stored(address + cursor, 1):
            return entries, "ArgInfo bytes missing"
        op = core.va(address + cursor, 1)[0]
        cursor += 1
        if op == ARGINFO_ENCODING["end"]:
            return entries, "available" if depth == 0 else "ArgInfo nesting unbalanced"
        if op == ARGINFO_ENCODING["aggregate_start"]:
            depth += 1
            if depth > ARGINFO_ENCODING["max_depth"]:
                return entries, "ArgInfo nesting exceeds limit"
            continue
        if op == ARGINFO_ENCODING["aggregate_end"]:
            depth -= 1
            if depth < 0:
                return entries, "ArgInfo close without open"
            continue
        if op in (ARGINFO_ENCODING["ellipsis"],
                  ARGINFO_ENCODING["offset_too_large"]):
            # Truncation and too-large offsets are gaps, not decoded values.
            entries.append({"kind": "omitted_component" if op == ARGINFO_ENCODING["ellipsis"] else
                           "offset_too_large", "aggregate_depth": depth})
            continue
        if op > ARGINFO_ENCODING["max_ordinary_offset"] or not core.is_stored(address + cursor, 1):
            return entries, "ArgInfo operator/size invalid or missing"
        size = core.va(address + cursor, 1)[0]
        cursor += 1
        if not 1 <= size <= 8:
            return entries, "ArgInfo component width unsupported"
        slot_va = frame["argp"] + op
        if not (frame["stack_lo"] <= slot_va and
                slot_va + size <= frame["stack_hi"]):
            return entries, "ArgInfo component outside goroutine stack"
        if not core.is_stored(slot_va, size):
            entry_status, raw = "component_bytes_missing", None
        else:
            entry_status, raw = "captured_component", core.va(slot_va, size)
        if live_info is None:
            liveness = "ArgLiveInfo_absent"
            live_loc = None
        elif op < start_offset:
            liveness = "always_live_by_ArgLiveInfo"
            live_loc = core.loc(va=live_info, length=1,
                                kind="Go127_ArgLiveInfo_start_offset")
        elif live_index is None or live_index <= 0:
            liveness = "not_tracked_at_pc"
            live_loc = None
        else:
            bit_addr = live_info + live_index + slot_index // 8
            bit = core.va(bit_addr, 1)[0] if core.is_stored(bit_addr, 1) else None
            liveness = ("ArgLiveInfo_bytes_missing" if bit is None else
                        "live_spill_slot" if bit & (1 << (slot_index % 8)) else
                        "not_live_spill_slot")
            live_loc = (core.loc(va=bit_addr, length=1,
                                 kind="Go127_ArgLiveInfo_selected_bit")
                        if bit is not None else None)
        entries.append({"kind": "input_argument_component", "offset_from_fp": op,
                        "size": size, "aggregate_depth": depth,
                        "slot_va": slot_va, "value_hex": raw.hex() if raw is not None else None,
                        "status": entry_status, "liveness": liveness,
                        "locations": [core.loc(va=address + cursor - 2, length=2,
                                               kind="Go127_ArgInfo_component")]
                        + ([core.loc(va=slot_va, length=size,
                                     kind="Go127_ArgInfo_stack_component")]
                           if raw is not None else [])
                        + ([live_loc] if live_loc else [])
                        + ([core.loc(va=live_table_offset_va, length=4,
                                     kind="Go127_PCDATA_ArgLiveIndex_table_offset")]
                           if live_loc and live_table_offset_va is not None else [])})
        if op >= start_offset:
            slot_index += 1
    return entries, "ArgInfo limit reached without terminator"


def index_frame_storage(core, recovery: dict, profile: dict,
                        execution_context: dict, *, max_slots: int = 50_000,
                        max_stack_objects: int = 2_000,
                        max_argument_components: int = 20_000) -> dict:
    """Extract anchored GC pointer slots/stack objects, never variable names.

    An output pointer may address a heap object, an interior location, a
    global, or an unavailable Core range.  Allocation and object type remain
    separate questions for the object/ref-graph stage.
    """
    if min(max_slots, max_stack_objects, max_argument_components) <= 0:
        raise ValueError("frame storage budgets must be positive")
    if not private_layout_eligible(profile, core):
        return {"status": "layout_unsupported", "pointer_slots": [],
                "stack_objects": [], "frame_results": []}
    if execution_context.get("status") not in ("bounded_complete", "partial"):
        return {"status": "evidence_missing", "pointer_slots": [],
                "stack_objects": [], "frame_results": [],
                "reason": "validated pcsp execution context required"}
    # One unlinked goroutine must not erase independently validated frames.
    # The incomplete parent stage is retained in this stage's status below.
    if not any(trace.get("frames") for trace in
               execution_context.get("goroutine_traces", ())):
        return {"status": "evidence_missing", "pointer_slots": [],
                "stack_objects": [], "frame_results": [],
                "reason": "no validated pcsp frames available"}
    modules = {m["address"]: m for m in recovery["modules"]}
    probe = Probe(core)
    slots, objects, arg_components, frame_results = [], [], [], []
    for trace in execution_context["goroutine_traces"]:
        for raw_frame in trace.get("frames", []):
            frame = {**raw_frame, "goid": trace["goid"]}
            module = modules.get(frame["module_va"])
            if module is None or "layout" not in module:
                frame_results.append({"goid": trace["goid"],
                                      "depth": frame["depth"],
                                      "status": "module_layout_missing"})
                continue
            map_index, status = _map_index(core, probe, frame, module)
            result = {"goid": trace["goid"], "depth": frame["depth"],
                      "function": frame["function"], "map_index": map_index,
                      "map_status": status, "groups": {}}
            if map_index is not None:
                for group, funcdata_index in (("argument_pointer_slot", _FUNCDATA_ARGS_POINTER_MAPS),
                                              ("local_pointer_slot", _FUNCDATA_LOCALS_POINTER_MAPS)):
                    address, state = _funcdata_va(core, frame, module, funcdata_index)
                    if address is not None:
                        bitmap, state = _stackmap(core, address, map_index)
                        if bitmap is not None:
                            remaining = max_slots - len(slots)
                            if remaining <= 0:
                                state = "slot_budget_reached"
                            else:
                                requested = sum(byte.bit_count() for byte in
                                                bitmap["data"])
                                slots.extend(_pointer_slots(core, frame, bitmap, group,
                                                            max_slots=remaining))
                                if requested > remaining:
                                    state = "slot_budget_reached"
                    result["groups"][group] = state
            remaining_objects = max_stack_objects - len(objects)
            if remaining_objects > 0:
                found, state = _stack_objects(core, frame, module,
                                             max_objects=remaining_objects)
                objects.extend(found)
            else:
                state = "stack_object_budget_reached"
            result["groups"]["stack_objects"] = state
            if len(arg_components) >= max_argument_components:
                found_args, arg_state = [], "argument_component_budget_reached"
            else:
                found_args, arg_state = _arg_components(core, probe, frame, module)
                space = max_argument_components - len(arg_components)
                if len(found_args) > space:
                    found_args = found_args[:space]
                    arg_state = "argument_component_budget_reached"
                arg_components.extend({"goid": trace["goid"],
                                       "frame_depth": frame["depth"],
                                       "function": frame["function"],
                                       "module_va": frame["module_va"],
                                       "function_entry": frame["function_entry"],
                                       **entry}
                                      for entry in found_args)
            result["groups"]["ArgInfo"] = arg_state
            frame_results.append(result)
    budget_limited = any(
        state.endswith("_budget_reached")
        for row in frame_results
        for state in row.get("groups", {}).values()
        if isinstance(state, str))
    return {"status": "partial" if budget_limited or
            execution_context["status"] == "partial" else "bounded_complete",
            "pointer_slots": slots,
            "stack_objects": objects, "argument_components": arg_components,
            "frame_results": frame_results,
            "summary": {"frames_examined": len(frame_results),
                        "pointer_slots": len(slots),
                        "stack_objects": len(objects),
                        "argument_components": len(arg_components),
                        "budget_limited": budget_limited,
                        "live_argument_components": sum(
                            row.get("liveness") in
                            ("live_spill_slot", "always_live_by_ArgLiveInfo")
                            for row in arg_components)},
            "limits": ["GC maps identify pointer slots, not source variable names.",
                       "Register-only values and scalar arguments are not reconstructed.",
                       "A stored pointer is not proof of heap allocation or liveness.",
                       "Unsafe PCs and absent stack maps remain unresolved."]}
