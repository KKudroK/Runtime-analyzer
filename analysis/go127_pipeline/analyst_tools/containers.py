"""Go 1.27.3 map and channel snapshot values from a typed Core address.

Inputs are a Go map/chan type descriptor address and the corresponding
runtime Map/hchan address, normally obtained from an already decoded typed
field.  The private runtime layout is accepted only with the tested profile.
Map group offsets and strides are read from the target's abi.MapType, so
``mapsplitgroup`` and indirect key/value storage are handled without assuming
one fixed slot layout.

Sources for the target layout:
https://github.com/golang/go/blob/go1.27.3/src/internal/abi/map.go
https://github.com/golang/go/blob/go1.27.3/src/internal/runtime/maps/map.go
https://github.com/golang/go/blob/go1.27.3/src/internal/runtime/maps/table.go
https://github.com/golang/go/blob/go1.27.3/src/internal/runtime/maps/group.go
https://github.com/golang/go/blob/go1.27.3/src/runtime/chan.go

Decoded queue/map entries are bytes present at the capture instant.  This
module does not establish allocation liveness, past operations, or delivery.
"""
from __future__ import annotations

import struct

from .objects import ObjectDecodeError, _read_value, _type
from .ref_graph import _objects_from, _walk_decoded
from ..profile import (HCHAN, PROFILE, SWISS_MAP, SWISS_TABLE,
                       private_layout_eligible)


MAX_CONTAINER_BYTES = 32 << 20
# Keep the public constants for callers of the earlier decoder while the
# authoritative profile and eligibility check live in profile.py.
PROFILE_ID = PROFILE["runtime_private_profile_id"]
LAYOUT_STATUS = "eligible_tested_baseline"


def _profile_ok(profile: dict) -> bool:
    return private_layout_eligible(profile)


def _missing(reason: str, *, kind: str) -> dict:
    return {"status": "unconfirmed", "kind": kind, "reason": reason,
            "entries": [], "queued_elements": []}


def _word(core, address: int) -> int:
    return struct.unpack("<Q", core.va(address, 8))[0]


def _loc(core, address: int, length: int, kind: str, raw: bytes | None = None) -> dict:
    return core.loc(va=address, length=length, raw=raw, kind=kind)


def _typed_value(core, module: dict, typ: dict, address: int,
                 *, max_value_bytes: int) -> dict:
    """Decode scalar values exactly; reuse the descriptor-driven decoder otherwise."""
    size, kind = typ["value_size"], typ["kind"]
    signed = {"int", "int8", "int16", "int32", "int64"}
    unsigned = {"uint", "uint8", "uint16", "uint32", "uint64", "uintptr"}
    if kind in signed | unsigned and size in (1, 2, 4, 8):
        raw = core.va(address, size)
        return {"status": "decoded", "scalar_kind": kind,
                "value": int.from_bytes(raw, "little", signed=kind in signed),
                "value_location": _loc(core, address, size, "Go127_typed_scalar", raw)}
    if kind == "bool" and size == 1:
        raw = core.va(address, 1)
        if raw[0] not in (0, 1):
            raise ObjectDecodeError("Go bool byte is not 0 or 1")
        return {"status": "decoded", "scalar_kind": "bool", "value": bool(raw[0]),
                "value_location": _loc(core, address, 1, "Go127_typed_scalar", raw)}
    if kind in ("float32", "float64") and size in (4, 8):
        raw = core.va(address, size)
        return {"status": "decoded", "scalar_kind": kind,
                "value": struct.unpack("<f" if size == 4 else "<d", raw)[0],
                "value_location": _loc(core, address, size, "Go127_typed_scalar", raw)}
    return _read_value(core, module, typ, address,
                       max_value_bytes=max_value_bytes, depth=1, visited=set())


def _map_layout(core, module: dict, type_va: int) -> dict:
    typ = _type(core, module, type_va)
    if typ["kind"] != "map" or not core.is_stored(type_va, SWISS_MAP["type_bytes"]):
        raise ObjectDecodeError("map type descriptor absent or not MapType")
    raw = core.va(type_va + SWISS_MAP["type_layout_offset"],
                  SWISS_MAP["type_layout_bytes"])
    (key_va, elem_va, group_va, _hasher, group_size,
     keys_off, key_stride, elems_off, elem_stride, _elem_off,
     flags) = struct.unpack_from("<10QI", raw)
    key, elem, group = (_type(core, module, va) for va in
                        (key_va, elem_va, group_va))
    if not 8 <= group_size <= (1 << 20) or group["value_size"] != group_size:
        raise ObjectDecodeError("MapType.GroupSize disagrees with Group descriptor")
    if flags & ~0xF:
        raise ObjectDecodeError("MapType flags outside known Go 1.27 set")
    key_size = 8 if flags & 4 else key["value_size"]
    elem_size = 8 if flags & 8 else elem["value_size"]
    if (not 0 <= keys_off <= group_size or not 0 <= elems_off <= group_size or
            (key_stride == 0 and key_size != 0) or
            (elem_stride == 0 and elem_size != 0) or
            keys_off + 7 * key_stride + key_size > group_size or
            elems_off + 7 * elem_stride + elem_size > group_size):
        raise ObjectDecodeError("MapType slot offsets/strides outside GroupSize")
    return {"type": typ, "key": key, "elem": elem, "group": group,
            "group_size": group_size, "keys_off": keys_off,
            "key_stride": key_stride, "elems_off": elems_off,
            "elem_stride": elem_stride, "indirect_key": bool(flags & 4),
            "indirect_elem": bool(flags & 8),
            "locations": [*typ["evidence"],
                          _loc(core, type_va + SWISS_MAP["type_layout_offset"],
                               len(raw), "Go127_MapType_storage_layout", raw)]}


def _map_entry_value(core, module: dict, typ: dict, address: int,
                     indirect: bool, max_value_bytes: int) -> tuple[dict, list[dict]]:
    locations = []
    if indirect:
        if not core.is_stored(address, 8):
            raise ObjectDecodeError("indirect map entry pointer not stored")
        pointer = _word(core, address)
        locations.append(_loc(core, address, 8, "Go127_indirect_map_entry_pointer"))
        if pointer == 0:
            raise ObjectDecodeError("occupied map slot has null indirect pointer")
        address = pointer
    size = typ["value_size"]
    if size == 0:
        return {"status": "zero_sized_value", "type": typ["name"]}, locations
    if size > max_value_bytes or not core.is_stored(address, size):
        raise ObjectDecodeError("map key/value bytes missing or over limit")
    locations.append(_loc(core, address, size, "Go127_typed_map_entry_bytes"))
    return _typed_value(core, module, typ, address,
                        max_value_bytes=max_value_bytes), locations


def decode_map(core, module: dict, profile: dict, type_va: int, map_va: int, *,
               max_entries: int = 4096, max_groups: int = 1024,
               max_value_bytes: int = 4096) -> dict:
    """Decode one Swiss map, including small and multi-table forms.

    A corrupt/missing group invalidates the *whole* count check; no partial
    entry list is returned as if it were complete.  ``Map.used`` and each
    ``table.used`` must equal occupied control-byte counts.
    """
    if not 1 <= max_entries <= 1_000_000 or not 1 <= max_groups <= 1_000_000 or \
            not 1 <= max_value_bytes <= (1 << 20):
        raise ValueError("map decode bounds out of range")
    if not _profile_ok(profile):
        return _missing("private Go map layout not validated for this build", kind="map")
    try:
        layout = _map_layout(core, module, type_va)
        if not core.is_stored(map_va, SWISS_MAP["header_bytes"]):
            raise ObjectDecodeError("Map header absent from Core")
        raw_header = core.va(map_va, SWISS_MAP["header_bytes"])
        used, _seed, directory_va, directory_len = struct.unpack_from("<4Q", raw_header)
        global_depth, global_shift, writing = struct.unpack_from(
            "<3B", raw_header, SWISS_MAP["global_depth"])
        if used > max_entries or directory_len > max_groups * 8:
            return {**_missing("map exceeds configured entry/directory bound", kind="map"),
                    "status": "size_limit", "used": used}
        if writing != 0:
            raise ObjectDecodeError("Map.writing nonzero during capture")
        if directory_len and (directory_len & (directory_len - 1) or
                              directory_len != 1 << global_depth or
                              global_shift != 64 - global_depth):
            raise ObjectDecodeError("Map directory geometry invalid")
        if directory_len == 0 and global_depth != 0:
            raise ObjectDecodeError("small Map has nonzero global depth")
        groups: list[tuple[int, int, int | None]] = []
        table_meta = []
        if directory_len == 0:
            if used > 8:
                raise ObjectDecodeError("small Map.used exceeds one group")
            if used and directory_va == 0:
                raise ObjectDecodeError("nonempty small Map has null group")
            if used:
                groups.append((directory_va, used, None))
        else:
            if directory_va == 0 or not core.is_stored(directory_va, directory_len * 8):
                raise ObjectDecodeError("Map directory absent from Core")
            directory = struct.unpack("<" + "Q" * directory_len,
                                      core.va(directory_va, directory_len * 8))
            unique_tables = list(dict.fromkeys(directory))
            if 0 in unique_tables or len(unique_tables) > max_groups:
                raise ObjectDecodeError("Map directory table pointers invalid or over limit")
            for table_va in unique_tables:
                if not core.is_stored(table_va, SWISS_TABLE["header_bytes"]):
                    raise ObjectDecodeError("Swiss table header missing")
                header = core.va(table_va, SWISS_TABLE["header_bytes"])
                tab_used, capacity, _growth = struct.unpack_from("<3H", header)
                local_depth = header[SWISS_TABLE["local_depth"]]
                index = struct.unpack_from("<q", header, SWISS_TABLE["index"])[0]
                data_va, length_mask = struct.unpack_from(
                    "<2Q", header, SWISS_TABLE["data"])
                n_groups = length_mask + 1
                if (capacity == 0 or capacity > 1024 or capacity != n_groups * 8 or
                        tab_used > capacity or local_depth > global_depth or
                        n_groups > max_groups or data_va == 0 or index < 0 or
                        index >= directory_len or directory[index] != table_va):
                    raise ObjectDecodeError("Swiss table geometry invalid")
                if len(groups) + n_groups > max_groups:
                    return {**_missing("map exceeds configured group bound", kind="map"),
                            "status": "size_limit", "used": used}
                table_meta.append({"table_va": table_va, "used": tab_used,
                                   "capacity": capacity, "group_count": n_groups,
                                   "location": _loc(core, table_va,
                                                    SWISS_TABLE["header_bytes"],
                                                    "Go127_swiss_table_header", header)})
                for j in range(n_groups):
                    groups.append((data_va + j * layout["group_size"], tab_used, table_va))

        if len(groups) * layout["group_size"] > MAX_CONTAINER_BYTES:
            return {**_missing("map group bytes exceed configured aggregate bound", kind="map"),
                    "status": "size_limit", "used": used}

        entries = []
        counts: dict[int | None, int] = {table["table_va"]: 0 for table in table_meta}
        counts[None] = 0
        for group_va, _expected, table_va in groups:
            size = layout["group_size"]
            if size > MAX_CONTAINER_BYTES or not core.is_stored(group_va, size):
                raise ObjectDecodeError("Swiss group bytes missing")
            ctrl = core.va(group_va, 8)
            for slot, marker in enumerate(ctrl):
                if marker & 0x80:
                    if marker not in ((0x80,) if table_va is None else (0x80, 0xFE)):
                        raise ObjectDecodeError("Swiss control byte invalid for map mode")
                    continue  # empty or deleted, not a current map entry
                key_va = group_va + layout["keys_off"] + slot * layout["key_stride"]
                elem_va = group_va + layout["elems_off"] + slot * layout["elem_stride"]
                key, key_locs = _map_entry_value(
                    core, module, layout["key"], key_va, layout["indirect_key"], max_value_bytes)
                elem, elem_locs = _map_entry_value(
                    core, module, layout["elem"], elem_va, layout["indirect_elem"], max_value_bytes)
                entries.append({"group_va": group_va, "slot": slot, "key": key, "elem": elem,
                                "locations": [_loc(core, group_va, 8, "Go127_swiss_group_ctrl", ctrl),
                                              *key_locs, *elem_locs]})
                counts[table_va] += 1
        if len(entries) != used or any(counts[t["table_va"]] != t["used"] for t in table_meta):
            raise ObjectDecodeError("Map.used/table.used disagrees with occupied ctrl bytes")
        return {"schema": "kkudrok-go127-map-contents/1", "kind": "map",
                "status": "decoded_snapshot_entries", "map_va": map_va,
                "map_type_va": type_va, "map_type": layout["type"]["name"],
                "key_type": layout["key"]["name"],
                "elem_type": layout["elem"]["name"],
                "used": used, "directory_len": directory_len,
                "layout_mode": "small_group" if directory_len == 0 else "directory_tables",
                "table_meta": table_meta, "entries": entries,
                "locations": [*layout["locations"],
                              _loc(core, map_va, SWISS_MAP["header_bytes"],
                                   "Go127_swiss_map_header", raw_header)],
                "execution": "not_established", "allocation": "not_assessed"}
    except (ObjectDecodeError, ValueError, OverflowError, struct.error) as exc:
        return _missing(str(exc), kind="map")


def decode_channel(core, module: dict, profile: dict, type_va: int,
                   channel_va: int, *, max_entries: int = 4096,
                   max_value_bytes: int = 4096) -> dict:
    """Decode the queued ring-buffer elements of one ``runtime.hchan``."""
    if not 1 <= max_entries <= 1_000_000 or not 1 <= max_value_bytes <= (1 << 20):
        raise ValueError("channel decode bounds out of range")
    if not _profile_ok(profile):
        return _missing("private Go hchan layout not validated for this build", kind="chan")
    try:
        typ = _type(core, module, type_va)
        if typ["kind"] != "chan" or not core.is_stored(type_va + 48, 8):
            raise ObjectDecodeError("channel type descriptor absent or not ChanType")
        elem_type_va = _word(core, type_va + 48)
        elem = _type(core, module, elem_type_va)
        if not core.is_stored(channel_va, HCHAN["header_bytes"]):
            raise ObjectDecodeError("hchan header absent from Core")
        header = core.va(channel_va, HCHAN["header_bytes"])
        qcount, capacity, buffer_va = struct.unpack_from("<3Q", header)
        elem_size = struct.unpack_from("<H", header, HCHAN["elem_size"])[0]
        closed = struct.unpack_from("<I", header, HCHAN["closed"])[0]
        actual_elem_type_va = struct.unpack_from("<Q", header, HCHAN["elem_type"])[0]
        sendx, recvx = struct.unpack_from("<2Q", header, HCHAN["sendx"])
        if elem_type_va != actual_elem_type_va or elem_size != elem["value_size"]:
            raise ObjectDecodeError("hchan element type/size disagrees with ChanType")
        if qcount > max_entries:
            return {**_missing("queued element count exceeds configured bound", kind="chan"),
                    "status": "size_limit", "qcount": qcount}
        if (closed not in (0, 1) or qcount > capacity or
                (capacity == 0 and qcount != 0) or
                (capacity and (sendx >= capacity or recvx >= capacity))):
            raise ObjectDecodeError("hchan queue indexes/count invalid or over bound")
        if capacity and elem_size and buffer_va + capacity * elem_size > (1 << 64):
            raise ObjectDecodeError("hchan ring address arithmetic overflows uintptr")
        if capacity and sendx != (recvx + qcount) % capacity:
            raise ObjectDecodeError("hchan sendx/recvx/count ring relation invalid")
        if qcount and buffer_va == 0:
            raise ObjectDecodeError("nonempty hchan has null buffer")
        if qcount and elem_size > max_value_bytes:
            return {**_missing("channel element exceeds configured byte bound", kind="chan"),
                    "status": "size_limit", "qcount": qcount}
        if qcount * elem_size > MAX_CONTAINER_BYTES:
            return {**_missing("queued bytes exceed configured aggregate bound", kind="chan"),
                    "status": "size_limit", "qcount": qcount}
        entries = []
        for index in range(qcount):
            ring_index = (recvx + index) % capacity
            address = buffer_va + ring_index * elem_size
            if elem_size and not core.is_stored(address, elem_size):
                raise ObjectDecodeError("queued channel element bytes missing")
            if elem_size:
                value = _typed_value(core, module, elem, address,
                                     max_value_bytes=max_value_bytes)
                locations = [_loc(core, address, elem_size,
                                  "Go127_hchan_queued_element")]
            else:
                value = {"status": "zero_sized_value", "type": elem["name"]}
                locations = []
            entries.append({"queue_index": index, "ring_index": ring_index,
                            "element_va": address, "value": value,
                            "locations": locations})
        return {"schema": "kkudrok-go127-channel-contents/1", "kind": "chan",
                "status": "decoded_snapshot_queue", "channel_va": channel_va,
                "channel_type_va": type_va, "channel_type": typ["name"],
                "element_type": elem["name"], "qcount": qcount,
                "capacity": capacity, "closed": bool(closed),
                "sendx": sendx, "recvx": recvx,
                "queued_elements": entries,
                "locations": [*typ["evidence"],
                              _loc(core, channel_va, HCHAN["header_bytes"],
                                   "Go127_hchan_header", header)],
                "execution": "not_established", "allocation": "not_assessed",
                "meaning": "values queued in this hchan snapshot; delivery/order of past operations not inferred"}
    except (ObjectDecodeError, ValueError, OverflowError, struct.error) as exc:
        return _missing(str(exc), kind="chan")


def decode_containers_in_report(core, recovery: dict, profile: dict,
                                objects_report: dict, *,
                                max_fields: int = 1024,
                                max_entries: int = 4096) -> dict:
    """Decode map/chan fields reached from analyst-provided typed roots.

    This does not discover all containers in the heap.  It consumes only
    descriptor-validated fields in ``run_objects`` output and locates the
    matching module by the descriptor's *actual address range*.
    """
    if not 1 <= max_fields <= 100_000:
        raise ValueError("max_fields out of range")
    objects, _report = _objects_from(objects_report)
    decoded, traversal_truncated = _walk_decoded(objects, max_fields)
    results, unresolved, seen = [], [], set()
    fields_seen = 0
    for obj in decoded:
        if obj.get("layout_source") not in (None, "in_core_abi_struct_descriptor"):
            continue
        for field in obj.get("fields", ()):
            if field.get("type_kind") not in ("map", "chan"):
                continue
            fields_seen += 1
            if fields_seen > max_fields:
                break
            field_va = obj["object_va"] + field["offset"]
            type_va = field.get("type_va")
            if not isinstance(type_va, int) or not core.is_stored(field_va, 8):
                unresolved.append({"field_va": field_va, "kind": field.get("type_kind"),
                                   "reason": "field pointer word or type descriptor absent"})
                continue
            target_va = _word(core, field_va)
            if target_va == 0:
                results.append({"kind": field["type_kind"], "status": "nil_container",
                                "field_va": field_va, "type_va": type_va,
                                "locations": [_loc(core, field_va, 8,
                                                   "Go127_nil_container_pointer")]})
                continue
            key = field["type_kind"], type_va, target_va
            if key in seen:
                continue
            seen.add(key)
            module = next((module for module in recovery.get("modules", ())
                           if module.get("layout") and
                           module["layout"]["all_type_data_range"][0] <= type_va <
                           module["layout"]["all_type_data_range"][1]), None)
            if module is None:
                unresolved.append({"field_va": field_va, "kind": field["type_kind"],
                                   "reason": "descriptor not in validated module type range"})
                continue
            if field["type_kind"] == "map":
                result = decode_map(core, module, profile, type_va, target_va,
                                    max_entries=max_entries)
            else:
                result = decode_channel(core, module, profile, type_va, target_va,
                                        max_entries=max_entries)
            result["field_va"] = field_va
            result["field_name"] = field.get("name")
            result["owner_object_va"] = obj["object_va"]
            result["field_location"] = _loc(core, field_va, 8,
                                             "Go127_container_pointer_field")
            results.append(result)
        if fields_seen > max_fields:
            break
    return {"schema": "kkudrok-go127-typed-containers/1",
            "status": "partial" if traversal_truncated or fields_seen > max_fields
            else "bounded_complete",
            "containers": results, "unresolved": unresolved,
            "field_count": min(fields_seen, max_fields),
            "limits": ["Only containers reachable from already decoded typed roots are examined.",
                       "Queued/map values are snapshot bytes, not proof of prior operations or liveness."]}
