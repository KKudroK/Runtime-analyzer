"""Bounded, provenance-preserving references from *decoded* Go objects.

The input is the result of ``run_objects`` (or several equivalent decoded
objects).  An edge means that stored Core bytes contain a pointer or that a
validated descriptor embeds a value.  It never means that the heap allocation
is live, a function ran, or a resource was used.  Unknown targets remain
address-only nodes instead of being assigned a guessed Go type.

The graph deliberately does not scan every word in the heap.  Such a scan
would turn integers and old allocation bytes into apparent references.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Iterable


def _objects_from(report_or_objects: dict | Iterable[dict]) -> tuple[list[dict], dict]:
    if isinstance(report_or_objects, dict):
        return list(report_or_objects.get("objects", ())), report_or_objects
    return list(report_or_objects), {}


def _object_id(obj: dict) -> str:
    return f"object:{obj['object_va']:x}:{obj['type_va']:x}"


def _walk_decoded(objects: list[dict], limit: int) -> tuple[list[dict], bool]:
    """Include nested pointer and embedded-struct decodes, once per VA/type."""
    queue = deque(objects)
    seen: set[tuple[int, int]] = set()
    rows = []
    while queue and len(rows) < limit:
        obj = queue.popleft()
        if not isinstance(obj, dict) or obj.get("status") != "decoded_bytes":
            continue
        va, type_va = obj.get("object_va"), obj.get("type_va")
        if not isinstance(va, int) or not isinstance(type_va, int):
            continue
        key = va, type_va
        if key in seen:
            continue
        seen.add(key)
        rows.append(obj)
        for field in obj.get("fields", ()):
            child = field.get("value", {}).get("pointee")
            if isinstance(child, dict):
                queue.append(child)
    return rows, bool(queue)


def build_reference_graph(report_or_objects: dict | Iterable[dict], *,
                          frame_slots: Iterable[dict] = (),
                          method_receivers: Iterable[dict] = (),
                          max_nodes: int = 4096,
                          max_edges: int = 16384) -> dict:
    """Build explicit root/object/data edges from already interpreted bytes.

    ``frame_slots`` is an optional future input from a stack-map decoder.
    Only rows marked ``validated_pointer_slot`` are connected; a plausible
    stack word alone is never promoted to a frame-variable edge.
    """
    if not 1 <= max_nodes <= 100_000 or not 1 <= max_edges <= 1_000_000:
        raise ValueError("graph bounds out of range")
    objects, report = _objects_from(report_or_objects)
    # A typed receiver is reached from a live, compiler-described argument
    # spill.  Its decoded object is admitted separately from an analyst's
    # manually hypothesized global type.  The source remains explicit below.
    method_receivers = list(method_receivers)
    objects.extend(row["object"] for row in method_receivers
                   if row.get("status") == "typed_receiver_spill_candidate"
                   and isinstance(row.get("object"), dict))
    decoded, scan_truncated = _walk_decoded(objects, max_nodes)
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    edge_keys: set[tuple[str, str, str, str]] = set()
    omitted = {"nodes": 0, "edges": 0}

    def add_node(identifier: str, kind: str, **values) -> bool:
        if identifier in nodes:
            return True
        if len(nodes) >= max_nodes:
            omitted["nodes"] += 1
            return False
        nodes[identifier] = {"id": identifier, "kind": kind, **values}
        return True

    def add_edge(source: str, target: str, relation: str, *,
                 field: str = "", locations: list[dict] | None = None,
                 basis: str) -> None:
        if source not in nodes or target not in nodes:
            return
        key = source, target, relation, field
        if key in edge_keys:
            return
        if len(edges) >= max_edges:
            omitted["edges"] += 1
            return
        edge_keys.add(key)
        edges.append({"from": source, "to": target, "relation": relation,
                      "field": field, "basis": basis,
                      "locations": [loc for loc in (locations or []) if loc]})

    by_va: dict[int, list[str]] = defaultdict(list)
    for obj in decoded:
        identifier = _object_id(obj)
        if add_node(identifier, "typed_object", va=obj["object_va"],
                    type_va=obj["type_va"], type=obj.get("type"),
                    allocation="not_assessed", execution="not_established",
                    layout_source=obj.get("layout_source"),
                    locations=obj.get("locations", [])):
            by_va[obj["object_va"]].append(identifier)

    def target_id(va: int) -> str | None:
        if not isinstance(va, int) or va == 0:
            return None
        candidates = by_va.get(va, ())
        if len(candidates) == 1:
            return candidates[0]
        identifier = f"address:{va:x}"
        if not add_node(identifier, "address_only", va=va,
                        status=("ambiguous_type" if candidates else "type_unresolved"),
                        allocation="not_assessed", execution="not_established"):
            return None
        return identifier

    for obj in decoded:
        source = _object_id(obj)
        if source not in nodes:
            continue
        for field in obj.get("fields", ()):
            value = field.get("value", {})
            name = field.get("name", f"field_{field.get('index', '?')}")
            kind = field.get("type_kind")
            locations = [value.get("value_location"), *field.get("locations", [])]
            child = value.get("pointee")
            if isinstance(child, dict) and child.get("status") == "decoded_bytes":
                dest = _object_id(child)
                add_edge(source, dest,
                         "embedded_value" if kind == "struct" else "typed_pointer_field",
                         field=name, locations=locations,
                         basis="descriptor_field_and_stored_object_bytes")
            elif kind == "ptr" and value.get("status") == "decoded":
                dest = target_id(value.get("pointer_va"))
                if dest:
                    add_edge(source, dest, "pointer_field_untyped_target",
                             field=name, locations=locations,
                             basis="descriptor_field_and_stored_pointer_word")
            elif kind == "interface" and value.get("status") == "concrete_type_validated":
                # Interface data can be a direct value.  Link only an actual
                # decoded pointee, never an arbitrary data word.
                pass
            if kind == "slice" and value.get("status") == "decoded":
                backing = value.get("backing", {})
                for index, va in enumerate(backing.get("pointer_values_va", ())):
                    dest = target_id(va)
                    if dest:
                        add_edge(source, dest, "slice_pointer_element",
                                 field=f"{name}[{index}]",
                                 locations=[backing.get("location"), *locations],
                                 basis="stored_slice_header_and_pointer_array")
            if kind in ("string", "slice") and value.get("status") == "decoded":
                backing = value.get("backing", {})
                data_va = value.get("data_va")
                if (isinstance(backing, dict) and backing.get("location") and
                        isinstance(data_va, int) and data_va):
                    identifier = f"data:{data_va:x}"
                    if add_node(identifier, "stored_backing_bytes", va=data_va,
                                length=value.get("length"),
                                locations=[backing["location"]]):
                        add_edge(source, identifier, "backing_bytes",
                                 field=name,
                                 locations=[*locations, backing["location"]],
                                 basis="stored_header_and_backing_bytes")

    root = report.get("root") or {}
    root_source = report.get("root_source", "gc_global_pointer_slot")
    # The manual objects command may select a validated *frame* GC slot.
    # Its edge is built below from frame_slots; labeling it as a global
    # would fabricate a second, stronger provenance for the same bytes.
    if root_source == "gc_global_pointer_slot" and isinstance(root.get("slot_va"), int):
        root_id = f"global_root:{root['slot_va']:x}"
        add_node(root_id, "global_root", slot_va=root["slot_va"],
                 status=root.get("pointer_status"),
                 type_origin=report.get("type_hypothesis_origin"),
                 locations=root.get("evidence", []))
        roots = (report.get("root_extra") or {}).get("pointers_va")
        if roots is None:
            roots = [root.get("pointer_value")]
        for index, va in enumerate(roots):
            dest = target_id(va)
            if dest:
                add_edge(root_id, dest, "global_root_pointer",
                         field=f"[{index}]" if len(roots) > 1 else "",
                         locations=root.get("evidence", []),
                         basis="validated_gc_global_slot_and_analyst_type_hypothesis")

    pending_frames = []
    for slot in frame_slots:
        if slot.get("status") != "validated_pointer_slot":
            pending_frames.append({"frame_id": slot.get("frame_id"),
                                   "slot_va": slot.get("slot_va"),
                                   "reason": "stack_slot_not_validated"})
            continue
        if not isinstance(slot.get("slot_va"), int) or not isinstance(slot.get("frame_id"), str):
            pending_frames.append({"reason": "frame_slot_identity_missing"})
            continue
        fid = f"frame_root:{slot['frame_id']}:{slot['slot_va']:x}"
        add_node(fid, "frame_root", frame_id=slot["frame_id"],
                 slot_va=slot["slot_va"], locations=slot.get("locations", []),
                 analyst_selected=(root_source == "gc_frame_pointer_slot" and
                                   root.get("slot_va") == slot["slot_va"] and
                                   root.get("frame_id") == slot["frame_id"]))
        dest = target_id(slot.get("pointer_va"))
        if dest:
            add_edge(fid, dest, "frame_pointer_slot",
                     locations=slot.get("locations", []),
                     basis="validated_stack_map_and_stored_pointer_word")

    for receiver in method_receivers:
        if receiver.get("status") != "typed_receiver_spill_candidate":
            continue
        obj = receiver.get("object")
        if not isinstance(obj, dict) or obj.get("status") != "decoded_bytes":
            continue
        if (obj.get("object_va") != receiver.get("receiver_object_va") or
                obj.get("type_va") != receiver.get("struct_type_va")):
            continue
        slot_va = receiver.get("slot_va")
        goid = receiver.get("goid")
        depth = receiver.get("frame_depth")
        if not all(isinstance(v, int) for v in (slot_va, goid, depth)):
            continue
        root_id = f"method_receiver_root:{goid}:{depth}:{slot_va:x}"
        dest = _object_id(obj)
        if add_node(root_id, "frame_root", frame_id=f"pcsp:{goid}:{depth}",
                    slot_va=slot_va, function=receiver.get("function"),
                    receiver_pointer_type=receiver.get("receiver_pointer_type"),
                    source="live_ArgInfo_spill_and_GC_pointer_map",
                    locations=receiver.get("locations", [])):
            add_edge(root_id, dest, "method_receiver_live_spill",
                     locations=receiver.get("locations", []),
                     basis="ArgInfo_ArgLiveInfo_GC_pointer_map_and_exact_type_descriptor")

    return {"schema": "kkudrok-go127-reference-graph/1", "status": "partial" if
            scan_truncated or omitted["nodes"] or omitted["edges"] else "bounded_complete",
            "nodes": list(nodes.values()), "edges": edges,
            "counts": {"typed_objects": sum(n["kind"] == "typed_object" for n in nodes.values()),
                       "nodes": len(nodes), "edges": len(edges)},
            "omitted": omitted, "scan_truncated": scan_truncated,
            "pending_frame_slots": pending_frames,
            "limits": ["A pointer edge is a snapshot byte observation, not proof of object liveness or execution.",
                       "Root object types supplied by an analyst remain hypotheses.",
                       "An address-only node has no proven Go type or allocation state."]}


def paths_to_roots(graph: dict, target: str, *, max_depth: int = 16,
                   max_paths: int = 32) -> dict:
    """Find bounded shortest reverse paths to explicit global/frame roots."""
    if max_depth < 0 or max_paths < 1:
        raise ValueError("invalid path bounds")
    nodes = {row["id"]: row for row in graph.get("nodes", ())}
    if target not in nodes:
        return {"status": "target_absent", "paths": []}
    incoming: dict[str, list[dict]] = defaultdict(list)
    for edge in graph.get("edges", ()):
        incoming[edge["to"]].append(edge)
    queue = deque([(target, [target], [])])
    paths, visited = [], {target: 0}
    while queue and len(paths) < max_paths:
        current, reverse_nodes, reverse_edges = queue.popleft()
        if nodes[current]["kind"] in ("global_root", "frame_root"):
            paths.append({"nodes": list(reversed(reverse_nodes)),
                          "edges": list(reversed(reverse_edges)),
                          "meaning": "snapshot_reference_path; not proven liveness or execution"})
            continue
        if len(reverse_edges) >= max_depth:
            continue
        for edge in incoming[current]:
            predecessor = edge["from"]
            if predecessor in reverse_nodes:
                continue
            depth = len(reverse_edges) + 1
            if visited.get(predecessor, depth) < depth:
                continue
            visited[predecessor] = depth
            queue.append((predecessor, [*reverse_nodes, predecessor],
                          [*reverse_edges, edge]))
    return {"status": "paths_found" if paths else "no_root_path_in_index",
            "paths": paths, "search_truncated": bool(queue)}
