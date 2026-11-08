"""Join only evidence-backed object, resource and captured-frame relationships.

The graph is a snapshot reference graph.  It deliberately leaves static
call-site capabilities disconnected from runtime objects unless a validated
frame/slot edge exists.  A path is never a timeline of executed statements.
"""
from __future__ import annotations


def join_analysis_graph(reference_graph: dict, artifact_analysis: dict,
                        goroutine_index: dict, frame_slots: list[dict], *,
                        max_nodes: int = 10000,
                        max_edges: int = 30000) -> dict:
    if max_nodes <= 0 or max_edges <= 0:
        raise ValueError("graph limits must be positive")
    nodes = {row["id"]: row for row in reference_graph.get("nodes", ())}
    edges = list(reference_graph.get("edges", ()))
    omitted = {"nodes": 0, "edges": 0}
    goroutines = {row["goid"]: row for row in goroutine_index.get("goroutines", ())}
    for slot in frame_slots:
        if slot.get("status") != "validated_pointer_slot":
            continue
        goid = slot.get("goid")
        if goid not in goroutines:
            continue
        frame_id = slot.get("frame_id")
        slot_va = slot.get("slot_va")
        if not isinstance(frame_id, str) or not isinstance(slot_va, int):
            continue
        root_id = f"frame_root:{frame_id}:{slot_va:x}"
        if root_id not in nodes:
            continue
        gid = f"goroutine:{goid}"
        if gid not in nodes:
            if len(nodes) >= max_nodes:
                omitted["nodes"] += 1
                continue
            g = goroutines[goid]
            nodes[gid] = {"id": gid, "kind": "goroutine_snapshot",
                          "goid": goid, "g_va": g.get("g_va"),
                          "status": g.get("status"),
                          "locations": list(g.get("locations", {}).values())}
        if len(edges) >= max_edges:
            omitted["edges"] += 1
        else:
            edges.append({"from": gid, "to": root_id,
                          "relation": "captured_frame_gc_pointer_root",
                          "basis": "validated_allgs_pcsp_frame_and_GC_stack_map",
                          "locations": slot.get("locations", [])})
    for artifact in artifact_analysis.get("artifacts", ()):
        if len(nodes) >= max_nodes:
            omitted["nodes"] += 1
            continue
        nodes[artifact["id"]] = {**artifact, "kind": artifact["kind"]}
    for edge in artifact_analysis.get("edges", ()):
        if edge["from"] not in nodes or edge["to"] not in nodes:
            continue
        if len(edges) >= max_edges:
            omitted["edges"] += 1
        else:
            edges.append(edge)
    return {
        "schema": "kkudrok-go127-linked-analysis-graph/1",
        "status": "partial" if any(omitted.values()) or
                  reference_graph.get("status") == "partial" or
                  artifact_analysis.get("status") == "partial"
                  else "bounded_complete",
        "nodes": list(nodes.values()), "edges": edges,
        "counts": {"nodes": len(nodes), "edges": len(edges),
                   "goroutine_roots": sum(n["kind"] == "goroutine_snapshot"
                                          for n in nodes.values()),
                   "artifacts": len(artifact_analysis.get("artifacts", ()))},
        "omitted": omitted,
        "limits": [
            "A path reflects captured references, not execution chronology.",
            "Unrelated static call sites and runtime objects are not joined by co-presence.",
            "Kernel object identity, live FD state and Pod membership require LiME.",
        ],
    }
