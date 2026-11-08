"""Connect captured method-receiver spills to typed objects and artifacts.

This path uses only Core bytes and compiler/runtime metadata already validated
by the main pipeline.  It never infers a receiver solely from a method name:
ArgInfo, ArgLiveInfo, the GC argument bitmap and an exact in-Core pointer
descriptor must also agree.  Each downstream stage retains its own status.
"""
from __future__ import annotations

from ..analyst_tools.analysis_graph import join_analysis_graph
from ..analyst_tools.artifacts import build_artifact_candidates
from ..analyst_tools.containers import decode_containers_in_report
from ..analyst_tools.objects import (decode_live_method_receivers,
                                     interpret_resources)
from ..analyst_tools.ref_graph import build_reference_graph
from ..analyst_tools.resources import extract_resources


def analyze_method_receiver_objects(core, recovery: dict, profile: dict,
                                    types: dict, goroutines: dict,
                                    extended: dict) -> dict:
    """Produce a bounded Core-only graph from validated live receiver slots."""
    frame_storage = extended.get("frame_storage") or {}
    receivers = decode_live_method_receivers(
        core, recovery, profile, types, frame_storage)
    if receivers.get("status") not in ("bounded_complete", "partial"):
        return {"status": receivers.get("status", "evidence_missing"),
                "reason": receivers.get("reason"),
                "method_receivers": receivers,
                "reference_graph": None, "containers": None,
                "resources": None, "artifacts": None,
                "linked_graph": None}

    decoded = [row["object"] for row in receivers.get("receivers", ())
               if row.get("status") == "typed_receiver_spill_candidate"
               and row.get("object", {}).get("status") == "decoded_bytes"]
    views = [{"object_va": obj.get("object_va"),
              "views": interpret_resources(core, obj)} for obj in decoded]
    object_report = {"objects": decoded, "resource_views": views}
    frame_slots = [
        {**row, "status": "validated_pointer_slot",
         "frame_id": f"pcsp:{row['goid']}:{row['frame_depth']}"}
        for row in frame_storage.get("pointer_slots", ())
        if row.get("status") == "pointer_bytes_observed"]

    graph = build_reference_graph(
        object_report, frame_slots=frame_slots,
        method_receivers=receivers.get("receivers", ()))
    containers = decode_containers_in_report(core, recovery, profile,
                                             object_report)
    resources = extract_resources(object_report)
    artifacts = build_artifact_candidates(object_report, reference_graph=graph)
    linked = join_analysis_graph(graph, artifacts, goroutines,
                                 frame_slots)
    partial = any(row.get("status") == "partial" for row in
                  (receivers, graph, containers, resources, artifacts, linked))
    return {"status": "partial" if partial else "bounded_complete",
            "method_receivers": receivers,
            "reference_graph": graph,
            "containers": containers,
            "resources": resources,
            "artifacts": artifacts,
            "linked_graph": linked,
            "limits": [
                "A live receiver spill is a capture-time candidate, not a source variable name.",
                "The graph is a captured reference relation, not execution history.",
                "Heap allocation state and kernel FD/Pod state remain unconfirmed.",
            ]}
