"""Bounded Core-only passes layered on the validated Go 1.27 base index.

Each pass reports its own coverage and failure.  A failed or unsupported
decoder never turns into an empty "nothing found" result.  The output is
analysis of a captured instant, not an execution trace or a kernel assertion.
The receiver pass consumes frame storage from the earlier passes, but retains
its own result and failure status in the pipeline.
"""
from __future__ import annotations

from bisect import bisect_right

from ..analyst_tools.analysis_graph import join_analysis_graph
from ..analyst_tools.artifacts import build_artifact_candidates
from ..analyst_tools.containers import decode_containers_in_report
from ..analyst_tools.objects import (decode_live_method_receivers,
                                     interpret_resources)
from ..analyst_tools.ref_graph import build_reference_graph
from ..analyst_tools.resources import extract_resources
from ..indexing.cfg import index_cfg
from ..indexing.line_table import GoLineMapper, index_line_table
from ..indexing.stack_maps import index_frame_storage
from ..indexing.unwind import index_execution_context
from ..indexing.waits import index_wait_objects


def _safe(name: str, function, *args, **kwargs) -> dict:
    try:
        return function(*args, **kwargs)
    except (ValueError, KeyError, TypeError, OverflowError) as exc:
        return {"status": "decoder_error", "stage": name,
                "reason": f"{type(exc).__name__}: {exc}"}


def _block_for(pc: int, function_entry: int, cfg_by_entry: dict[int, dict]) -> dict:
    row = cfg_by_entry.get(function_entry)
    if row is None:
        return {"status": "function_outside_cfg_budget"}
    if row.get("status") == "skipped":
        return {"status": "cfg_function_skipped",
                "reason": row.get("reason")}
    matches = [block for block in row.get("blocks", ())
               if block["start_pc"] <= pc < block["end_pc"]]
    if len(matches) != 1:
        return {"status": "block_unresolved"}
    instructions = matches[0]["instruction_pcs"]
    at = bisect_right(instructions, pc) - 1
    if at < 0:
        return {"status": "instruction_unresolved_in_block"}
    return {"status": "static_block_location",
            "block_start_pc": matches[0]["start_pc"],
            "block_end_pc": matches[0]["end_pc"],
            "instruction_pc": instructions[at],
            "pc_offset_in_instruction": pc - instructions[at],
            "cfg_function_status": row["status"]}


def analyze_extended_core(core, recovery: dict, profile: dict,
                          goroutines: dict, calls: list[dict], *,
                          max_cfg_functions: int = 256,
                          cfg_byte_budget: int = 8 << 20,
                          max_line_sites: int = 4000) -> dict:
    """Add location, CFG, thread/g, wait and (where safe) frame context.

    Observed PCs are prioritized, followed by application static call sites.
    These limits are input-agnostic and explicit in the result.  The full
    per-instruction mapper remains callable separately without this cap.
    """
    if max_cfg_functions <= 0 or cfg_byte_budget <= 0 or max_line_sites <= 0:
        raise ValueError("extended-analysis limits must be positive")
    execution = _safe("execution_context", index_execution_context,
                      core, recovery, profile, goroutines)
    frame_storage = _safe("frame_storage", index_frame_storage,
                          core, recovery, profile, execution)
    waits = _safe("wait_objects", index_wait_objects,
                  core, recovery, profile, goroutines)
    observed_entries = {frame["function_entry"]
                        for trace in execution.get("goroutine_traces", ())
                        for frame in trace.get("frames", ())
                        if isinstance(frame.get("function_entry"), int)}
    cfg = _safe("cfg", index_cfg, core, recovery, profile,
                byte_budget=cfg_byte_budget,
                max_functions=max_cfg_functions,
                priority_entries=observed_entries)

    seen = set()
    pcs = []

    def add(pc):
        if isinstance(pc, int) and pc > 0 and pc not in seen and len(pcs) < max_line_sites:
            seen.add(pc)
            pcs.append(pc)

    for trace in execution.get("goroutine_traces", ()):
        for frame in trace.get("frames", ()):
            add(frame.get("symbol_pc"))
    for thread in core.threads:
        add(thread.get("registers", {}).get("rip"))
    for g in goroutines.get("goroutines", ()):
        for frame in g.get("frames", ()):
            add(frame.get("pc"))
    for call in calls:
        if call.get("caller_category") == "application":
            add(call.get("call_pc"))
    for call in calls:
        add(call.get("call_pc"))
    line_table = _safe("line_table", index_line_table,
                       core, recovery, profile, pcs=pcs)
    all_call_pcs = {call.get("call_pc") for call in calls
                    if isinstance(call.get("call_pc"), int)}
    line_table["selection"] = {
        "selected_pc_count": len(pcs), "max_line_sites": max_line_sites,
        "static_call_sites_omitted_by_limit": len(all_call_pcs - seen),
    }

    # A return PC is the instruction *after* a call.  The Go line mapper may
    # subtract one only when the frame explicitly records that return PC.
    cfg_by_entry = {row["function_entry"]: row
                    for row in cfg.get("functions", ())}
    mapper = None
    if execution.get("goroutine_traces"):
        try:
            mapper = GoLineMapper(core, recovery)
        except (ValueError, KeyError, TypeError):
            pass
    for trace in execution.get("goroutine_traces", ()):
        for frame in trace.get("frames", ()):
            if mapper is None:
                frame["source_status"] = "mapper_unavailable"
                continue
            # The unwind step already separated the frame's raw pc (used for
            # pcsp/stack maps) from its symbol PC (the call-site/trap source
            # address).  A second pc-1 here would move it to the wrong line.
            located = _safe("frame_line", mapper.locate, frame["symbol_pc"])
            frame["source_location"] = located
            frame["logical_inline_frames"] = located.get("frames", [])
            frame["source_status"] = located.get("status", "decoder_error")
            frame["cfg_block"] = _block_for(
                frame["symbol_pc"], frame["function_entry"], cfg_by_entry)
            frame["location_consistency"] = (
                "same_physical_function" if
                located.get("function_entry") == frame["function_entry"] else
                "source_unresolved_or_function_mismatch")
    # Keep source-level inline calls separate from captured physical frames.
    # One physical frame may yield several logical source positions, but no
    # additional stack or variable bytes are implied by those logical rows.
    for trace in execution.get("goroutine_traces", ()):
        logical = []
        for frame in trace.get("frames", ()):
            for index, source in enumerate(frame.get("logical_inline_frames", ())):
                logical.append({"physical_depth": frame["depth"],
                                "logical_depth_within_physical": index,
                                "physical_function": frame["function"],
                                "pc": frame["symbol_pc"],
                                "pc_semantics": frame.get("pc_semantics"),
                                "name": source["name"], "kind": source["kind"],
                                "file": source["file"], "line": source["line"]})
        trace["logical_frames"] = logical
        trace["logical_frame_count"] = len(logical)
    frame_rows = [frame for trace in execution.get("goroutine_traces", ())
                  for frame in trace.get("frames", ())]
    return {
        "status": "partial" if any(
            row.get("status") not in ("complete", "bounded_complete")
            for row in (execution, frame_storage, waits, cfg, line_table))
            else "bounded_core_analysis",
        "line_table": line_table, "cfg": cfg,
        "execution_context": execution, "frame_storage": frame_storage,
        "wait_objects": waits,
        "location_summary": {
            "physical_frames": len(frame_rows),
            "source_mapped_frames": sum(
                frame.get("source_status") == "mapped" for frame in frame_rows),
            "frames_in_cfg_blocks": sum(
                frame.get("cfg_block", {}).get("status") == "static_block_location"
                for frame in frame_rows),
            "logical_inline_frames": sum(
                source.get("kind") == "inlined"
                for frame in frame_rows
                for source in frame.get("logical_inline_frames", ())),
            "observed_function_entries_prioritized": len(observed_entries),
        },
        "limits": [
            "CFG and source lines are static code metadata, not executed-path history.",
            "An inline logical frame does not reconstruct its local values.",
            "Kernel fd/VMA/Pod claims require LiME and capture-time correlation.",
        ],
    }


def analyze_method_receiver_objects(core, recovery: dict, profile: dict,
                                    types: dict, goroutines: dict,
                                    extended: dict) -> dict:
    """Produce a bounded Core-only graph from validated live receiver slots.

    This pass never infers a receiver solely from a method name: ArgInfo,
    ArgLiveInfo, the GC argument bitmap, and an in-Core pointer descriptor
    must agree.  The pipeline reports its status separately from the earlier
    CFG, frame, and wait passes.
    """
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
    artifacts = build_artifact_candidates(
        object_report, reference_graph=graph, resource_analysis=resources)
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
