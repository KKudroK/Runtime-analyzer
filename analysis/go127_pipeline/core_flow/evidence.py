"""관측 결과를 증거 노드/관계로 변환한다 (이전 evidence.py + runtime_views.py).

정적 CALL, 실제 스레드 RIP, 타입 구간, 앞으로의 P-code 후보는 서로 다른
주장이다. 하나의 L0~L4 숫자로 합치지 않고 구조·할당·실행·결과 축으로
기록한다. 모든 노드에는 해당 프로세스의 수집 시간 구간이 붙는다.
"""
from __future__ import annotations

from .. import SCHEMA


def os_thread_registers(core, recovery: dict) -> list[dict]:
    """기존 함수 색인의 RIP 이름을 원래 NT_PRSTATUS 위치와 연결한다.

    CoreImage가 파싱한 레지스터와 note 원본 위치를 재사용한다. 한 tid의
    레지스터가 누락되면 값을 만들어 넣지 않는다.
    """
    original = {row.get("tid"): row for row in core.threads}
    rows = []
    for resolved in recovery["thread_pc_symbols"]:
        source = original.get(resolved["tid"], {})
        rows.append({
            "tid": resolved["tid"],
            "ppid": source.get("ppid"),
            "rip": resolved["rip"],
            "function": resolved["function"],
            "registers": source.get("registers", {}),
            "evidence": source.get("evidence"),
            "pid_ppid_evidence": source.get("pid_ppid_evidence"),
            "meaning": "stopped OS-thread register snapshot; goroutine frame not decoded",
        })
    return rows


def pending_decoders() -> dict:
    """실제로 아직 구현되지 않은 경로를 기계가 읽을 수 있게 표시한다.

    타입 설명자 색인은 이미 가능하다. 객체 필드와 일부 자원도 분석자가
    뿌리와 타입을 지정하면 읽는다. 자동 타입 귀속, 할당 상태, 지역값과
    반환값 흐름은 별도 문제이므로 빈 배열 대신 정확한 상태를 남긴다.
    """
    return {
        "heap_slots": {
            "status": "not_implemented",
            "requires": ["mheap/mspan profile", "isFree rule", "capture atomicity check"],
        },
        "automatic_global_type_binding": {
            "status": "not_implemented",
            "requires": ["cross-branch allocator-to-global value flow",
                         "GC write-barrier path validation"],
        },
        "typed_objects_and_resources": {
            "status": "manual_type_hypothesis_only",
            "requires": ["proven root-to-type binding for automatic pipeline",
                         "mspan allocation status for stronger claims"],
        },
        "goroutine_arguments_and_locals": {
            "status": "not_implemented",
            "requires": ["frame/stack maps", "Go ABI-aware value recovery"],
        },
        "return_to_next_call_value_flow": {
            "status": "not_implemented",
            "requires": ["per-call register/stack values", "alias and branch validation"],
        },
        "lime_correlation": {
            "status": "input_not_provided",
            "requires": ["LiME", "PID namespace mapping", "start time", "time gap"],
        },
    }


def node(context, kind: str, ident: str, values: dict, locations: list[dict],
         *, structure: str = "validated", allocation: str = "not_assessed",
         execution: str = "not_established", outcome: str = "not_assessed") -> dict:
    identity = context.identity
    return {
        "id": ident, "kind": kind, "values": values,
        "process": {
            "pid": identity.get("pid"),
            "starttime_ticks": identity.get("starttime"),
            "container_id": identity.get("container_id"),
        },
        "capture_interval_monotonic_ns": context.interval_ns,
        "evidence_axes": {"structure": structure, "allocation": allocation,
                          "execution": execution, "outcome": outcome},
        "locations": [place for place in locations if place is not None],
    }


def buildinfo_nodes(context, recovery: dict, profile: dict) -> tuple[list[dict], dict[int, str]]:
    """Keep each buildinfo separate so a module cannot borrow another image's origin."""
    rows = []
    ids = {}
    builds = recovery["build_info"]
    for build in builds:
        build_id = f"build:{build['address']:x}"
        ids[build["address"]] = build_id
        settings = build.get("settings")
        if settings is None:
            # Compatibility with older recovery dictionaries containing one
            # build only.  Multiple builds cannot share the selected profile.
            settings = profile.get("settings", {}) if len(builds) == 1 else {}
        module_info = build.get("module_info") or {}
        locations = [build["evidence"], settings.get("evidence"),
                     module_info.get("evidence")]
        rows.append(node(context, "go_buildinfo", build_id,
                         {"version": build["version"],
                          "build_settings": settings.get("values", {}),
                          "build_settings_status": settings.get("status", "available"),
                          "module_info": {key: value for key, value in
                                          module_info.items() if key != "evidence"}},
                         locations))
    return rows, ids


def bound_module_edge(module: dict, build_ids: dict[int, str]) -> dict | None:
    """Link only a uniquely bound build; ambiguous modules have no origin edge."""
    binding = module.get("build_info_binding") or {}
    status = binding.get("status")
    if status not in ("resident_elf_bound", "single_candidate"):
        return None
    bound_id = build_ids.get(binding.get("buildinfo_va"))
    if bound_id is None:
        return None
    return {"from": bound_id, "to": f"module:{module['address']:x}",
            "relation": ("validated_profile" if status == "resident_elf_bound"
                         else "candidate_build_binding"),
            "binding_status": status}


def assemble_report(core, context, recovery: dict, profile: dict,
                    calls: list[dict], call_stats: dict, threads: list[dict],
                    ghidra_request: dict, flows: dict | None,
                    types: dict, strings: dict, global_roots: dict,
                    goroutines: dict) -> dict:
    """색인된 근거만 출력한다. 미구현 경로는 `pending_decoders`로 남긴다."""
    rows, edges = [], []
    build_rows, build_ids = buildinfo_nodes(context, recovery, profile)
    rows.extend(build_rows)

    for module in recovery["modules"]:
        mid = f"module:{module['address']:x}"
        rows.append(node(context, "go_moduledata", mid,
                         {"text": module["text"], "etext": module["etext"],
                          "pc_header": module["pc_header_address"],
                          "build_info_binding": module.get("build_info_binding"),
                          "layout": {k: v for k, v in module["layout"].items()
                                     if k != "evidence"}},
                         [module["evidence"], module["layout"]["evidence"]]))
        origin_edge = bound_module_edge(module, build_ids)
        if origin_edge is not None:
            edges.append(origin_edge)
        # 구간 주소는 검증했지만 구간 내용의 객체를 디코딩한 것은 아니다.
        for key in ("type_descriptor_range", "itab_range", "data_range", "bss_range"):
            begin, end = module["layout"][key]
            if begin == end:
                continue
            fully_stored = core.is_stored(begin, end - begin)
            rid = f"range:{key}:{begin:x}"
            rows.append(node(context, "go_metadata_range", rid,
                             {"name": key, "start_va": begin, "end_va": end,
                              "fully_stored": fully_stored,
                              "note": "located range, not decoded objects"},
                             [module["layout"]["evidence"]],
                             structure="located" if fully_stored else "evidence_missing"))
            edges.append({"from": mid, "to": rid, "relation": "declares_range"})

    for function in recovery["functions"]:
        fid = f"func:{function['entry']:x}"
        rows.append(node(context, "go_function", fid,
                         {"name": function["name"], "entry_va": function["entry"],
                          "end_upper_bound_va": function["end"],
                          "file": function.get("file"),
                          "line": function.get("line_at_entry"),
                          "module_va": function.get("module_va"),
                          "package_path": function.get("package_path"),
                          "category": function.get("category"),
                          "category_basis": function.get("category_basis"),
                          "code_bytes_stored": function["code_range_stored"]},
                         function["metadata_evidence"] +
                         ([function["code_evidence"]] if function.get("code_evidence") else []),
                         structure="validated" if function["code_range_stored"]
                         else "evidence_missing"))
        if function.get("module_va") is not None:
            edges.append({"from": f"module:{function['module_va']:x}",
                          "to": fid, "relation": "contains_function"})

    # 정적 타입 설명자는 실제 타입 메타데이터다. 힙에 이 타입의 살아 있는
    # 객체가 있다는 뜻은 아니다. itab도 인터페이스 구현 연결의 정적 표다.
    for module_types in types["modules"]:
        mid = f"module:{module_types['module_va']:x}"
        for typ in module_types["descriptors"]:
            tid = f"type:{typ['descriptor_va']:x}"
            rows.append(node(context, "go_static_type_descriptor", tid, {
                "name": typ["name"], "kind": typ["kind"],
                "descriptor_va": typ["descriptor_va"],
                "descriptor_size": typ["descriptor_size"],
                "value_size": typ["value_size"],
                "pointer_prefix_bytes": typ["pointer_prefix_bytes"],
                "meaning": typ["meaning"],
            }, typ["evidence"]))
            edges.append({"from": mid, "to": tid,
                          "relation": "contains_static_type_descriptor"})
        for itab in module_types["itab_candidates"]:
            iid = f"itab:{itab['itab_va']:x}"
            rows.append(node(context, "go_static_itab", iid, {
                "interface_type": itab["interface_type"],
                "concrete_type": itab["concrete_type"],
                "interface_type_va": itab["interface_type_va"],
                "concrete_type_va": itab["concrete_type_va"],
                "first_method_pc": itab["first_method_pc"],
                "failed_type_assertion_entry": itab["failed_type_assertion_entry"],
                "meaning": itab["meaning"],
            }, itab["evidence"]))
            edges.append({"from": mid, "to": iid,
                          "relation": "contains_static_itab_candidate"})

    for call in calls:
        kind = call.get("kind", "direct_call")
        cid = (f"call:{call['call_pc']:x}" if kind == "direct_call"
               else f"jump:{call['call_pc']:x}")
        node_kind = {
            "direct_call": "static_direct_call",
            "tail_jump_candidate": "static_tail_jump_candidate",
            "indirect_jump_unresolved": "static_indirect_jump_candidate",
        }[kind]
        rows.append(node(context, node_kind, cid,
                         {"site_pc": call["call_pc"],
                          "call_pc": call["call_pc"] if kind == "direct_call" else None,
                          "caller": call["caller_name"],
                          "caller_entry_va": call.get("caller_entry"),
                          "caller_category": call.get("caller_category"),
                          "target_pc": call["target_pc"],
                          "target": call["target_name"],
                          "target_category": call.get("target_category"),
                          "meaning": {
                              "direct_call": "static direct call, execution not established",
                              "tail_jump_candidate": "direct JMP to another function entry; tail-call candidate only",
                              "indirect_jump_unresolved": "indirect JMP; destination and purpose unresolved",
                          }[kind]},
                         [call["evidence"]]))
        edges.append({"from": f"func:{call['caller_entry']:x}", "to": cid,
                      "relation": "contains_call_site" if kind == "direct_call"
                      else "contains_jump_site"})
        if call["callee_entry"] is not None:
            edges.append({"from": cid, "to": f"func:{call['callee_entry']:x}",
                          "relation": "static_direct_target" if kind == "direct_call"
                          else "candidate_tail_jump_target"})

    for thread in threads:
        rows.append(node(context, "os_thread_pc", f"thread:{thread['tid']}",
                         {"tid": thread["tid"], "rip": thread["rip"],
                          "ppid": thread.get("ppid"),
                          "function": thread["function"],
                          "registers": thread["registers"],
                          "note": thread["meaning"]},
                         [thread["evidence"], thread.get("pid_ppid_evidence")],
                         execution="os_thread_register_only"))

    for string in strings["rows"]:
        sid = f"string_header:{string['header_va']:x}"
        rows.append(node(context, "go_string_header_candidate", sid, {
            key: value for key, value in string.items() if key != "evidence"
        }, string["evidence"], structure="validated_header_candidate"))

    # The full GC slot list is preserved in global_root_index.  Only slots
    # directly referenced by app STORE instructions become graph nodes; a
    # static STORE does not establish that the instruction executed.
    for slot in global_roots.get("slots", []):
        if not slot["app_store_references"]:
            continue
        sid = f"global_slot:{slot['slot_va']:x}"
        rows.append(node(context, "go_global_pointer_slot", sid, {
            key: value for key, value in slot.items() if key != "evidence"
        }, slot["evidence"], structure="validated_gc_mask_and_core_word"))
        edges.append({"from": f"module:{slot['module_va']:x}", "to": sid,
                      "relation": "gc_scans_global_pointer_slot"})
        for writer in slot["app_store_references"]:
            entry = next((f["entry"] for f in recovery["functions"]
                          if f["name"] == writer["function"]), None)
            if entry is not None:
                edges.append({"from": f"func:{entry:x}", "to": sid,
                              "relation": "static_store_targets_global_slot",
                              "location": writer["evidence"]})

    for g in goroutines.get("goroutines", []):
        gid = f"goroutine:{g['goid']}"
        rows.append(node(context, "go_goroutine", gid, {
            "goid": g["goid"], "status": g["status"],
            "wait_reason": g["wait_reason"], "stack": g["stack"],
            "sched": g["sched"], "frame_status": g["frame_status"],
            "saved_context": g.get("saved_context"),
            "stack_released": g.get("stack_released"),
        }, list(g["locations"].values()),
            structure="validated_go127_g_header",
            execution="saved_goroutine_snapshot"))
        for frame in g["frames"]:
            fid = f"goroutine_frame:{g['goid']}:{frame['depth']}"
            rows.append(node(context, "go_saved_frame", fid, {
                "goid": g["goid"], "depth": frame["depth"],
                "pc": frame["pc"], "function": frame["function"],
                "basis": frame["basis"],
            }, [frame["location"]], structure="validated_saved_frame_pc",
                execution="saved_goroutine_snapshot"))
            edges.append({"from": gid, "to": fid,
                          "relation": "saved_stack_frame"})

    flow_status = "not_run"
    if flows is not None:
        flow_status = flows["status"]
        for candidate in flows.get("candidates", []):
            # Dataflow edge는 정적 P-code 후보. Core의 동적 값까지 확인했다는
            # 주장이 아니며 원본 위치는 CALL opcode 근거에서 가져온다.
            fid = f"flow:{candidate['producer_call_pc']:x}:{candidate['consumer_call_pc']:x}"
            observations = candidate.get("live_register_observations", [])
            rows.append(node(context, "pcode_value_flow_candidate", fid,
                             candidate, candidate.get("locations", []) +
                             [obs.get("evidence") for obs in observations],
                             structure="static_pcode_candidate",
                             execution=("stopped_thread_at_call_instruction"
                                        if observations else "not_established")))
            edges.append({"from": f"call:{candidate['producer_call_pc']:x}",
                          "to": fid, "relation": "value_flow_candidate"})
            edges.append({"from": fid,
                          "to": f"call:{candidate['consumer_call_pc']:x}",
                          "relation": "value_flow_candidate"})

    pending = pending_decoders()
    return {
        "schema": SCHEMA,
        "status": "partial",
        "uses_original_executable": False,
        "uses_source": False,
        "uses_dwarf": False,
        "profile": profile,
        "target_inputs": {"core": str(context.core_path),
                          "core_sha256": context.core_sha256,
                          "core_file_bytes": context.core_file_bytes,
                          "manifest": str(context.manifest_path),
                          "manifest_sha256": context.manifest_sha256},
        "capture": {"atomicity": context.manifest.get("atomicity"),
                    "pod_uid": context.manifest.get("pod_uid"),
                    "boot_id": context.manifest.get("boot_id"),
                    "clock_correlation": context.manifest.get("clock_correlation"),
                    "process_identity": context.identity,
                    "process_interval_ns": context.interval_ns,
                    "coverage": context.coverage()},
        "stages": {
            "core_manifest": "complete", "version_profile":
                "tested_build_and_structure_validated" if profile["tested_build_settings_match"]
                else "structure_validated_unseen_build_settings",
            "function_index": "complete",
            "code_direct_calls": "complete" if call_stats["skipped_functions"] == 0
                else "partial",
            "code_jump_candidates": "complete" if call_stats["skipped_functions"] == 0
                else "partial",
            "type_and_global_ranges": "complete",
            "type_descriptors": types["status"],
            "string_headers": strings["status"],
            "global_roots": global_roots["status"],
            "goroutine_frames": goroutines["status"],
            "ghidra_code_bundle": "ready" if all(
                m["status"] == "ready" for m in ghidra_request["modules"]) else "partial",
            "ghidra_pcode_flow": flow_status,
            **{key: val["status"] for key, val in pending.items()},
        },
        "pending_decoders": pending,
        "summary": {"functions": len(recovery["functions"]),
                    "modules": len(recovery["modules"]),
                    "static_type_descriptors": sum(
                        len(m["descriptors"]) for m in types["modules"]),
                    "static_itab_candidates": sum(
                        len(m["itab_candidates"]) for m in types["modules"]),
                    "string_header_candidates": strings["counts"]["header_candidates"],
                    "string_headers_writable_backing": strings["counts"]["writable_backing"],
                    "string_headers_read_only_backing": strings["counts"]["read_only_backing"],
                    "gc_global_pointer_slots": global_roots.get("summary", {}).get("gc_pointer_slots"),
                    "app_global_slots": global_roots.get("summary", {}).get("slots_with_app_store"),
                    "goroutines": goroutines.get("count"),
                    "os_thread_pcs": len(threads), **call_stats,
                    "ghidra_bundle_functions": sum(
                        m.get("function_count_selected", 0)
                        for m in ghidra_request["modules"])},
        "ghidra_request": ghidra_request,
        "static_type_index": {"status": types["status"],
                              "source_layout_refs": types["source_layout_refs"],
                              "limits": types["limits"],
                              "modules": [{"module_va": m["module_va"],
                                           "status": m["status"],
                                           "reason": m["reason"],
                                           "counts": m["counts"]}
                                          for m in types["modules"]]},
        "string_header_index": {key: value for key, value in strings.items()
                                if key != "rows"},
        "global_root_index": global_roots,
        "goroutine_index": goroutines,
        "pcode_flows": flows,
        "evidence_nodes": rows,
        "edges": edges,
        "interpretation_limits": [
            "Direct CALL bytes show static possibility, not execution.",
            "Direct JMP to a function entry is a tail-call candidate; indirect JMP can be a dispatcher or trampoline.",
            "ftab end is an upper bound and can include padding.",
            "Located type/global ranges are not decoded objects.",
            "OS-thread RIP is not a goroutine stack trace; saved goroutine frames have separate evidence.",
            "GC global pointer masks do not name variables or determine object types.",
            "A saved goroutine frame does not recover its arguments, locals, or earlier execution.",
            "P-code flow is static, and Go register ABI/aliasing need separate validation.",
            "A Go string-header candidate could also be a []byte slice prefix; object type and liveness are unknown.",
            "Instruction-embedded string literals may lack a stored pointer-length header.",
            "PodDump processes can have different capture times.",
            "LiME correlation needs kernel evidence, namespace/starttime and time-gap checks.",
        ],
    }
