"""분석 실행 흐름과 명령행 (이전 cli.py와 analysis/의 단독 실행 스크립트 7개를 합침).

    python analysis/go127_pipeline/core_flow/kkudrok_go.py run        --core C --manifest M --out evidence.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py globals    --core C --manifest M --out globals.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py goroutines --core C --manifest M --out goroutines.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py stack      --core C --manifest M --out stack.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py objects    --core C --manifest M --root-source global --root-slot 0x.. --pointer-type '*main.T' --out obj.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py objects    --core C --manifest M --root-source frame --root-slot 0x.. --pointer-type '*runtime.hchan' --out obj.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py links      --manifest M --out links.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py aes-key    --core C --manifest M --key-hex HEX --out aes.json
    python analysis/go127_pipeline/core_flow/kkudrok_go.py code       --core C --manifest M --out-dir DIR

`run`이 주 경로다. 나머지는 같은 앞단(수집물 결합 -> 프로파일 검증)을 공유하는
부분 실행이다. Ghidra는 `run --ghidra-headless`를 줄 때만 실행한다.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import time
from time import perf_counter

from kkudrok_runtime_reader.core import CoreImage

from .. import SCHEMA
from ..analyst_tools.aes_schedule import check_aes256_key_copies
from ..analyst_tools.analysis_graph import join_analysis_graph
from ..analyst_tools.artifacts import build_artifact_candidates
from ..analyst_tools.containers import decode_containers_in_report
from ..analyst_tools.ref_graph import build_reference_graph
from ..analyst_tools.resources import extract_resources
from .capture import index_process_links, open_capture
from ..indexing.code_index import index_control_transfers, make_ghidra_bundle, render_app_disassembly
from ..indexing.go_pseudocode import generate_go_pseudocode
from ..indexing.carving import index_carved_formats
from ..indexing.exec_regions import index_executable_origins
from .evidence import assemble_report, os_thread_registers
from .extended import analyze_extended_core, analyze_method_receiver_objects
from ..ghidra_support.ghidra_pcode import attach_stopped_thread_registers, combine_flows, run_ghidra
from ..indexing.global_roots import GlobalRootError, index_global_roots
from ..indexing.goroutines import GoroutineIndexError, index_goroutines, index_parked_stack_slices
from .metadata import (Go127CodeProbe, ProfiledProbe, RejectedMetadata,
                       UnsupportedProfile, check_profile)
from ..analyst_tools.objects import ObjectDecodeError, decode_struct, interpret_resources
from ..indexing.string_index import index_go_string_headers
from ..indexing.stack_maps import index_frame_storage
from ..indexing.type_index import index_static_types
from ..indexing.unwind import index_execution_context
from ..profile import TYPE_OFFSETS


# ---------------------------------------------------------------------------
# run: 주 경로 (Core+manifest -> 근거 JSON + Ghidra 입력 묶음)
# ---------------------------------------------------------------------------

def run(core_path: Path, manifest_path: Path, out: Path, *,
        scan_mib: int = 512, max_code_mib: int = 32,
        string_scan_mib: int = 512, max_string_bytes: int = 4096,
        carve_mib: int = 128,
        cfg_max_functions: int = 256, cfg_byte_mib: int = 8,
        line_max_sites: int = 4000,
        ghidra_functions: int = 0,
        pcode_exports: list[Path] | None = None,
        ghidra_headless: Path | None = None,
        ghidra_timeout_seconds: int = 600) -> dict:
    """Core 판독의 한 경로를 실행하고 실패도 JSON으로 기록한다.

    1. 수집 프로세스와 파일/시간/누락 범위를 결합한다.
    2. buildinfo, pcHeader, moduledata와 Go 1.27 구조표를 교차 검증한다.
    3. ftab의 **전체** 함수와 직접 CALL/JMP 후보 지점을 색인한다.
    4. Go 전역 GC 포인터 마스크와 allgs/goroutine의 저장된 상태를 검증한다.
    5. OS 스레드 RIP와 Go goroutine을 구분해서 출력한다.
    6. Core 코드 바이트를 모듈별 Ghidra raw 입력으로 만든다.
    7. P-code를 별도 실행했다면 정적 def-use 후보만 결합한다.
    8. 모든 주장에 Core 위치/수집 시간/검증 축을 붙여 JSON으로 쓴다.

    전역의 타입 자동 귀속, 힙 할당 상태, 이름 붙은 지역값, 레지스터에만
    남은 인자, LiME 대조는 아직 미구현이다. 안전한 PC에서는 GC 스택 맵과
    ArgInfo로 저장된 포인터 칸/인자 구성요소만 복원한다.
    미실행을 빈 결과나 검출 실패로 해석하지 않는다.
    """
    if min(cfg_max_functions, cfg_byte_mib, line_max_sites) <= 0:
        raise ValueError("CFG and source-line budgets must be positive")
    started = time.perf_counter_ns()
    out = out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        context = open_capture(core_path, manifest_path)
        with CoreImage(context.core_path) as core:
            probe = ProfiledProbe(core, scan_budget=scan_mib << 20)
            recovery = probe.run_code()
            profile = check_profile(probe, recovery)
            # 두 경로는 정확한 Go 1.27.3 레이아웃을 따로 검증한다. 한쪽이
            # 누락되어도 함수/문자열 등 다른 관측 결과를 버리지 않는다.
            try:
                global_roots = index_global_roots(core, recovery, profile)
            except (GlobalRootError, ValueError) as exc:
                global_roots = {"status": "unconfirmed", "reason": str(exc),
                                "masks": [], "slots": [], "summary": {}}
            try:
                goroutines = index_goroutines(core, recovery, profile)
            except (GoroutineIndexError, ValueError) as exc:
                goroutines = {"status": "unconfirmed", "reason": str(exc),
                              "goroutines": [], "count": 0}
            # moduledata의 타입 구간은 먼저 검증된 주소다. 그 범위를 Go
            # DescriptorSize 규칙으로 걸어 실제 정적 타입/ITab을 색인한다.
            types = index_static_types(core, recovery["modules"])
            # This is a bounded pointer/length-header scan, not a typed heap
            # walk.  Its separate status prevents a missing header from being
            # interpreted as an absent string or a dead heap object.
            strings = index_go_string_headers(
                core, recovery["modules"],
                scan_budget_bytes=string_scan_mib << 20,
                max_string_bytes=max_string_bytes)
            try:
                carved = index_carved_formats(
                    core, scan_budget_bytes=carve_mib << 20)
            except (ValueError, KeyError, TypeError) as exc:
                carved = {"status": "decoder_error", "reason": str(exc),
                          "rows": [], "counts": {}}
            try:
                executable_origins = index_executable_origins(core, recovery)
            except (ValueError, KeyError, TypeError) as exc:
                executable_origins = {"status": "decoder_error", "reason": str(exc),
                                      "rows": [], "counts": {}}
            calls, call_stats = index_control_transfers(
                core, recovery["functions"], max_code_mib << 20,
                prioritize_application=True)
            threads = os_thread_registers(core, recovery)
            try:
                extended = analyze_extended_core(
                    core, recovery, profile, goroutines, calls,
                    max_cfg_functions=cfg_max_functions,
                    cfg_byte_budget=cfg_byte_mib << 20,
                    max_line_sites=line_max_sites)
            except (ValueError, KeyError, TypeError) as exc:
                extended = {"status": "decoder_error", "reason": str(exc)}
            extended["requested_budgets"] = {
                "cfg_max_functions": cfg_max_functions,
                "cfg_byte_mib": cfg_byte_mib,
                "line_max_sites": line_max_sites,
            }
            try:
                receiver_extension = analyze_method_receiver_objects(
                    core, recovery, profile, types, goroutines, extended)
            except (ValueError, KeyError, TypeError, OverflowError) as exc:
                receiver_extension = {"status": "decoder_error",
                                      "reason": f"{type(exc).__name__}: {exc}"}
            bundle = make_ghidra_bundle(
                core, recovery["modules"], recovery["functions"],
                out.parent / (out.stem + "_ghidra"), ghidra_functions)
            # 선택적인 Ghidra 내보내기가 오래됐거나 실패해도 이미 Core에서
            # 검증된 함수/CALL 증거를 버리지 않는다. 오류 이유만 해당 단계에 둔다.
            flows = None
            ghidra_run = None
            if ghidra_headless is not None:
                try:
                    ghidra_run = run_ghidra(
                        bundle, ghidra_headless,
                        out.parent / (out.stem + "_ghidra_run"),
                        timeout_seconds=ghidra_timeout_seconds)
                    if any(row["status"] not in ("ok", "partial")
                           for row in ghidra_run):
                        flows = {"status": "ghidra_failed",
                                 "run": ghidra_run, "candidates": [], "counts": {}}
                    else:
                        pcode_exports = [Path(row["output_path"])
                                         for row in ghidra_run]
                except (ValueError, OSError) as exc:
                    flows = {"status": "ghidra_failed", "reason": str(exc),
                             "candidates": [], "counts": {}}
            if pcode_exports and flows is None:
                try:
                    flows = combine_flows(pcode_exports, bundle, calls)
                    flows = attach_stopped_thread_registers(flows, threads)
                    if ghidra_run and any(row["status"] == "partial"
                                          for row in ghidra_run):
                        flows["status"] = "static_candidates_partial"
                except (ValueError, OSError, TypeError, KeyError) as exc:
                    flows = {"status": "invalid_export", "reason": str(exc),
                             "candidates": [], "counts": {}}
            report = assemble_report(
                core, context, recovery, profile, calls, call_stats,
                threads, bundle, flows, types, strings, global_roots,
                goroutines, carved=carved,
                executable_origins=executable_origins,
                extended=extended)
            report["method_receiver_extension"] = receiver_extension
            report["stages"]["method_receiver_extension"] = receiver_extension["status"]
            report["summary"]["typed_method_receiver_candidates"] = len(
                (receiver_extension.get("method_receivers") or {}).get("receivers", ()))
            # This bounded automatic path exists now, but it does not make
            # arbitrary globals, local variables, or heap slots typed.
            if receiver_extension["status"] in ("bounded_complete", "partial"):
                report["pending_decoders"]["typed_objects_and_resources"] = {
                    "status": "method_receiver_spill_scope_only",
                    "implemented": "validated live method receiver spill to typed object and resource candidates",
                    "requires": ["other root-to-type bindings",
                                 "mspan allocation status for stronger claims"],
                }
                report["stages"]["typed_objects_and_resources"] = (
                    "method_receiver_spill_scope_only")
            report["ghidra_run"] = ghidra_run
            report["core_bytes_read"] = core.bytes_read
            status_code = 0
    except UnsupportedProfile as exc:
        report = {"schema": SCHEMA, "status": "runtime_unconfirmed",
                  "reason": str(exc),
                  "target_inputs": {"core": str(core_path.resolve()),
                                    "manifest": str(manifest_path.resolve())}}
        status_code = 2
    except (RejectedMetadata, ValueError) as exc:
        report = {"schema": SCHEMA, "status": "layout_unsupported",
                  "reason": str(exc),
                  "target_inputs": {"core": str(core_path.resolve()),
                                    "manifest": str(manifest_path.resolve())}}
        status_code = 2
    report["elapsed_ms"] = (time.perf_counter_ns() - started) / 1_000_000
    report["timing_scope"] = (
        "open Core/manifest, hash Core, analyze, build Ghidra bundle; "
        "excludes final JSON serialization/write")
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                   encoding="utf-8")
    report["_exit_code"] = status_code
    return report


# ---------------------------------------------------------------------------
# 부분 실행: 같은 앞단을 쓰고 한 단계 결과만 낸다
# ---------------------------------------------------------------------------

def run_globals(core_path: Path, manifest_path: Path, out: Path) -> dict:
    started = perf_counter()
    try:
        context = open_capture(core_path, manifest_path)
        with CoreImage(context.core_path) as core:
            probe = ProfiledProbe(core, scan_budget=512 << 20)
            recovery = probe.run_code()
            profile = check_profile(probe, recovery)
            result = index_global_roots(core, recovery, profile)
            result["capture"] = {
                "core": str(context.core_path),
                "core_sha256": context.core_sha256,
                "manifest": str(context.manifest_path),
                "manifest_sha256": context.manifest_sha256,
                "process_identity": context.identity,
                "process_interval_ns": context.interval_ns,
                "coverage": context.coverage(),
                "atomicity": context.manifest.get("atomicity"),
            }
            result["core_bytes_read"] = core.bytes_read
    except (GlobalRootError, RejectedMetadata, UnsupportedProfile,
            ValueError, OSError) as exc:
        result = {"status": "unconfirmed", "reason": str(exc),
                  "core": str(core_path.resolve()),
                  "manifest": str(manifest_path.resolve())}
    result["elapsed_ms"] = round((perf_counter() - started) * 1000, 3)
    result["timing_scope"] = "Core/manifest hash, profile, bitmap and app STORE scan; excludes final JSON write"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def run_goroutines(core_path: Path, manifest_path: Path, out: Path) -> dict:
    start = perf_counter()
    try:
        context = open_capture(core_path, manifest_path)
        with CoreImage(context.core_path) as core:
            probe = ProfiledProbe(core, scan_budget=512 << 20)
            recovery = probe.run_code()
            profile = check_profile(probe, recovery)
            result = index_goroutines(core, recovery, profile)
            result["capture"] = {
                "pod_uid": context.manifest.get("pod_uid"),
                "process_identity": context.identity,
                "process_interval_ns": context.interval_ns,
                "atomicity": context.manifest.get("atomicity"),
                "coverage": context.coverage(),
                "core_sha256": context.core_sha256,
                "manifest_sha256": context.manifest_sha256,
            }
            result["core_bytes_read"] = core.bytes_read
    except (GoroutineIndexError, RejectedMetadata, UnsupportedProfile,
            ValueError, OSError) as exc:
        result = {"status": "unconfirmed", "reason": str(exc),
                  "core": str(core_path.resolve()),
                  "manifest": str(manifest_path.resolve())}
    result["elapsed_ms"] = round((perf_counter() - start) * 1000, 3)
    result["timing_scope"] = "Core/manifest hash, profile probe, allgs/g/frame read, excluding JSON write"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def run_stack(core_path: Path, manifest_path: Path) -> dict:
    """저장된 대기 goroutine 스택의 슬라이스 모양 후보 (타입 미확인)."""
    context = open_capture(core_path, manifest_path)
    with CoreImage(context.core_path) as core:
        probe = ProfiledProbe(core, scan_budget=512 << 20)
        recovery = probe.run_code()
        profile = check_profile(probe, recovery)
        goroutines = index_goroutines(core, recovery, profile)
        result = index_parked_stack_slices(core, goroutines)
    return {"schema": "kkudrok-go127-stack-slice-candidates/2",
            "input": {"core": str(context.core_path),
                      "core_sha256": context.core_sha256,
                      "manifest": str(context.manifest_path)},
            "process_identity": context.identity,
            "capture_interval_monotonic_ns": context.interval_ns,
            "goroutine_index_status": goroutines["status"], **result}


def _select_manual_root(core, *, root_slot: int, root_source: str,
                        global_roots: dict | None,
                        frame_storage: dict) -> dict:
    """Accept only a GC-identified root with its original Core slot bytes.

    The analyst supplies a *type hypothesis*, never the pointer value.  For
    a frame root, a named frame/GC-map result is required.  An arbitrary
    stack word with a plausible pointer value is insufficient.
    """
    if root_source == "global":
        rows = (global_roots or {}).get("slots", ())
        matching = [s for s in rows if s.get("slot_va") == root_slot]
        if len(matching) != 1:
            raise ValueError(f"0x{root_slot:x} is not a validated GC global pointer slot")
        return {**matching[0], "source": "gc_global_pointer_slot"}
    if root_source != "frame":
        raise ValueError(f"unknown root source: {root_source}")
    if frame_storage.get("status") not in ("bounded_complete", "partial"):
        raise ValueError("validated GC frame pointer map unavailable: " +
                         str(frame_storage.get("reason", frame_storage.get("status"))))
    matching = [s for s in frame_storage.get("pointer_slots", ())
                if s.get("slot_va") == root_slot and
                s.get("status") in ("pointer_bytes_observed", "nil_pointer")]
    if len(matching) != 1:
        raise ValueError(f"0x{root_slot:x} is not a unique captured GC frame pointer slot")
    row = matching[0]
    value = row["pointer_va"]
    return {**row, "source": "gc_frame_pointer_slot",
            "frame_id": f"pcsp:{row['goid']}:{row['frame_depth']}",
            "pointer_value": value,
            "pointer_status": ("nil" if value == 0 else
                               "stored_target" if core.is_stored(value, 1) else
                               "target_bytes_missing"),
            "evidence": row.get("locations", [])}


def _decode_manual_pointer(core, module: dict, elem_va: int,
                           pointer_va: int, depth: int) -> tuple[dict, str]:
    """Keep a rejected analyst type hypothesis as an explicit result."""
    try:
        obj = decode_struct(core, module, elem_va, pointer_va, depth=depth)
    except ObjectDecodeError as exc:
        obj = {"status": "unresolved", "object_va": pointer_va,
               "reason": str(exc)}
    return obj, ("typed_bytes_decoded" if obj.get("status") == "decoded_bytes"
                 else "typed_object_unresolved")


def run_objects(core_path: Path, manifest_path: Path, *, root_slot: int,
        pointer_type: str, root_source: str = "global",
        root_kind: str = "pointer", max_items: int = 1024,
        depth: int = 2) -> dict:
    start = perf_counter()
    context = open_capture(core_path, manifest_path)
    with CoreImage(context.core_path) as core:
        probe = ProfiledProbe(core, scan_budget=512 << 20)
        recovery = probe.run_code()
        profile = check_profile(probe, recovery)
        roots = (index_global_roots(core, recovery, profile)
                 if root_source == "global" else None)
        try:
            object_goroutines = index_goroutines(core, recovery, profile)
            object_execution = index_execution_context(
                core, recovery, profile, object_goroutines)
            object_frames = index_frame_storage(
                core, recovery, profile, object_execution)
        except (GoroutineIndexError, ValueError, KeyError, TypeError) as exc:
            object_goroutines = {"status": "unconfirmed", "goroutines": []}
            object_execution = {"status": "evidence_missing", "reason": str(exc)}
            object_frames = {"status": "evidence_missing", "reason": str(exc),
                             "pointer_slots": []}
        if root_source == "frame" and root_kind != "pointer":
            raise ValueError("a GC frame pointer slot holds one pointer, not a slice header")
        slot = _select_manual_root(
            core, root_slot=root_slot, root_source=root_source,
            global_roots=roots, frame_storage=object_frames)
        types = index_static_types(core, recovery["modules"])
        found = [(module, typ) for module in types["modules"]
                 for typ in module["descriptors"]
                 if typ["name"] == pointer_type and typ["kind"] == "ptr"]
        if len(found) != 1:
            raise ValueError(f"expected one static pointer descriptor {pointer_type}; found {len(found)}")
        type_module_record, ptr_type = found[0]
        module = next(m for m in recovery["modules"]
                      if m["address"] == type_module_record["module_va"])
        elem_va = struct.unpack("<Q", core.va(
            ptr_type["descriptor_va"] + TYPE_OFFSETS["element_type"], 8))[0]
        root_value = slot["pointer_value"]
        objects = []
        root_extra = None
        if slot["pointer_status"] == "nil":
            status = "nil_root"
        elif slot["pointer_status"] != "stored_target":
            status = "evidence_missing"
        elif root_kind == "pointer":
            obj, status = _decode_manual_pointer(
                core, module, elem_va, root_value, depth)
            objects.append(obj)
        elif root_kind == "slice-of-pointer":
            if not core.is_stored(root_slot, 24):
                raise ValueError("global slice header bytes missing")
            raw = core.va(root_slot, 24)
            data, length, capacity = struct.unpack("<3Q", raw)
            if data != root_value or length > capacity or length > max_items:
                raise ValueError("global slice pointer/len/cap invalid or over limit")
            if length and not core.is_stored(data, length * 8):
                raise ValueError("global slice backing pointer array missing")
            pointers = (struct.unpack("<" + "Q" * length, core.va(data, length * 8))
                        if length else ())
            root_extra = {"length": length, "capacity": capacity,
                          "pointers_va": list(pointers),
                          "header_location": core.loc(va=root_slot, length=24, raw=raw,
                                                      kind="Go127_global_slice_header"),
                          "backing_location": core.loc(va=data, length=length * 8,
                                                       kind="Go127_global_slice_pointer_array")}
            for pointer in pointers:
                if pointer == 0:
                    objects.append({"status": "nil_element"})
                else:
                    try:
                        objects.append(decode_struct(core, module, elem_va, pointer,
                                                     depth=depth))
                    except ObjectDecodeError as exc:
                        objects.append({"status": "unresolved", "object_va": pointer,
                                        "reason": str(exc)})
            status = ("partial_typed_bytes_decoded" if any(
                obj.get("status") == "unresolved" for obj in objects)
                      else "typed_bytes_decoded")
        else:
            raise ValueError(f"unknown root kind: {root_kind}")
        resource_views = [
            {"object_va": obj.get("object_va"), "views": interpret_resources(core, obj)}
            for obj in objects if obj.get("status") == "decoded_bytes"
        ]
        report = {
            "schema": "kkudrok-go127-manual-type-hypothesis/1",
            "status": status,
            "input": {"core": str(context.core_path),
                      "core_sha256": context.core_sha256,
                      "manifest": str(context.manifest_path),
                      "manifest_sha256": context.manifest_sha256},
            "capture": {"pod_uid": context.manifest.get("pod_uid"),
                        "process_identity": context.identity,
                        "process_interval_ns": context.interval_ns,
                        "atomicity": context.manifest.get("atomicity"),
                        "coverage": context.coverage()},
            "root": {key: value for key, value in slot.items()
                     if key != "type_hints"},
            "root_source": slot["source"],
            "root_kind_hypothesis": root_kind,
            "pointer_type_hypothesis": pointer_type,
            "type_hypothesis_origin": "analyst_cli_argument_not_automatic_inference",
            "pointer_descriptor_evidence": ptr_type["evidence"],
            "struct_descriptor_va": elem_va,
            "root_extra": root_extra,
            "objects": objects,
            "resource_views": resource_views,
            "evidence_axes": {"root_slot": (
                                  "GC_stack_map_pcsp_frame_and_Core_word_validated"
                                  if root_source == "frame" else
                                  "GC_global_mask_and_Core_word_validated"),
                              "object_layout": "validated_if_object_status_decoded_bytes",
                              "allocation": "not_assessed",
                              "execution": "not_established"},
            "elapsed_ms": round((perf_counter() - start) * 1000, 3),
            "limits": [
                "Pointer type is supplied by an analyst; GC root status does not infer its type.",
                "Field layout and bytes do not prove the heap slot is allocated or reachable now.",
                "A static STORE opcode does not prove this code path executed.",
            ],
        }
        report["container_analysis"] = decode_containers_in_report(
            core, recovery, profile, report)
        report["execution_context"] = object_execution
        report["frame_storage"] = object_frames
        frame_slots = [
            {**slot, "status": "validated_pointer_slot",
             "frame_id": f"pcsp:{slot['goid']}:{slot['frame_depth']}"}
            for slot in object_frames.get("pointer_slots", ())
            if slot.get("status") == "pointer_bytes_observed"
        ]
        try:
            static_calls, _ = index_control_transfers(
                core, recovery["functions"], 32 << 20,
                prioritize_application=True)
            report["static_calls_status"] = "indexed_static_capabilities"
        except (ValueError, KeyError, TypeError) as exc:
            static_calls = []
            report["static_calls_status"] = f"decoder_error: {exc}"
        # These joins use only stored, descriptor-typed fields.  The analyst's
        # root type remains a hypothesis; graph reachability is not GC
        # liveness, execution, or kernel FD/PID corroboration.
        graph = build_reference_graph(report, frame_slots=frame_slots)
        report["reference_graph"] = graph
        report["resource_analysis"] = extract_resources(report)
        report["artifact_analysis"] = build_artifact_candidates(
            report, reference_graph=graph, static_calls=static_calls,
            resource_analysis=report["resource_analysis"])
        report["linked_analysis_graph"] = join_analysis_graph(
            graph, report["artifact_analysis"], object_goroutines, frame_slots)
        report["elapsed_ms"] = round((perf_counter() - start) * 1000, 3)
        return report


def run_aes(core_path: Path, manifest_path: Path, key: bytes) -> dict:
    """이미 아는 AES-256 키의 원시 바이트와 확장 키 일치 교차 확인."""
    context = open_capture(core_path, manifest_path)
    with CoreImage(context.core_path) as core:
        result = check_aes256_key_copies(core, key)
    return {"schema": "kkudrok-go127-aes-key-crosscheck/1",
            "input": {"core": str(context.core_path),
                      "core_sha256": context.core_sha256,
                      "manifest": str(context.manifest_path)},
            "capture_interval_monotonic_ns": context.interval_ns,
            **result}


def run_code(core_path: Path, manifest_path: Path, out_dir: Path,
             scan_mib: int = 512) -> tuple[dict, int]:
    """앱 출처로 분류된 함수 코드를 .bin/.asm으로 꺼낸다."""
    out_dir.mkdir(parents=True, exist_ok=True)
    with CoreImage(core_path) as core:
        probe = Go127CodeProbe(core, scan_budget=scan_mib << 20)
        try:
            result = probe.run_code()
            render_app_disassembly(core, result, out_dir)
            result["status"] = "ok"
            exit_code = 0
        except (UnsupportedProfile, RejectedMetadata, ValueError) as exc:
            result = {
                "schema": "go127-core-code-reconstruction/1",
                "status": "unsupported_or_incomplete",
                "reason": str(exc),
                "target_inputs_opened": [str(core.path)],
                "uses_original_executable": False,
                "uses_source": False,
                "uses_dwarf": False,
            }
            exit_code = 2
    manifest_raw = manifest_path.read_bytes()
    result["manifest"] = {
        "path": str(manifest_path.resolve()),
        "sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "bytes": len(manifest_raw),
    }
    result["target_inputs_opened"].append(str(manifest_path.resolve()))
    (out_dir / "recovery.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    return result, exit_code


def run_pseudocode(core_path: Path, manifest_path: Path, out: Path, *,
                   function_name: str | None = None, entry: int | None = None,
                   scan_mib: int = 512, max_function_kib: int = 1024,
                   max_lines: int = 1200) -> dict:
    """Sketch one Core-derived function without needing source or executable.

    Selection by full ftab name may be ambiguous (for example duplicate
    plugin symbols); callers must then select an entry address explicitly.
    The function-specific CFG has its own budget, so the broad ``run`` CFG
    limit cannot cause an investigator-selected function to disappear.
    """
    if (function_name is None) == (entry is None):
        raise ValueError("choose exactly one of function_name or entry")
    if scan_mib <= 0 or not 0 < max_function_kib <= 1024 or max_lines <= 0:
        raise ValueError("pseudocode budgets must be positive; function limit <= 1024 KiB")
    started = perf_counter()
    context = open_capture(core_path, manifest_path)
    with CoreImage(context.core_path) as core:
        probe = ProfiledProbe(core, scan_budget=scan_mib << 20)
        recovery = probe.run_code()
        check_profile(probe, recovery)
        matches = [row for row in recovery["functions"]
                   if (row["name"] == function_name if function_name is not None
                       else row["entry"] == entry)]
        if not matches:
            raise ValueError("selected function not found in validated Go ftab")
        if len(matches) != 1:
            entries = ", ".join(f"0x{row['entry']:x}" for row in matches[:8])
            raise ValueError(f"ambiguous function name; use --entry ({entries})")
        report = generate_go_pseudocode(core, recovery, matches[0],
                                        max_function_bytes=max_function_kib << 10,
                                        max_lines=max_lines)
    report["core_sha256"] = context.core_sha256
    report["manifest_sha256"] = context.manifest_sha256
    report["elapsed_ms"] = round((perf_counter() - started) * 1000, 2)
    _write(out, report)
    return report


# ---------------------------------------------------------------------------
# 명령행
# ---------------------------------------------------------------------------

def _write(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _core_args(parser: argparse.ArgumentParser, *, out: bool = True) -> None:
    parser.add_argument("--core", type=Path, required=True,
                        help="PodDump가 만든 대상 프로세스 ELF Core")
    parser.add_argument("--manifest", type=Path, required=True,
                        help="같은 수집의 PodDump manifest.json")
    if out:
        parser.add_argument("--out", type=Path, required=True, help="출력 JSON 경로")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("run", help="주 경로: 전체 근거 JSON")
    _core_args(p)
    p.add_argument("--scan-mib", type=int, default=512,
                   help="메타데이터 탐색 최대 바이트(MiB)")
    p.add_argument("--max-code-mib", type=int, default=32,
                   help="CALL/JMP 색인 최대 코드 바이트(MiB)")
    p.add_argument("--string-scan-mib", type=int, default=512,
                   help="문자열 헤더 후보를 탐색할 최대 저장 Core 바이트(MiB)")
    p.add_argument("--max-string-bytes", type=int, default=4096,
                   help="문자열 헤더 후보의 최대 바이트 길이")
    p.add_argument("--carve-mib", type=int, default=128,
                   help="URL/IP:port/domain/PEM 바이트 후보 탐색 한도(MiB)")
    p.add_argument("--cfg-max-functions", type=int, default=256,
                   help="정적 CFG를 복원할 최대 함수 수")
    p.add_argument("--cfg-byte-mib", type=int, default=8,
                   help="정적 CFG 입력 코드 바이트 예산(MiB)")
    p.add_argument("--line-max-sites", type=int, default=4000,
                   help="파일/줄 위치를 찾아볼 최대 PC 수")
    p.add_argument("--ghidra-functions", type=int, default=0,
                   help="모듈당 Ghidra 대상 함수 수; 0이면 전체")
    p.add_argument("--pcode-export", type=Path, action="append", default=[],
                   help="모듈 순서별 Ghidra JSON 출력; 없으면 P-code 미실행")
    p.add_argument("--ghidra-headless", type=Path,
                   help="설치된 analyzeHeadless(.bat) 경로; 지정할 때만 실행")
    p.add_argument("--ghidra-timeout-seconds", type=int, default=600)

    for name, text in (("globals", "GC 전역 포인터 슬롯만"),
                       ("goroutines", "allgs와 저장 프레임만"),
                       ("stack", "대기 스택의 슬라이스 모양 후보만")):
        _core_args(sub.add_parser(name, help=text))

    p = sub.add_parser("objects", help="검증된 전역/프레임 포인터 뿌리와 분석자 타입 가설로 구조체 해독")
    _core_args(p)
    p.add_argument("--root-source", choices=("global", "frame"), default="global",
                   help="--root-slot을 GC 전역 칸 또는 GC 프레임 포인터 칸에서 검증")
    p.add_argument("--root-slot", type=lambda s: int(s, 0), required=True)
    p.add_argument("--root-kind", choices=("pointer", "slice-of-pointer"), default="pointer")
    p.add_argument("--pointer-type", required=True)
    p.add_argument("--depth", type=int, choices=range(7), default=2,
                   help="포인터/내장 구조체 추적 깊이 (0..6)")

    p = sub.add_parser("links", help="같은 manifest 안 프로세스의 부모 자식 관계")
    p.add_argument("--manifest", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)

    p = sub.add_parser("aes-key", help="이미 아는 AES-256 키 교차 확인 (자동 발견 아님)")
    _core_args(p)
    p.add_argument("--key-hex", required=True)

    p = sub.add_parser("code", help="앱 함수 코드 .bin/.asm 추출")
    _core_args(p, out=False)
    p.add_argument("--out-dir", type=Path, required=True)
    p.add_argument("--scan-mib", type=int, default=512)

    p = sub.add_parser("pseudocode", help="선택 함수의 Core 기반 Go 유사 정적 코드 스케치")
    _core_args(p)
    selected = p.add_mutually_exclusive_group(required=True)
    selected.add_argument("--function", help="검증된 Go 함수표의 전체 함수 이름")
    selected.add_argument("--entry", type=lambda value: int(value, 0),
                          help="함수 시작 가상주소 (예: 0x565f20)")
    p.add_argument("--scan-mib", type=int, default=512)
    p.add_argument("--max-function-kib", type=int, default=1024)
    p.add_argument("--max-lines", type=int, default=1200)

    args = parser.parse_args(argv)

    if args.command == "run":
        if (args.scan_mib <= 0 or args.max_code_mib <= 0 or
                args.string_scan_mib <= 0 or args.max_string_bytes <= 0 or
                args.carve_mib <= 0 or args.cfg_max_functions <= 0 or
                args.cfg_byte_mib <= 0 or args.line_max_sites <= 0 or
                args.ghidra_functions < 0 or args.ghidra_timeout_seconds <= 0):
            parser.error("budgets must be positive; Ghidra function limit may be zero")
        if args.ghidra_headless and args.pcode_export:
            parser.error("choose --ghidra-headless or --pcode-export, not both")
        report = run(args.core, args.manifest, args.out,
                     scan_mib=args.scan_mib, max_code_mib=args.max_code_mib,
                     string_scan_mib=args.string_scan_mib,
                     max_string_bytes=args.max_string_bytes,
                     carve_mib=args.carve_mib,
                     cfg_max_functions=args.cfg_max_functions,
                     cfg_byte_mib=args.cfg_byte_mib,
                     line_max_sites=args.line_max_sites,
                     ghidra_functions=args.ghidra_functions,
                     pcode_exports=args.pcode_export,
                     ghidra_headless=args.ghidra_headless,
                     ghidra_timeout_seconds=args.ghidra_timeout_seconds)
        print(json.dumps({"status": report["status"], "summary": report.get("summary"),
                          "reason": report.get("reason"),
                          "elapsed_ms": report["elapsed_ms"],
                          "out": str(args.out.resolve())}, ensure_ascii=False))
        return report.pop("_exit_code")
    if args.command == "globals":
        result = run_globals(args.core, args.manifest, args.out)
        print(json.dumps({"status": result["status"], "summary": result.get("summary"),
                          "reason": result.get("reason"),
                          "elapsed_ms": result["elapsed_ms"]}, ensure_ascii=False))
        return 0 if result["status"] == "validated_gc_global_pointer_slots" else 2
    if args.command == "goroutines":
        result = run_goroutines(args.core, args.manifest, args.out)
        print(json.dumps({"status": result["status"], "count": result.get("count"),
                          "reason": result.get("reason"),
                          "elapsed_ms": result["elapsed_ms"]}, ensure_ascii=False))
        return 0 if result["status"] == "validated_go127_allgs" else 2
    if args.command == "stack":
        result = run_stack(args.core, args.manifest)
        _write(args.out, result)
        print(json.dumps({"status": result["status"],
                          "candidate_count": len(result["candidates"])}))
        return 0
    if args.command == "objects":
        if args.root_source == "frame" and args.root_kind != "pointer":
            parser.error("a frame GC pointer slot holds one pointer; use --root-kind pointer")
        result = run_objects(args.core, args.manifest, root_slot=args.root_slot,
                             root_kind=args.root_kind, root_source=args.root_source,
                             pointer_type=args.pointer_type,
                             depth=args.depth)
        _write(args.out, result)
        print(json.dumps({"status": result["status"], "objects": len(result["objects"]),
                          "elapsed_ms": result["elapsed_ms"]}, ensure_ascii=False))
        return 0
    if args.command == "links":
        report = index_process_links(args.manifest)
        _write(args.out, report)
        print(json.dumps({"parent_edges": len(report["parent_edges"])},
                         ensure_ascii=False))
        return 0
    if args.command == "aes-key":
        report = run_aes(args.core, args.manifest, bytes.fromhex(args.key_hex))
        _write(args.out, report)
        print(json.dumps({"status": report["status"],
                          "raw_matches": len(report["matches"]),
                          "schedule_matches": sum(row["status"] == "aes256_enc_schedule_match"
                                                  for row in report["matches"])}))
        return 0
    if args.command == "code":
        result, exit_code = run_code(args.core, args.manifest, args.out_dir, args.scan_mib)
        print(json.dumps({"status": result["status"], "summary": result.get("summary"),
                          "reason": result.get("reason")}, ensure_ascii=False))
        return exit_code
    if args.command == "pseudocode":
        report = run_pseudocode(args.core, args.manifest, args.out,
                                function_name=args.function, entry=args.entry,
                                scan_mib=args.scan_mib,
                                max_function_kib=args.max_function_kib,
                                max_lines=args.max_lines)
        print(json.dumps({"status": report["status"], "function": report["function"]["name"],
                          "summary": report["summary"], "elapsed_ms": report["elapsed_ms"],
                          "out": str(args.out.resolve())}, ensure_ascii=False))
        return 0 if report["status"] == "partial_static_pseudocode" else 2
    parser.error(f"unknown command {args.command}")
    return 2
