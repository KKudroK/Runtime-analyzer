"""Go 1.27.3 Core-to-evidence foundation (PodDump Core + manifest only).

This is an executable first slice of the planned pipeline. It validates the
versioned module layout, indexes all function-table entries and *all* resident
direct CALL sites, and records source locations and collection context. It
does not pretend to reconstruct goroutines, heap objects, or kernel outcomes.

Target data opened: PodDump ELF Core and its matching manifest. Runtime source
URLs are development-time layout knowledge, not additional target evidence.
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import re
import struct
import time

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # analysis/
from go127_pipeline.core_flow.metadata import Go127CodeProbe, RejectedMetadata, UnsupportedProfile  # noqa: E402
from kdfs_runtime_reader.core import CoreImage  # noqa: E402
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM


PROFILE = {
    "id": "go1.27.3-linux-amd64-lp64",
    "version": "go1.27.3",
    "pointer_bytes": 8,
    "tested_build_settings": {"GOOS": "linux", "GOARCH": "amd64",
                              "GOAMD64": "v1", "CGO_ENABLED": "0"},
    "moduledata_offsets": {
        "data": 208, "edata": 216, "bss": 224, "ebss": 232,
        "gcdata": 280, "gcbss": 288,
        "types": 296, "typedesclen": 304, "etypes": 312,
        "itaboffset": 320, "itabsize": 328,
        "rodata": 336, "gofunc": 344, "epclntab": 352,
    },
    "sources": [
        "https://github.com/golang/go/blob/go1.27.3/src/runtime/symtab.go",
        "https://github.com/golang/go/blob/go1.27.3/src/cmd/link/internal/ld/data.go",
    ],
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RejectedMetadata(message)


class EvidenceProbe(Go127CodeProbe):
    """Extend the proven function index with bounded moduledata tail checks."""

    def moduledata(self, address: int, header: dict) -> dict:
        row = super().moduledata(address, header)
        raw = self.raw(address + 200, 160)

        def word(offset: int) -> int:
            return struct.unpack_from("<Q", raw, offset - 200)[0]

        offsets = PROFILE["moduledata_offsets"]
        values = {name: word(offset) for name, offset in offsets.items()}
        start, descriptor_len, end = (
            values["types"], values["typedesclen"], values["etypes"])
        itab_start = start + values["itaboffset"]
        itab_end = itab_start + values["itabsize"]
        require(start % 8 == 0 and 0 < descriptor_len < (1 << 31),
                "moduledata type descriptor base or length implausible")
        require(start < start + descriptor_len <= itab_start <= itab_end <= end,
                "moduledata type/itab ranges do not follow Go 1.27 layout")
        require(self.core.is_stored(start, min(descriptor_len, 8)),
                "first type descriptor bytes are missing")
        require(values["data"] <= values["edata"] and
                values["bss"] <= values["ebss"],
                "moduledata global data bounds inverted")
        row["layout"] = {
            "type_descriptor_range": [start, start + descriptor_len],
            "itab_range": [itab_start, itab_end],
            "all_type_data_range": [start, end],
            "data_range": [values["data"], values["edata"]],
            "bss_range": [values["bss"], values["ebss"]],
            "gcdata": values["gcdata"], "gcbss": values["gcbss"],
            "gofunc": values["gofunc"], "rodata": values["rodata"],
            "epclntab": values["epclntab"],
            "descriptor_bytes_fully_stored": self.core.is_stored(start, descriptor_len),
            "itab_bytes_fully_stored": self.core.is_stored(itab_start, values["itabsize"]),
            "evidence": self.evidence(address + 200, 160,
                                      "Go127_moduledata_layout_tail"),
        }
        row["validation"] += ", type/itab bounds, global data bounds"
        return row


def matching_process(manifest: dict, core_path: Path) -> dict:
    rows = [row for row in manifest.get("processes", [])
            if row.get("file") == core_path.name]
    if len(rows) != 1:
        raise ValueError("manifest must identify exactly one matching Core file")
    row = rows[0]
    if row.get("status") != "complete":
        raise ValueError("matching process capture is not complete")
    return row


def build_settings(probe: EvidenceProbe, build: dict) -> dict:
    """Read the second inline build-info string; absence stays explicit."""
    address = build["address"] + 32
    length, width = probe.varint(address)
    address += width + length
    try:
        mod_len, width = probe.varint(address)
        require(mod_len <= 1 << 20, "build settings string exceeds limit")
        payload_va = address + width
        raw = probe.raw(payload_va, mod_len)
        settings = {}
        for line in raw.decode("utf-8", "replace").splitlines():
            if line.startswith("build\t") and "=" in line:
                key, value = line[len("build\t"):].split("=", 1)
                settings[key] = value
        return {"values": settings,
                "evidence": probe.evidence(address, width + mod_len,
                                            "Go_inline_buildinfo_settings")}
    except (ValueError, UnicodeError) as exc:
        return {"values": {}, "status": "unavailable", "reason": str(exc)}


def index_calls(core: CoreImage, functions: list[dict], budget_bytes: int) -> tuple[list[dict], dict]:
    """Inspect every stored Go function; one record per CALL instruction VA."""
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    starts = [row["entry"] for row in functions]
    calls, used, skipped, decoded_functions = [], 0, 0, 0
    for function in functions:
        size = function["upper_bound_bytes"]
        if (size <= 0 or size > 1 << 20 or not function["code_range_stored"]
                or not function["code_range_executable"] or used + size > budget_bytes):
            skipped += 1
            continue
        raw = core.va(function["entry"], size)
        used += size
        decoded_functions += 1
        function["code_evidence"] = core.loc(
            va=function["entry"], length=size, raw=raw,
            kind="Go127_function_interval_upper_bound")
        for instruction in engine.disasm(raw, function["entry"]):
            if (instruction.mnemonic != "call" or not instruction.operands
                    or instruction.operands[0].type != X86_OP_IMM):
                continue
            target = instruction.operands[0].imm
            index = bisect_right(starts, target) - 1
            callee = (functions[index] if index >= 0
                      and target < functions[index]["end"] else None)
            calls.append({
                "call_pc": instruction.address,
                "caller_entry": function["entry"],
                "caller_name": function["name"],
                "target_pc": target,
                "callee_entry": callee["entry"] if callee else None,
                "target_name": callee["name"] if callee else None,
                "direct": True,
                "meaning": "static reachable call site; execution not established",
                "evidence": core.loc(
                    va=instruction.address, length=instruction.size,
                    raw=bytes(instruction.bytes), kind="Go127_direct_call_opcode"),
            })
    return calls, {"decoded_functions": decoded_functions,
                   "skipped_functions": skipped, "code_bytes_read": used,
                   "call_sites": len(calls), "budget_bytes": budget_bytes}


def node(kind: str, ident: str, values: dict, locations: list[dict],
         process: dict, *, structure="validated", execution="not_established") -> dict:
    details = process["details"]
    return {
        "id": ident, "kind": kind, "values": values,
        "process": {
            "pid": process["identity"]["pid"],
            "starttime_ticks": process["identity"]["starttime"],
            "container_id": process["identity"]["container_id"],
        },
        "capture_interval_monotonic_ns": [
            details.get("all_threads_stopped_ns"),
            details.get("capture_complete_ns")],
        "evidence_axes": {
            "structure": structure,
            "allocation": "not_assessed",
            "execution": execution,
            "outcome": "not_assessed",
        },
        "locations": locations,
    }


def make_report(core: CoreImage, manifest_path: Path, manifest: dict,
                process: dict, probe: EvidenceProbe,
                recovery: dict, calls: list[dict], call_stats: dict) -> dict:
    builds = recovery["build_info"]
    exact = [row for row in builds if row["version"] == PROFILE["version"]]
    require(len(exact) >= 1, "exact Go 1.27.3 buildinfo not found")
    settings = build_settings(probe, exact[0])
    values = settings["values"]
    for key, expected in (("GOOS", "linux"), ("GOARCH", "amd64")):
        if key in values:
            require(values[key] == expected, f"build setting {key} is unsupported")
    experiment = values.get("GOEXPERIMENT", "")
    require(experiment in ("", "none"),
            f"unprofiled GOEXPERIMENT={experiment}")
    profile_key = {"version": PROFILE["version"],
                   **{key: values.get(key, "unrecorded") for key in
                      ("GOOS", "GOARCH", "GOAMD64", "CGO_ENABLED", "GOEXPERIMENT")}}
    tested_build = all(values.get(key) == expected for key, expected in
                       PROFILE["tested_build_settings"].items())
    entries, edges = [], []
    build = exact[0]
    entries.append(node("go_buildinfo", f"build:{build['address']:x}",
                        {"version": build["version"], "build_settings": values},
                        [build["evidence"]] + ([settings["evidence"]]
                                                if settings.get("evidence") else []), process))
    for module in recovery["modules"]:
        mid = f"module:{module['address']:x}"
        entries.append(node("go_moduledata", mid, {
            "text": module["text"], "etext": module["etext"],
            "pc_header": module["pc_header_address"],
            "layout": {k: v for k, v in module["layout"].items() if k != "evidence"},
        }, [module["evidence"], module["layout"]["evidence"]], process))
        edges.append({"from": entries[0]["id"], "to": mid, "relation": "validated_profile"})
        for key in ("type_descriptor_range", "itab_range", "data_range", "bss_range"):
            start, end = module["layout"][key]
            if start == end:
                continue
            rid = f"range:{key}:{start:x}"
            stored = core.is_stored(start, end - start)
            entries.append(node("go_metadata_range", rid, {
                "name": key, "start_va": start, "end_va": end,
                "fully_stored": stored,
                "note": "range is located; contents are not yet decoded",
            }, [module["layout"]["evidence"]], process,
                structure="located" if stored else "evidence_missing"))
            edges.append({"from": mid, "to": rid, "relation": "declares_range"})
    for function in recovery["functions"]:
        fid = f"func:{function['entry']:x}"
        locations = list(function["metadata_evidence"])
        if function.get("code_evidence"):
            locations.append(function["code_evidence"])
        entries.append(node("go_function", fid, {
            "name": function["name"], "entry_va": function["entry"],
            "end_upper_bound_va": function["end"],
            "file": function.get("file"), "line": function.get("line_at_entry"),
            "code_bytes_stored": function["code_range_stored"],
        }, locations, process,
            structure="validated" if function["code_range_stored"] else "evidence_missing"))
    for call in calls:
        cid = f"call:{call['call_pc']:x}"
        entries.append(node("static_direct_call", cid, {
            "call_pc": call["call_pc"], "caller": call["caller_name"],
            "target_pc": call["target_pc"], "target": call["target_name"],
        }, [call["evidence"]], process))
        edges.append({"from": f"func:{call['caller_entry']:x}", "to": cid,
                      "relation": "contains_call_site"})
        if call["callee_entry"] is not None:
            edges.append({"from": cid, "to": f"func:{call['callee_entry']:x}",
                          "relation": "static_direct_target"})
    by_tid = {row.get("tid"): row for row in core.threads}
    for thread in recovery["thread_pc_symbols"]:
        tid = thread["tid"]
        original = by_tid.get(tid, {})
        entries.append(node("os_thread_pc", f"thread:{tid}", {
            "tid": tid, "rip": thread["rip"],
            "function": thread["function"],
            "note": "OS thread register, not goroutine frames",
        }, [original["evidence"]] if original.get("evidence") else [],
            process, execution="os_thread_register_only"))
    return {
        "schema": "kdfs-go127-evidence/0.1",
        "status": "partial",
        "profile": {"id": PROFILE["id"], "key": profile_key,
                    "tested_build_settings_match": tested_build,
                    "settings": settings,
                    "source_layout_refs": PROFILE["sources"]},
        "target_inputs": {"core": str(core.path),
                          "manifest": str(manifest_path.resolve()),
                          "manifest_sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest()},
        "capture": {"atomicity": manifest.get("atomicity"),
                    "pod_uid": manifest.get("pod_uid"),
                    "boot_id": manifest.get("boot_id"),
                    "clock_correlation": manifest.get("clock_correlation"),
                    "process_identity": process["identity"],
                    "coverage": process["details"].get("coverage")},
        "stages": {
            "core_manifest": "complete",
            "version_profile": ("tested_build_and_structure_validated" if tested_build
                                else "structure_validated_unseen_build_settings"),
            "function_index": "complete",
            "type_and_global_ranges": "complete",
            "global_root_addresses": "not_implemented",
            "type_descriptor_decoding": "not_implemented",
            "code_direct_calls": "complete" if not call_stats["skipped_functions"] else "partial",
            "inline_tree": "not_implemented",
            "heap_spans_and_slots": "not_implemented",
            "goroutine_frames": "not_implemented",
            "command_network_buffer_waiting": "not_implemented",
            "lime_comparison": "input_not_provided",
        },
        "summary": {"functions": len(recovery["functions"]),
                    "modules": len(recovery["modules"]),
                    "os_thread_pcs": len(recovery["thread_pc_symbols"]),
                    **call_stats},
        "evidence_nodes": entries,
        "edges": edges,
        "interpretation_limits": [
            "Direct CALL bytes show static capability, not execution.",
            "Function interval ends at the next ftab entry and may contain padding.",
            "Located type/global ranges are not decoded objects or roots.",
            "PodDump processes are stopped independently; shared mappings may change externally.",
            "LiME correlation requires kernel evidence and namespace/starttime matching.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--scan-mib", type=int, default=512)
    parser.add_argument("--max-code-mib", type=int, default=32)
    args = parser.parse_args()
    started = time.perf_counter_ns()
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    process = matching_process(manifest, args.core)
    with CoreImage(args.core) as core:
        probe = EvidenceProbe(core, scan_budget=args.scan_mib << 20)
        try:
            recovery = probe.run_code()
            calls, call_stats = index_calls(
                core, recovery["functions"], args.max_code_mib << 20)
            report = make_report(core, args.manifest, manifest, process,
                                 probe, recovery, calls, call_stats)
            exit_code = 0
        except UnsupportedProfile as exc:
            report = {
                "schema": "kdfs-go127-evidence/0.1", "status": "runtime_unconfirmed",
                "reason": str(exc),
                "target_inputs": {"core": str(args.core.resolve()),
                                  "manifest": str(args.manifest.resolve())},
            }
            exit_code = 2
        except (RejectedMetadata, ValueError) as exc:
            report = {
                "schema": "kdfs-go127-evidence/0.1", "status": "layout_unsupported",
                "reason": str(exc),
                "target_inputs": {"core": str(args.core.resolve()),
                                  "manifest": str(args.manifest.resolve())},
            }
            exit_code = 2
    report["elapsed_ms"] = (time.perf_counter_ns() - started) / 1_000_000
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(json.dumps({"status": report["status"],
                      "summary": report.get("summary"),
                      "elapsed_ms": report["elapsed_ms"],
                      "out": str(args.out.resolve())}, ensure_ascii=False))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
