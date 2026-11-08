"""Conservative Go 1.27/amd64 execution context from a *captured* ELF Core.

This module never infers a user goroutine from an OS-thread PC alone.  It
cross-checks the register g (R14), g.m, m.g0/m.curg and FS base, then walks
saved user stacks using the runtime's pcsp table.  Every rejected link and
unwind has an explicit reason.  Source layout:

* go1.27.3/src/runtime/runtime2.go: g, gobuf, m
* go1.27.3/src/runtime/traceback.go: unwinder.resolveInternal
* go1.27.3/src/internal/abi/symtab.go: FuncFlagSPWrite/TopFrame

The private m offsets are eligible only for the tested profile, and every
candidate is verified against pointers in this Core.  No TID namespace join,
past execution, cgo stack transition or inferred register argument is claimed.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
import struct

from ..core_flow.metadata import Probe
from ..profile import (FUNC_FIXED_BYTES, FUNC_OFFSETS, G, M,
                       private_layout_eligible)


_FLAG_TOP_FRAME = 1
_FLAG_SP_WRITE = 2
# internal/abi/symtab.go FuncID order in Go 1.27.3.  These functions inject
# a trap-like caller PC, for which subtracting one would misattribute a line.
_INJECTED_CALL_FUNC_IDS = {3, 6, 20}  # asyncPreempt, debugCallV2, sigpanic
_SAVED = {"runnable", "waiting", "preempted", "leaked"}


def _word(core, address: int) -> int | None:
    if address < 0 or not core.is_stored(address, 8):
        return None
    return struct.unpack("<Q", core.va(address, 8))[0]


def _function_at(pc: int, starts: list[int], funcs: list[dict]) -> dict | None:
    index = bisect_right(starts, pc) - 1
    return funcs[index] if index >= 0 and pc < funcs[index]["end"] else None


def _thread_links(core, goroutines: dict) -> list[dict]:
    by_address = {g["g_va"]: g for g in goroutines["goroutines"]}
    rows = []
    for thread in core.threads:
        tid, registers = thread.get("tid"), thread.get("registers", {})
        gptr, fsbase = registers.get("r14"), registers.get("fs_base")
        row = {"core_tid": tid, "register_g_va": gptr, "fs_base": fsbase,
               "status": "unlinked", "reason": None, "m_va": None,
               "g0_va": None, "curg_va": None, "goid": None,
               "registers": {key: registers.get(key) for key in
                             ("rip", "rsp", "rbp", "r14", "fs_base")},
               "locations": [thread.get("evidence")] if thread.get("evidence") else []}
        if not gptr or not fsbase:
            row["reason"] = "R14 or FS base absent in NT_PRSTATUS"
            rows.append(row)
            continue
        mptr = _word(core, gptr + G["m"])
        if not mptr:
            row["reason"] = "R14 does not lead to a stored g.m pointer"
            rows.append(row)
            continue
        g0, curg = _word(core, mptr + M["g0"]), _word(core, mptr + M["curg"])
        if g0 is None or curg is None or fsbase != mptr + M["fs_base_anchor"]:
            row["reason"] = "m.g0/m.curg missing or FS base disagrees with m.tls"
            rows.append(row)
            continue
        if g0 != gptr and gptr not in by_address:
            row["reason"] = "R14 is neither this m.g0 nor a validated allgs g"
            rows.append(row)
            continue
        if g0 != gptr and curg != gptr:
            row["reason"] = "R14 allgs g disagrees with m.curg"
            rows.append(row)
            continue
        if curg and (curg not in by_address or _word(core, curg + G["m"]) != mptr):
            row["reason"] = "m.curg does not cross-reference a validated allgs g"
            rows.append(row)
            continue
        row.update(m_va=mptr, g0_va=g0, curg_va=curg,
                   status=("user_g_current" if gptr in by_address else
                           "system_g0_with_curg" if curg else "system_g0_idle"),
                   goid=by_address[curg]["goid"] if curg else None)
        if gptr in by_address:
            row["goid"] = by_address[gptr]["goid"]
        row["locations"].extend([
            core.loc(va=gptr + G["m"], length=8, kind="Go127_register_g_m"),
            core.loc(va=mptr + M["g0"], length=8, kind="Go127_m_g0"),
            core.loc(va=mptr + M["curg"], length=8, kind="Go127_m_curg"),
        ])
        rows.append(row)
    return rows


def _trace(core, probe: Probe, recovery: dict, g: dict, *,
           start_sp: int, start_pc: int, start_basis: str,
           max_frames: int) -> dict:
    lo, hi = g["stack"]["lo"], g["stack"]["hi"]
    funcs = sorted(recovery["functions"], key=lambda f: f["entry"])
    starts = [f["entry"] for f in funcs]
    modules = {m["address"]: m for m in recovery["modules"]}
    frames, sp, pc, seen = [], start_sp, start_pc, set()
    reason = "frame_limit_reached"
    nil_pc_recovered = False
    # runtime.unwinder.initAt: a nil initial PC may be a nil function call.
    # The caller return PC is at SP; do not use it unless it resolves into the
    # validated function table and the next SP remains on this g's stack.
    if pc == 0:
        recovered = _word(core, sp)
        if recovered is None:
            return {"goid": g["goid"], "g_va": g["g_va"],
                    "source": start_basis, "status": "nil_pc_return_slot_missing",
                    "frames": [], "frame_count": 0,
                    "stop_at": {"sp": sp, "pc": pc}}
        if _function_at(recovered, starts, funcs) is None or not lo <= sp + 8 < hi:
            return {"goid": g["goid"], "g_va": g["g_va"],
                    "source": start_basis, "status": "nil_pc_return_unvalidated",
                    "frames": [], "frame_count": 0,
                    "stop_at": {"sp": sp, "pc": pc}}
        pc, sp = recovered, sp + 8
        nil_pc_recovered = True
    callee_injected = False
    for depth in range(max_frames):
        if not lo <= sp < hi or (sp, pc) in seen:
            reason = "stack_pointer_outside_g_or_cycle"
            break
        seen.add((sp, pc))
        # Go runtime/traceback.go uses frame.pc *without* the source-line
        # correction for pcsp.  The source PC is a separate value: a live RIP
        # points at the current instruction, while a saved continuation/return
        # PC normally points just after a CALL.  Injected-call traps are the
        # exception.  Both values must be preserved for later stack maps.
        function = _function_at(pc, starts, funcs)
        if function is None:
            reason = "pc_not_in_validated_function"
            break
        if depth == 0 and start_basis == "NT_PRSTATUS_RSP_RIP" and not nil_pc_recovered:
            pc_semantics = "live_instruction"
        elif callee_injected:
            pc_semantics = "injected_trap_instruction"
        elif nil_pc_recovered and depth == 0:
            pc_semantics = "nil_pc_recovered_return_address"
        elif depth == 0:
            pc_semantics = "saved_continuation_address"
        else:
            pc_semantics = "stored_return_address"
        symbol_pc = (pc if pc_semantics in
                     ("live_instruction", "injected_trap_instruction") or
                     pc <= function["entry"] else pc - 1)
        module = modules.get(function["module_va"])
        if module is None:
            reason = "function_module_missing"
            break
        descriptor = function["descriptor_va"]
        if not core.is_stored(descriptor + FUNC_OFFSETS["pcsp"],
                              FUNC_FIXED_BYTES - FUNC_OFFSETS["pcsp"]):
            reason = "function_pcsp_or_flags_missing"
            break
        pcsp = struct.unpack("<I", core.va(
            descriptor + FUNC_OFFSETS["pcsp"], 4))[0]
        func_id = core.va(descriptor + FUNC_OFFSETS["funcid"], 1)[0]
        flags = core.va(descriptor + FUNC_OFFSETS["flag"], 1)[0]
        # Go's isSyscall path explicitly clears SPWrite for the initial
        # syscall PC/SP saved at entersyscall.  Other SPWrite frames still
        # stop rather than pretending a stack transition was ordinary.
        is_initial_syscall = (depth == 0 and
                              start_basis == "g.syscallsp_syscallpc" and
                              not nil_pc_recovered)
        if flags & _FLAG_SP_WRITE and not is_initial_syscall and not flags & _FLAG_TOP_FRAME:
            reason = "arbitrary_sp_write_function"
            break
        if not pcsp:
            reason = "pcsp_table_absent"
            break
        try:
            delta = probe.pcvalue(module["pc_header"], pcsp,
                                  function["entry"], pc)
        except ValueError:
            reason = "pcsp_decode_failed_or_missing"
            break
        # runtime/traceback.go: fp = sp + funcspdelta + 8 on x86.
        if delta < 0 or delta > hi - sp - 8:
            reason = "pcsp_delta_outside_stack"
            break
        fp = sp + delta + 8
        return_slot = fp - 8
        varp = return_slot - 8 if return_slot > sp else return_slot
        top_frame = bool(flags & _FLAG_TOP_FRAME)
        return_pc = 0 if top_frame else _word(core, return_slot)
        if return_pc is None:
            reason = "return_slot_bytes_missing"
            break
        locations = [core.loc(va=descriptor + FUNC_OFFSETS["pcsp"], length=4,
                              kind="Go127_func_pcsp_offset")]
        pctab_base = module["pc_header"].get("pctab_base")
        if pctab_base is not None:
            locations.append(core.loc(va=pctab_base + pcsp, length=1,
                                      kind="Go127_pcsp_table_start"))
        if not top_frame:
            locations.append(core.loc(va=return_slot, length=8,
                                      kind="Go127_frame_return_pc"))
        frame = {"depth": depth, "pc": pc, "symbol_pc": symbol_pc,
                 "pc_semantics": pc_semantics,
                 "source_pc_adjusted": symbol_pc != pc,
                 "function": function["name"],
                 "function_entry": function["entry"],
                 "function_descriptor_va": descriptor,
                 "module_va": function["module_va"],
                 "sp": sp, "fp": fp, "varp": varp, "argp": fp,
                 "stack_lo": lo, "stack_hi": hi,
                 "return_pc": return_pc, "pcsp_delta": delta,
                 "func_id": func_id, "func_flag": flags,
                 "basis": start_basis if depth == 0 else "pcsp_and_stored_return_pc",
                 "locations": locations}
        frames.append(frame)
        if top_frame:
            reason = "top_frame_flag"
            break
        if return_pc == 0:
            reason = "zero_return_pc_without_top_flag"
            break
        if fp <= sp or fp >= hi:
            reason = "next_sp_not_increasing_or_outside_stack"
            break
        # No C stack or g0→curg jump is inferred from a return address.
        callee_injected = func_id in _INJECTED_CALL_FUNC_IDS
        sp, pc = fp, return_pc
    return {"goid": g["goid"], "g_va": g["g_va"],
            "source": start_basis, "status": reason,
            "frames": frames, "frame_count": len(frames),
            "nil_initial_pc_recovered": nil_pc_recovered,
            "stop_at": {"sp": sp, "pc": pc},
            "coverage": "complete_to_top" if reason == "top_frame_flag"
                        else "partial" if frames else "none"}


def index_execution_context(core, recovery: dict, profile: dict,
                            goroutines: dict, *, max_frames: int = 64) -> dict:
    """Join observed threads to g/m and pcsp-unwind safe user stacks.

    ``core_tid`` is the ID in the Core's PID namespace.  No host TID is
    fabricated when the manifest does not supply an explicit mapping.
    """
    if not 1 <= max_frames <= 256:
        raise ValueError("max_frames must be 1..256")
    if not private_layout_eligible(profile, core):
        return {"status": "layout_unsupported", "reason":
                "g/m private offsets require validated Go 1.27.3 linux/amd64 baseline",
                "thread_links": [], "goroutine_traces": []}
    if goroutines.get("status") != "validated_go127_allgs":
        return {"status": "evidence_missing", "reason":
                "validated allgs index required", "thread_links": [],
                "goroutine_traces": []}
    links = _thread_links(core, goroutines)
    threads_by_goid = {link["goid"]: link for link in links
                       if link["status"] == "user_g_current" and link["goid"] is not None}
    probe = Probe(core)
    traces = []
    for g in goroutines["goroutines"]:
        status = g["status"]
        if status in ("dead", "deadextra"):
            traces.append({"goid": g["goid"], "g_va": g["g_va"],
                           "status": "dead_goroutine_not_applicable", "frames": []})
            continue
        if g.get("scan_in_progress") or g.get("stack_released"):
            traces.append({"goid": g["goid"], "g_va": g["g_va"],
                           "status": ("scan_in_progress" if g.get("scan_in_progress")
                                      else "stack_released"), "frames": []})
            continue
        if status == "running":
            link = threads_by_goid.get(g["goid"])
            if not link:
                traces.append({"goid": g["goid"], "g_va": g["g_va"],
                               "status": "running_thread_unlinked", "frames": []})
                continue
            regs = link["registers"]
            sp, pc, basis = regs.get("rsp"), regs.get("rip"), "NT_PRSTATUS_RSP_RIP"
        elif status == "syscall":
            sp = _word(core, g["g_va"] + G["syscallsp"])
            pc = _word(core, g["g_va"] + G["syscallpc"])
            basis = "g.syscallsp_syscallpc"
            if not sp or pc is None:
                traces.append({"goid": g["goid"], "g_va": g["g_va"],
                               "status": "syscall_saved_context_missing", "frames": []})
                continue
        elif status in _SAVED and g.get("saved_context") == "saved":
            sp, pc, basis = g["sched"]["sp"], g["sched"]["pc"], "g.sched_sp_pc"
        else:
            traces.append({"goid": g["goid"], "g_va": g["g_va"],
                           "status": "no_validated_user_stack_context",
                           "goroutine_status": status, "frames": []})
            continue
        if not sp or pc is None:
            traces.append({"goid": g["goid"], "g_va": g["g_va"],
                           "status": "initial_sp_or_pc_missing", "frames": []})
            continue
        traces.append(_trace(core, probe, recovery, g, start_sp=sp,
                             start_pc=pc, start_basis=basis,
                             max_frames=max_frames))
    trace_states = Counter(row["status"] for row in traces)
    eligible = [row for row in traces if row["status"] not in
                ("stack_released", "dead_goroutine_not_applicable")]
    incomplete = [row for row in eligible if row["status"] != "top_frame_flag"]
    return {"status": "partial" if incomplete else "bounded_complete",
            "thread_links": links,
            "goroutine_traces": traces,
            "summary": {"threads": len(links),
                        "linked_threads": sum(x["status"] != "unlinked" for x in links),
                        "goroutines_with_frames": sum(bool(x["frames"]) for x in traces),
                        "frames": sum(len(x["frames"]) for x in traces),
                        "complete_to_top": trace_states["top_frame_flag"],
                        "partial_or_unavailable": len(incomplete),
                        "trace_status_counts": dict(trace_states)},
            "limits": ["System g0 is not an active user goroutine.",
                       "A pcsp frame is a captured stack state, not a history of calls.",
                       "C/asm SPWrite, injected signal and stack transitions stop the walk.",
                       "Core TID is not joined to host TID without manifest evidence."]}
