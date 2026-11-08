"""Bounded, Core-only x86-64 control-flow graphs for Go 1.27 functions.

Only instructions reachable from a validated ftab function entry are
decoded.  A branch into the middle of a previously decoded instruction,
an unavailable code range, or an unresolved indirect branch is retained as
a specific failure/candidate.  In particular, a jump-table-looking operand
does *not* prove a finite set of targets without bounds and register values.

CFG edges are static possibilities, never evidence that an edge executed.
The end from the next ftab entry is only an upper bound on function bytes.
"""
from __future__ import annotations

from collections import deque

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


MAX_FUNCTION_BYTES = 1 << 20
MAX_FUNCTION_INSTRUCTIONS = 200_000


def _rank(row: dict, priority_entries: set[int]) -> tuple[int, int]:
    # A captured frame PC is the first thing an investigator is likely to
    # inspect.  This only changes budget order, never CFG edge meaning.
    return (0 if row["entry"] in priority_entries else
            1 if row.get("category") == "application" else 2,
            row["entry"])


def _jump_operand(insn) -> dict | None:
    if not insn.operands:
        return None
    op = insn.operands[0]
    if op.type == X86_OP_IMM:
        return {"kind": "immediate", "target_pc": op.imm}
    if op.type == X86_OP_REG:
        return {"kind": "register", "register": insn.reg_name(op.reg)}
    if op.type == X86_OP_MEM:
        mem = op.mem
        return {"kind": "memory", "base": insn.reg_name(mem.base) if mem.base else None,
                "index": insn.reg_name(mem.index) if mem.index else None,
                "scale": mem.scale, "displacement": mem.disp,
                "jump_table_candidate": bool(mem.index and mem.scale in (4, 8))}
    return {"kind": "other"}


def _classify(insn, end: int) -> tuple[list[dict], dict | None]:
    """Instruction successors; unresolved target is represented by None."""
    pc, next_pc = insn.address, insn.address + insn.size
    mnemonic = insn.mnemonic
    operand = _jump_operand(insn) if (mnemonic.startswith("j") or
                                     mnemonic.startswith("loop")) else None
    if mnemonic in ("ret", "retf", "iret", "iretd", "iretq", "int3", "ud2", "hlt"):
        return [], None
    if mnemonic == "jmp":
        if operand and operand["kind"] == "immediate":
            return [{"kind": "direct_jump", "to_pc": operand["target_pc"]}], operand
        return [{"kind": "indirect_jump_candidate", "to_pc": None}], operand
    if mnemonic.startswith("j") or mnemonic.startswith("loop"):
        if operand and operand["kind"] == "immediate":
            return ([{"kind": "conditional_taken", "to_pc": operand["target_pc"]},
                     {"kind": "conditional_fallthrough", "to_pc": next_pc}]), operand
        return ([{"kind": "indirect_conditional_candidate", "to_pc": None},
                {"kind": "conditional_fallthrough", "to_pc": next_pc}]), operand
    if next_pc >= end:
        return [], None
    # CALL is represented by a fallthrough in the *intra*-procedural CFG.
    # Existing code_index records the possible interprocedural call target.
    return [{"kind": "fallthrough", "to_pc": next_pc}], None


def _function_cfg(core, function: dict, *, max_instructions: int) -> dict:
    entry, end = function["entry"], function["end"]
    size = end - entry
    result = {"function_entry": entry, "function_end_upper_bound": end,
              "function_name": function["name"],
              "category": function.get("category"),
              "blocks": [], "edges": [], "problems": []}
    if not 0 < size <= MAX_FUNCTION_BYTES:
        return {**result, "status": "skipped", "reason": "invalid_function_interval"}
    if not function.get("code_range_stored") or not function.get("code_range_executable"):
        return {**result, "status": "skipped", "reason": "code_missing_or_not_executable"}
    raw = core.va(entry, size)
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    instructions: dict[int, dict] = {}
    owned: dict[int, int] = {}
    queue: deque[int] = deque([entry])
    incoming: dict[int, list[tuple[int, str]]] = {}
    external_edges: list[dict] = []
    unresolved_edges: list[dict] = []

    while queue:
        pc = queue.popleft()
        if pc in instructions:
            continue
        if len(instructions) >= max_instructions:
            result["problems"].append({"kind": "instruction_budget_exhausted",
                                       "remaining_targets": len(queue) + 1})
            break
        if not entry <= pc < end:
            continue
        existing = owned.get(pc)
        if existing is not None and existing != pc:
            result["problems"].append({"kind": "overlapping_instruction_target",
                                       "target_pc": pc, "decoded_instruction_pc": existing})
            continue
        insns = list(engine.disasm(raw[pc - entry:pc - entry + 15], pc, count=1))
        if not insns or insns[0].address + insns[0].size > end:
            result["problems"].append({"kind": "decode_failed", "pc": pc})
            continue
        insn = insns[0]
        conflict = next((owned[offset] for offset in range(pc, pc + insn.size)
                         if offset in owned and owned[offset] != pc), None)
        if conflict is not None:
            result["problems"].append({"kind": "overlapping_instruction_target",
                                       "target_pc": pc, "decoded_instruction_pc": conflict})
            continue
        for offset in range(pc, pc + insn.size):
            owned[offset] = pc
        successors, operand = _classify(insn, end)
        row = {"pc": pc, "size": insn.size, "mnemonic": insn.mnemonic,
               "op_str": insn.op_str, "next_pc": pc + insn.size,
               "successors": successors,
               "opcode_evidence": core.loc(va=pc, length=insn.size,
                                           raw=bytes(insn.bytes),
                                           kind="Go127_CFG_instruction")}
        if operand is not None:
            row["branch_operand"] = operand
        instructions[pc] = row
        for edge in successors:
            target = edge["to_pc"]
            if target is None:
                unresolved_edges.append({"from_pc": pc, **edge,
                                         "operand": operand})
            elif entry <= target < end:
                incoming.setdefault(target, []).append((pc, edge["kind"]))
                if target not in instructions:
                    queue.append(target)
            else:
                external_edges.append({"from_pc": pc, **edge})

    # Basic-block leaders are the entry, all branch targets, and conditional
    # fallthrough addresses.  A CALL does not split an intra-function block.
    leaders = {entry}
    for target, parents in incoming.items():
        if any(kind != "fallthrough" for _, kind in parents):
            leaders.add(target)
    for pc, row in instructions.items():
        if len(row["successors"]) != 1 or (
                row["successors"] and row["successors"][0]["kind"] != "fallthrough"):
            after = row["next_pc"]
            if after in instructions:
                leaders.add(after)
    # A decode conflict can leave a reachable instruction without a parent
    # from a completed block; expose it as its own leader rather than lose it.
    assigned: set[int] = set()
    blocks = []
    for leader in sorted(leaders | set(instructions)):
        if leader not in instructions or leader in assigned:
            continue
        pcs = []
        pc = leader
        while pc in instructions and pc not in assigned:
            pcs.append(pc)
            assigned.add(pc)
            row = instructions[pc]
            if len(row["successors"]) != 1 or row["successors"][0]["kind"] != "fallthrough":
                break
            next_pc = row["successors"][0]["to_pc"]
            if next_pc in leaders and next_pc != leader:
                break
            pc = next_pc
        blocks.append({"start_pc": pcs[0], "end_pc": instructions[pcs[-1]]["next_pc"],
                       "instruction_pcs": pcs,
                       "terminator_pc": pcs[-1],
                       "terminator_mnemonic": instructions[pcs[-1]]["mnemonic"]})
    block_by_pc = {pc: block["start_pc"] for block in blocks
                   for pc in block["instruction_pcs"]}
    edges = []
    for block in blocks:
        last = instructions[block["terminator_pc"]]
        for edge in last["successors"]:
            target = edge["to_pc"]
            edges.append({"from_block": block["start_pc"], "from_pc": last["pc"],
                          "kind": edge["kind"],
                          "to_block": block_by_pc.get(target), "to_pc": target,
                          "target_status": (
                              "unresolved" if target is None else
                              "internal" if target in block_by_pc else
                              "outside_function" if target is not None and not entry <= target < end else
                              "decode_or_overlap_failed"),
                          "evidence": last["opcode_evidence"]})
    result.update(blocks=blocks, edges=edges,
                  instruction_count=len(instructions),
                  reachable_bytes=sum(row["size"] for row in instructions.values()),
                  indirect_branch_candidates=unresolved_edges,
                  external_branches=external_edges,
                  status="complete" if not unresolved_edges and not result["problems"] else "partial")
    return result


def index_cfg(core, recovery: dict, profile: dict | None = None, *,
              byte_budget: int = 8 << 20, max_functions: int = 1000,
              max_instructions_per_function: int = MAX_FUNCTION_INSTRUCTIONS,
              priority_entries=None) -> dict:
    """Build static CFGs for stored functions under explicit global budgets.

    Application-classified functions are processed first, but this is only
    a priority and does not impose a ``main.*`` filter.  The optional profile
    is accepted for pipeline symmetry; recovery has already validated the
    ftab/code ranges.  One bad function never contaminates other functions.
    """
    priority = set(priority_entries or ())
    ranked = sorted(recovery["functions"], key=lambda row: _rank(row, priority))
    results, used, skipped = [], 0, []
    for function in ranked:
        size = function["end"] - function["entry"]
        if len(results) >= max_functions:
            skipped.append({"function_entry": function["entry"],
                            "reason": "function_budget"})
            continue
        if 0 < size <= MAX_FUNCTION_BYTES and used + size > byte_budget:
            skipped.append({"function_entry": function["entry"],
                            "reason": "byte_budget"})
            continue
        result = _function_cfg(core, function,
                               max_instructions=max_instructions_per_function)
        results.append(result)
        if result["status"] != "skipped":
            used += size
    return {"status": "complete" if not skipped and all(
                row["status"] == "complete" for row in results) else "partial",
            "scope": "ftab_functions_stored_code_reachable_from_entry",
            "functions": results, "skipped": skipped,
            "code_bytes_charged": used,
            "byte_budget": byte_budget, "function_budget": max_functions,
            "priority_entries_requested": len(priority),
            "priority_entries_analyzed": sum(
                row["function_entry"] in priority and row["status"] != "skipped"
                for row in results),
            "counts": {"functions": len(results),
                       "complete": sum(r["status"] == "complete" for r in results),
                       "partial": sum(r["status"] == "partial" for r in results),
                       "skipped": len(skipped) + sum(r["status"] == "skipped" for r in results),
                       "blocks": sum(len(r["blocks"]) for r in results),
                       "edges": sum(len(r["edges"]) for r in results)},
            "limits": ["Edges are static possibilities, not observed execution.",
                       "Indirect branches and jump tables are unresolved candidates unless independently validated.",
                       "ftab end addresses may include padding and non-instruction bytes."]}
