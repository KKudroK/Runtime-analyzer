"""Bounded Go-like control-flow sketch from one Go 1.27 ELF Core function.

The output is deliberately *not* original Go source, a decompilation of
values, or an execution trace.  It combines reachable machine instructions,
the validated ftab/CFG, and Go's PC-to-file metadata.  Every semantic row
keeps its Core byte location so a viewer can open the original evidence.
"""
from __future__ import annotations

from bisect import bisect_right
import json

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM

from .cfg import MAX_FUNCTION_BYTES, index_cfg
from .line_table import GoLineMapper


_JCC = {
    "je": ("==", "equal"), "jz": ("==", "equal"),
    "jne": ("!=", "equal"), "jnz": ("!=", "equal"),
    "ja": (">", "unsigned"), "jnbe": (">", "unsigned"),
    "jae": (">=", "unsigned"), "jnb": (">=", "unsigned"),
    "jb": ("<", "unsigned"), "jnae": ("<", "unsigned"),
    "jbe": ("<=", "unsigned"), "jna": ("<=", "unsigned"),
    "jg": (">", "signed"), "jnle": (">", "signed"),
    "jge": (">=", "signed"), "jnl": (">=", "signed"),
    "jl": ("<", "signed"), "jnge": ("<", "signed"),
    "jle": ("<=", "signed"), "jng": ("<=", "signed"),
}


def _source_location(mapper: GoLineMapper, pc: int) -> dict | None:
    location = mapper.locate(pc)
    if location["status"] == "mapped" and location.get("frames"):
        return {"status": "mapped", "frames": [
            {key: frame[key] for key in ("name", "file", "line", "kind") if key in frame}
            for frame in location["frames"]]}
    if location["status"] == "source_partial" and location.get("source_position"):
        return {"status": "source_partial", **location["source_position"]}
    return None


def _target_name(target: int, functions: list[dict], starts: list[int]) -> str | None:
    at = bisect_right(starts, target) - 1
    if at < 0:
        return None
    function = functions[at]
    # A direct call should normally land at entry.  For an interior target,
    # preserve that uncertainty rather than assign a wrong callee.
    return function["name"] if target == function["entry"] else None


def _branch_test(previous, mnemonic: str) -> tuple[str, list[int], str]:
    """Use flags only from an immediately adjacent CMP/TEST instruction.

    A different instruction may change flags, so anything less local is
    explicitly unresolved.  Registers/memory operands are machine state,
    not recovered Go variables.
    """
    if previous is None or previous.mnemonic not in ("cmp", "test"):
        return f'condition_unknown("{mnemonic}")', [], "unresolved_condition"
    if mnemonic not in _JCC:
        return f'condition_unknown("{mnemonic}")', [], "unresolved_condition"
    operands = [piece.strip() for piece in previous.op_str.split(",", 1)]
    if len(operands) != 2:
        return f'condition_unknown("{mnemonic}")', [], "unresolved_condition"
    lhs, rhs = operands
    operator, signedness = _JCC[mnemonic]
    left, right = json.dumps(lhs), json.dumps(rhs)
    if previous.mnemonic == "test":
        # TEST is a bitwise AND, not an arithmetic comparison of operands.
        if operator not in ("==", "!="):
            return f'condition_unknown("{mnemonic}")', [], "unresolved_condition"
        return (f"test_bits({left}, {right}) {operator} 0",
                [previous.address], "machine_condition")
    return (f"compare_{signedness}({left}, {right}) {operator} 0",
            [previous.address], "machine_condition")


def generate_go_pseudocode(core, recovery: dict, function: dict, *,
                           max_function_bytes: int = MAX_FUNCTION_BYTES,
                           max_lines: int = 1200,
                           max_instructions: int = 20_000) -> dict:
    """Return a compact, provenance-bearing sketch for one selected function.

    The selected function receives its own CFG budget, independent of the
    full ``run`` pipeline's global CFG/function limits.  No source tree,
    executable, or DWARF is opened here.
    """
    if not 0 < max_function_bytes <= MAX_FUNCTION_BYTES or max_lines < 3 or max_instructions < 1:
        raise ValueError("pseudocode budgets must be positive and within CFG bounds")
    entry, end = function["entry"], function["end"]
    size = end - entry
    base = {"schema": "kkudrok-go127-pseudocode/1",
            "status": "unavailable", "meaning": "static_go_like_sketch_not_original_source",
            "not_original_source": True,
            "function": {"name": function["name"], "entry_va": entry,
                         "end_upper_bound_va": end,
                         "category": function.get("category", "unclassified")},
            "lines": [], "summary": {},
            "limitations": ["This is a static Go-syntax sketch, not original source or observed execution.",
                            "Machine registers and memory operands are not recovered Go variable names.",
                            "Call arguments, return values, indirect targets, and past branch choices remain unresolved unless independently evidenced."]}
    if size <= 0 or size > max_function_bytes:
        return {**base, "reason": "function_interval_exceeds_budget_or_invalid"}
    cfg = index_cfg(core, {"functions": [function]}, byte_budget=max_function_bytes,
                    max_functions=1, max_instructions_per_function=max_instructions)
    graph = cfg["functions"][0]
    if graph["status"] == "skipped":
        return {**base, "reason": graph.get("reason", "function_code_unavailable")}

    raw = core.va(entry, size)
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    instructions = {}
    for block in graph["blocks"]:
        for pc in block["instruction_pcs"]:
            decoded = list(engine.disasm(raw[pc-entry:pc-entry+15], pc, count=1))
            if decoded:
                instructions[pc] = decoded[0]
    mapper = GoLineMapper(core, recovery)
    functions = sorted(recovery["functions"], key=lambda f: f["entry"])
    starts = [f["entry"] for f in functions]
    block_starts = {b["start_pc"] for b in graph["blocks"]}
    counters = {"calls": 0, "conditions": 0, "returns": 0, "panics": 0,
                "unresolved_calls": 0, "unresolved_conditions": 0}
    truncated = False

    def emit(text: str, kind: str, pc: int | None = None, *,
             related_pcs: list[int] | None = None, status: str = "static_candidate") -> None:
        nonlocal truncated
        if len(base["lines"]) >= max_lines - (0 if text == "}" else 1):
            truncated = True
            return
        loc = None
        if pc is not None and pc in instructions:
            insn = instructions[pc]
            loc = core.loc(va=pc, length=insn.size,
                           raw=bytes(insn.bytes), kind="Go127_pseudocode_instruction")
        base["lines"].append({"text": text, "kind": kind, "pc": pc,
                              "core_location": loc,
                              "source_location": _source_location(mapper, pc) if pc is not None else None,
                              "related_pcs": related_pcs or [], "status": status})

    # The name is validated Go metadata, but the placeholder signature is a
    # display convention.  We cannot claim parameters or original local names.
    emit(f'func sub_{entry:x}() {{ // Go symbol: {json.dumps(function["name"])}; signature unresolved',
         "syntax", status="display_only")
    for block in graph["blocks"]:
        if truncated:
            break
        pcs = block["instruction_pcs"]
        if not pcs:
            continue
        emit(f"L_{block['start_pc']:x}: ;", "label", pcs[0], status="static_cfg_label")
        previous = None
        for pc in pcs:
            if truncated:
                break
            insn = instructions.get(pc)
            if insn is None:
                continue
            mnemonic = insn.mnemonic
            if mnemonic == "call":
                target = (insn.operands[0].imm if insn.operands and
                          insn.operands[0].type == X86_OP_IMM else None)
                name = _target_name(target, functions, starts) if target is not None else None
                if name and name.endswith((".morestack_noctxt", ".morestack")):
                    # Go's stack-growth guard is runtime machinery.  Keep
                    # its evidence but do not narrate it as application intent.
                    emit(f"runtime_stack_growth_check() // {name}", "runtime_prologue", pc)
                elif name and name.endswith(".gopanic"):
                    emit(f"panic(unknown_argument()) // {name}", "panic", pc,
                         status="static_panic_path")
                    counters["panics"] += 1
                elif name:
                    emit(f"call({json.dumps(name)}) // arguments unresolved", "direct_call", pc)
                    counters["calls"] += 1
                else:
                    target_text = f"0x{target:x}" if target is not None else insn.op_str
                    emit(f"call_unknown({json.dumps(target_text)}) // arguments unresolved",
                         "unresolved_call", pc, status="unresolved_target")
                    counters["unresolved_calls"] += 1
            elif mnemonic.startswith("j") and mnemonic != "jmp" or mnemonic.startswith("loop"):
                target = (insn.operands[0].imm if insn.operands and
                          insn.operands[0].type == X86_OP_IMM else None)
                fallthrough = pc + insn.size
                test, related, test_status = _branch_test(previous, mnemonic)
                taken_action = (f"goto L_{target:x}" if target in block_starts else
                                f"unresolved_target(0x{target:x})" if target is not None else
                                "unresolved_target(0)")
                fall_action = (f"goto L_{fallthrough:x}" if fallthrough in block_starts else
                               f"unresolved_target(0x{fallthrough:x})")
                emit(f"if {test} {{ {taken_action} }} else {{ {fall_action} }}",
                     "conditional_branch", pc, related_pcs=related, status=test_status)
                counters["conditions"] += 1
                if test_status == "unresolved_condition":
                    counters["unresolved_conditions"] += 1
            elif mnemonic == "jmp":
                target = (insn.operands[0].imm if insn.operands and
                          insn.operands[0].type == X86_OP_IMM else None)
                if target in block_starts:
                    emit(f"goto L_{target:x}", "direct_jump", pc)
                elif target is not None:
                    name = _target_name(target, functions, starts)
                    if name:
                        emit(f"tail_call_candidate({json.dumps(name)}) // arguments unresolved",
                             "tail_call_candidate", pc)
                    else:
                        emit(f"unresolved_target(0x{target:x})", "external_jump", pc,
                             status="unresolved_target")
                else:
                    emit(f"unresolved_target({json.dumps(insn.op_str)})", "indirect_jump", pc,
                         status="unresolved_target")
            elif mnemonic in ("ret", "retf"):
                emit("return /* value unresolved */", "return", pc)
                counters["returns"] += 1
            elif mnemonic in ("int3", "ud2", "hlt"):
                emit(f'trap("{mnemonic}")', "trap", pc)
            elif mnemonic in ("mov", "movzx", "movsx", "movsxd", "lea", "xor",
                              "add", "sub", "and", "or", "imul", "shl", "shr",
                              "sar", "inc", "dec"):
                # A machine-state operation is a useful waypoint for loops,
                # decoding, and argument construction.  Preserve the operands
                # as strings instead of inventing Go local names or values.
                emit(f"machine_op({json.dumps(mnemonic)}, {json.dumps(insn.op_str)})",
                     "machine_dataflow", pc, status="machine_state_only")
            previous = insn
    emit("}", "syntax", status="display_only")
    if truncated:
        base["limitations"].append("Output line budget was reached; remaining reachable instructions are omitted.")
    if graph.get("problems"):
        base["limitations"].append("Some reachable instruction bytes could not be decoded or exceeded the instruction budget.")
    if graph.get("indirect_branch_candidates"):
        base["limitations"].append("Indirect branch targets are unresolved candidates.")
    base["highlights"] = [
        {"text": row["text"], "kind": row["kind"], "pc": row["pc"],
         "source_location": row["source_location"]}
        for row in base["lines"]
        if row["kind"] in ("direct_call", "unresolved_call", "conditional_branch",
                           "return", "panic")][:32]
    base.update(status="partial_static_pseudocode",
                summary={**counters, "lines": len(base["lines"]),
                         "reachable_instructions": graph["instruction_count"],
                         "cfg_blocks": len(graph["blocks"]), "cfg_edges": len(graph["edges"]),
                         "cfg_status": graph["status"], "truncated": truncated},
                cfg_problems=graph.get("problems", []),
                unresolved_branches=graph.get("indirect_branch_candidates", []))
    return base
