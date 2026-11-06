"""Recover *static* Go/amd64 call argument candidates from Core code bytes.

This is deliberately separate from runtime argument recovery.  A CALL opcode in
the executable mapping proves that the path could execute; it does not prove
that it did execute, nor that an immediate is the value of an argument in a
particular run.  The decoder only accepts straight-line register definitions
immediately before a direct CALL and records why all other cases are unknown.

Input: a PodDump ELF Core and the go127_pipeline JSON produced from that Core.
No source file, original executable, ground-truth sidecar, or log is opened.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "deps"))

from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # noqa: E402
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP  # noqa: E402
from kdfs_runtime_reader.core import CoreImage  # noqa: E402


# Go 1.17+ ABIInternal integer/pointer register sequence on amd64.  The
# corresponding parameter *types* are not inferred here.  A (AX,BX) pair is
# considered a possible Go string only when AX is a captured byte pointer and
# BX is an in-bounds length; even then it remains a static call-site candidate.
ABI_REGS = ("rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11")
ALIASES = {
    "al": "rax", "ah": "rax", "ax": "rax", "eax": "rax", "rax": "rax",
    "bl": "rbx", "bh": "rbx", "bx": "rbx", "ebx": "rbx", "rbx": "rbx",
    "cl": "rcx", "ch": "rcx", "cx": "rcx", "ecx": "rcx", "rcx": "rcx",
    "dil": "rdi", "di": "rdi", "edi": "rdi", "rdi": "rdi",
    "sil": "rsi", "si": "rsi", "esi": "rsi", "rsi": "rsi",
}
for _n in range(8, 12):
    ALIASES[f"r{_n}b"] = ALIASES[f"r{_n}w"] = \
        ALIASES[f"r{_n}d"] = ALIASES[f"r{_n}"] = f"r{_n}"


def canonical(name: str) -> str | None:
    return ALIASES.get(name.lower())


def _writes(insn, reg: str) -> bool:
    try:
        _reads, writes = insn.regs_access()
    except Exception:
        return True  # Unknown instruction semantics must stop the trace.
    return any(canonical(insn.reg_name(r)) == reg for r in writes)


def _resolve(insns: list, at: int, register: str, depth: int = 0) -> dict:
    """Find the most recent definition without crossing a CALL or branch.

    A register copy can recurse into the earlier source register.  Memory
    loads, arithmetic, aliases, and joins remain unknown because a static
    byte sequence alone does not establish their runtime contents.
    """
    if depth >= 8:
        return {"status": "unknown", "reason": "copy_chain_limit"}
    lower = max(-1, at - 65)
    for i in range(at - 1, lower, -1):
        insn = insns[i]
        if insn.mnemonic.startswith(("j", "ret", "sys", "int")) or \
                insn.mnemonic == "call":
            return {"status": "unknown", "reason": "control_flow_boundary",
                    "boundary_pc": insn.address}
        if not _writes(insn, register):
            continue
        if len(insn.operands) != 2 or insn.operands[0].type != X86_OP_REG or \
                canonical(insn.reg_name(insn.operands[0].reg)) != register:
            return {"status": "unknown", "reason": "unmodeled_register_write",
                    "definition_pc": insn.address}
        source = insn.operands[1]
        if insn.mnemonic == "lea" and source.type == X86_OP_MEM and \
                source.mem.base == X86_REG_RIP and not source.mem.index:
            return {"status": "constant_address",
                    "value": insn.address + insn.size + source.mem.disp,
                    "definition_pc": insn.address}
        if insn.mnemonic == "mov" and source.type == X86_OP_IMM:
            value = source.imm
            # A 32-bit register write zero-extends into the 64-bit register.
            # Capstone may present signed immediates, so normalize to 64 bits.
            if insn.operands[0].size == 4:
                value &= 0xFFFFFFFF
            return {"status": "constant_integer", "value": value,
                    "definition_pc": insn.address}
        if insn.mnemonic == "xor" and source.type == X86_OP_REG and \
                canonical(insn.reg_name(source.reg)) == register:
            return {"status": "constant_integer", "value": 0,
                    "definition_pc": insn.address}
        if insn.mnemonic == "mov" and source.type == X86_OP_REG:
            prior = _resolve(insns, i, canonical(insn.reg_name(source.reg)) or "", depth + 1)
            if prior["status"].startswith("constant"):
                return {**prior, "copy_pc": insn.address}
            return {"status": "unknown", "reason": "source_" + prior["reason"],
                    "definition_pc": insn.address}
        return {"status": "unknown", "reason": "computed_or_memory_value",
                "definition_pc": insn.address}
    return {"status": "unknown", "reason": "no_definition_in_bounded_block"}


def recover(core: CoreImage, report: dict, *, caller_prefix: str = "main.") -> dict:
    if report.get("status") not in ("partial", "complete"):
        raise ValueError("Go pipeline report did not validate the Core")
    if report.get("target_inputs", {}).get("core") != str(core.path):
        raise ValueError("pipeline report belongs to a different Core")
    functions = {n["values"]["name"]: n["values"] for n in report["evidence_nodes"]
                 if n["kind"] == "go_function"}
    calls_by_caller = {}
    for node in report["evidence_nodes"]:
        if node["kind"] != "static_direct_call":
            continue
        call = node["values"]
        if call["caller"].startswith(caller_prefix):
            calls_by_caller.setdefault(call["caller"], []).append(call)
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    rows = []
    for caller, calls in calls_by_caller.items():
        func = functions.get(caller)
        if not func or not func["code_bytes_stored"]:
            continue
        entry, end = func["entry_va"], func["end_upper_bound_va"]
        if not 0 < end - entry <= (1 << 20):
            continue
        code = core.va(entry, end - entry)
        insns = list(engine.disasm(code, entry))
        by_pc = {insn.address: i for i, insn in enumerate(insns)}
        for call in calls:
            i = by_pc.get(call["call_pc"])
            if i is None:
                continue
            definitions = {reg: _resolve(insns, i, reg) for reg in ABI_REGS}
            texts = []
            for pair in (("rax", "rbx"), ("rcx", "rdi"), ("rsi", "r8")):
                ptr, length = (definitions[reg] for reg in pair)
                if not (ptr["status"] == "constant_address" and
                        length["status"] == "constant_integer" and
                        3 <= length["value"] <= 4096 and
                        core.is_stored(ptr["value"], length["value"])):
                    continue
                raw = core.va(ptr["value"], length["value"])
                try:
                    decoded = raw.decode("utf-8")
                except UnicodeDecodeError:
                    decoded = None
                if decoded and all(ch.isprintable() or ch in "\n\r\t" for ch in decoded):
                    texts.append({"abi_register_pair": pair,
                                  "value": decoded, "length": length["value"],
                                  "data_location": core.loc(va=ptr["value"],
                                                            length=len(raw), raw=raw,
                                                            kind="static_call_pointer_length_bytes"),
                                  "pointer_definition_pc": ptr["definition_pc"],
                                  "length_definition_pc": length["definition_pc"]})
            rows.append({
                "caller": caller, "callee": call["target"],
                "call_pc": call["call_pc"],
                "call_location": core.loc(va=call["call_pc"], length=5,
                                          kind="static_direct_call_opcode"),
                "abi_register_definitions": definitions,
                "pointer_length_text_candidates": texts,
                "claim": "static_call_site_candidate_only",
            })
    return {"schema": "kdfs-go127-static-call-args/1",
            "input_core": str(core.path), "input_report": report["target_inputs"],
            "uses_source": False, "uses_original_executable": False,
            "uses_ground_truth": False, "calls": rows,
            "limits": ["A CALL site is static possibility, not execution.",
                       "Only bounded straight-line constant definitions are decoded.",
                       "A register pointer-length pair may be a string, slice prefix, or coincidence; it is not a typed parameter."]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--core", required=True, type=Path)
    ap.add_argument("--pipeline", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--caller-prefix", default="main.")
    args = ap.parse_args()
    report = json.loads(args.pipeline.read_text(encoding="utf-8"))
    with CoreImage(args.core) as core:
        result = recover(core, report, caller_prefix=args.caller_prefix)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"calls": len(result["calls"]),
                      "static_text_candidates": sum(len(c["pointer_length_text_candidates"])
                                                    for c in result["calls"]),
                      "out": str(args.out.resolve())}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
