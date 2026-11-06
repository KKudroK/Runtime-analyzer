"""Read this fixture's direct Go ABI call arguments from Core-resident code.

This is deliberately a narrow demonstration: it requires a direct call from
main.main to main.makeCase and simple x86-64 RIP-relative LEA / immediate MOV
definitions for its five argument registers. It does not open Go source or the
original executable and does not claim to recover arbitrary call arguments.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "deps"))
sys.path.insert(0, str(ROOT / "src"))

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from kdfs_runtime_reader.core import CoreImage


ARG_REGISTERS = {
    "rax": "argument_0_data_address",
    "ebx": "argument_0_length",
    "rcx": "argument_1_data_address",
    "edi": "argument_1_length",
    "esi": "argument_2_byte",
}


def read_definition(instruction):
    if instruction.mnemonic not in {"lea", "mov"} or len(instruction.operands) != 2:
        return None
    destination, source = instruction.operands
    register = instruction.reg_name(destination.reg) if destination.reg else None
    if register not in ARG_REGISTERS:
        return None
    if instruction.mnemonic == "lea" and source.type == X86_OP_MEM:
        if source.mem.base != X86_REG_RIP or source.mem.index:
            return None
        return register, instruction.address + instruction.size + source.mem.disp
    if instruction.mnemonic == "mov" and source.type == X86_OP_IMM:
        return register, source.imm
    return None


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--core", required=True, type=Path)
    ap.add_argument("--recovery", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    recovery = json.loads(args.recovery.read_text(encoding="utf-8"))
    if recovery.get("status") != "ok":
        raise ValueError("Code recovery must succeed before reading call values")
    by_name = {row["name"]: row for row in recovery["functions"]}
    caller = by_name["main.main"]
    callee = by_name["main.makeCase"]
    if not caller["code_range_stored"]:
        raise ValueError("Caller code bytes are not stored in Core")
    with CoreImage(args.core) as core:
        code = core.va(caller["entry"], caller["upper_bound_bytes"])
        engine = Cs(CS_ARCH_X86, CS_MODE_64)
        engine.detail = True
        instructions = list(engine.disasm(code, caller["entry"]))
        calls = [i for i in instructions if i.mnemonic == "call" and
                 len(i.operands) == 1 and i.operands[0].type == X86_OP_IMM and
                 i.operands[0].imm == callee["entry"]]
        if len(calls) != 1:
            raise ValueError(f"Expected one direct main.makeCase call; found {len(calls)}")
        call = calls[0]
        preceding = [i for i in instructions if i.address < call.address]
        definitions = {}
        # This fixture has straight-line argument setup immediately before the
        # call. Limit the backward window so unrelated instructions are ignored.
        for insn in preceding[-8:]:
            definition = read_definition(insn)
            if definition:
                register, value = definition
                definitions[register] = {"value": value, "definition_pc": insn.address}
        if set(definitions) != set(ARG_REGISTERS):
            raise ValueError(f"Incomplete direct argument setup: {sorted(definitions)}")

        values = []
        for index, (pointer_reg, length_reg) in enumerate((("rax", "ebx"), ("rcx", "edi"))):
            address = definitions[pointer_reg]["value"]
            length = definitions[length_reg]["value"]
            if not 0 <= length <= 4096 or not core.is_stored(address, length):
                raise ValueError(f"Argument {index} bytes are unavailable or implausible")
            raw = core.va(address, length)
            values.append({
                "argument": index,
                "kind": "Go string passed by data pointer and length",
                "text": raw.decode("utf-8", "replace"),
                "length": length,
                "definition_pcs": [definitions[pointer_reg]["definition_pc"],
                                   definitions[length_reg]["definition_pc"]],
                "core_evidence": core.loc(va=address, length=length, raw=raw,
                                          kind="Go127_call_string_argument"),
            })
        values.append({
            "argument": 2, "kind": "byte immediate",
            "value": definitions["esi"]["value"],
            "definition_pc": definitions["esi"]["definition_pc"],
        })
        result = {
            "schema": "go127-direct-call-values/1",
            "method": "straight-line x86-64 argument register definitions before direct call",
            "limitations": "Only this fixture's simple call-site pattern; no generic data-flow proof",
            "target_inputs_opened": [str(args.core.resolve()), str(args.recovery.resolve())],
            "uses_source": False, "uses_original_executable": False,
            "call": {"caller": caller["name"], "callee": callee["name"],
                     "pc": call.address,
                     "core_evidence": core.loc(va=call.address, length=call.size,
                                               raw=call.bytes, kind="Go127_direct_call")},
            "arguments": values,
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"status": "ok", "call_pc": call.address, "arguments": values},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
