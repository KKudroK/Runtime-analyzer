"""Enumerate Go 1.27.3 GC-scannable global pointer slots in a PodDump Core.

``moduledata.gcdata``/``gcbss`` point at *GC programs*, not raw bitmaps.
At startup ``runtime.modulesinit`` expands those programs into the
``gcdatamask``/``gcbssmask`` bitvectors embedded later in moduledata.  This
module decodes the original programs and requires byte-for-byte agreement
with the runtime bitvectors before reporting any slot.  The bitmap says a
word is a Go GC pointer location; it does not provide a variable name, object
type, allocation state, or evidence that the referenced code executed.

Go 1.27.3 references:
https://github.com/golang/go/blob/go1.27.3/src/runtime/symtab.go (moduledata, modulesinit)
https://github.com/golang/go/blob/go1.27.3/src/runtime/mbitmap.go (runGCProg)
https://github.com/golang/go/blob/go1.27.3/src/runtime/stack.go (bitvector)
"""
from __future__ import annotations

from bisect import bisect_right
import struct

from capstone import CS_AC_WRITE, Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RIP

from .type_index import TypeIndexError, _descriptor


class GlobalRootError(ValueError):
    """A profiled global mask could not be validated; no roots are emitted."""


# Go 1.27.3 linux/amd64 moduledata offsets after epclntab.  The four fields
# are two runtime.bitvector values; each is {int32 n, 4-byte pad, *byte data}.
# A new release or ABI must get its own profile and Core validation.
MASK_OFFSETS = {
    "data": (520, 528),
    "bss": (536, 544),
}


def _read_gc_program(core, address: int, max_bits: int) -> tuple[int, bytes, bytes]:
    """Decode linker GC program with the runtime's LSB-first bit order.

    The decoder supports literal and repeated-bit commands defined by
    ``runtime.runGCProg``.  It limits both source bytes and expanded bits to
    the declared global region so corrupted Core data cannot allocate an
    unbounded bytearray.  It returns bit count, packed bytes, and consumed
    program bytes (including the zero terminator) for source provenance.
    """
    if max_bits < 0 or max_bits > (16 << 20):
        raise GlobalRootError("GC global region exceeds 16M pointer-word safety limit")
    segment = next((s for s in core.loads if s["va"] <= address < s["va"] + s["filesz"]), None)
    if segment is None:
        raise GlobalRootError(f"GC program bytes missing at 0x{address:x}")
    available = min(1 << 20, segment["va"] + segment["filesz"] - address)
    data = core.va(address, available)
    bits = bytearray()
    count = 0

    def append(bit: int) -> None:
        nonlocal count
        if count >= max_bits:
            raise GlobalRootError("GC program expands past data/bss region")
        if count % 8 == 0:
            bits.append(0)
        if bit:
            bits[-1] |= 1 << (count % 8)
        count += 1

    def varint(pos: int) -> tuple[int, int]:
        value = 0
        for shift in range(0, 70, 7):
            if pos >= len(data):
                raise GlobalRootError("GC program varint truncated")
            byte = data[pos]
            pos += 1
            value |= (byte & 0x7f) << shift
            if byte < 128:
                return value, pos
        raise GlobalRootError("GC program varint too long")

    cursor = 0
    while cursor < len(data):
        inst = data[cursor]
        cursor += 1
        n = inst & 0x7f
        if inst < 128:
            if n == 0:
                return count, bytes(bits), data[:cursor]
            byte_count = (n + 7) // 8
            if cursor + byte_count > len(data):
                raise GlobalRootError("GC program literal truncated")
            if count + n > max_bits:
                raise GlobalRootError("GC literal exceeds global region")
            for i in range(n):
                append((data[cursor + i // 8] >> (i % 8)) & 1)
            cursor += byte_count
            continue
        if n == 0:
            n, cursor = varint(cursor)
        repeats, cursor = varint(cursor)
        total = n * repeats
        if n <= 0 or n > count or total > max_bits - count:
            raise GlobalRootError("GC repeat is invalid or exceeds global region")
        # Copy from the output as it grows.  This also handles overlapping
        # repeats exactly as the runtime's bit-copy loop does.
        for _ in range(total):
            source = count - n
            append((bits[source // 8] >> (source % 8)) & 1)
    raise GlobalRootError("GC program terminator absent within 1 MiB")


def _mask_for_region(core, module: dict, region: str) -> dict:
    layout = module["layout"]
    start, end = layout[f"{region}_range"]
    if start > end or start % 8:
        raise GlobalRootError(f"{region} region boundaries are implausible")
    max_bits = (end - start) // 8
    n_off, ptr_off = MASK_OFFSETS[region]
    module_va = module["address"]
    mask_header = core.va(module_va + n_off, 16)
    n = struct.unpack_from("<i", mask_header)[0]
    pointer = struct.unpack_from("<Q", mask_header, 8)[0]
    if not 0 <= n <= max_bits or pointer == 0:
        raise GlobalRootError(f"{region} runtime bitvector header invalid")
    # A zero-bit region needs zero data bytes.  The bitmap pointer can still
    # be nonzero because runtime persistentalloc reserves a sentinel byte.
    packed_size = (n + 7) // 8
    if not core.is_stored(pointer, packed_size):
        raise GlobalRootError(f"{region} runtime bitvector bytes omitted")
    mask = core.va(pointer, packed_size)
    gcprog_va = layout[f"gc{region}"]
    decoded_n, decoded_mask, program_bytes = _read_gc_program(core, gcprog_va, max_bits)
    if decoded_n != n or decoded_mask != mask:
        raise GlobalRootError(f"{region} GC program and runtime bitmap disagree")
    return {
        "region": region,
        "start_va": start, "end_va": end,
        "gc_program_va": gcprog_va,
        "bitvector_va": module_va + n_off,
        "bitmap_va": pointer,
        "bit_count": n,
        "pointer_slot_count": sum(byte.bit_count() for byte in mask),
        "bitmap": mask,
        "evidence": [
            core.loc(va=module_va + n_off, length=16, raw=mask_header,
                     kind="Go127_global_bitvector_header"),
            core.loc(va=pointer, length=packed_size, raw=mask,
                     kind="Go127_expanded_global_pointer_bitmap"),
            core.loc(va=gcprog_va, length=len(program_bytes), raw=program_bytes,
                     kind="Go127_linker_global_GC_program"),
        ],
    }


def _slot_rows(core, mask: dict, module_va: int) -> list[dict]:
    """Read all GC pointer words, including nil values and absent Core bytes."""
    rows = []
    start, bits = mask["start_va"], mask["bit_count"]
    for bit_index in range(bits):
        if not mask["bitmap"][bit_index // 8] & (1 << (bit_index % 8)):
            continue
        va = start + bit_index * 8
        bitmap_byte_va = mask["bitmap_va"] + bit_index // 8
        if core.is_stored(va, 8):
            raw = core.va(va, 8)
            value = struct.unpack("<Q", raw)[0]
            value_status = ("nil" if value == 0 else
                            "stored_target" if core.is_stored(value, 1) else
                            "target_not_in_stored_core")
            loc = core.loc(va=va, length=8, raw=raw,
                           kind="Go127_global_pointer_word")
        else:
            value, value_status = None, "evidence_missing"
            loc = core.loc(va=va, length=8,
                           kind="Go127_global_pointer_word_missing")
        rows.append({
            "module_va": module_va, "region": mask["region"],
            "slot_va": va, "bit_index": bit_index,
            "pointer_value": value, "pointer_status": value_status,
            "evidence": [
                loc,
                core.loc(va=bitmap_byte_va, length=1,
                         raw=mask["bitmap"][bit_index // 8:bit_index // 8 + 1],
                         kind="Go127_global_pointer_bit"),
            ],
            "meaning": "GC-scannable global pointer word; variable name and pointee type unknown",
            "app_store_references": [], "type_hints": [],
        })
    return rows


def _function_at(pc: int, starts: list[int], funcs: list[dict]) -> dict | None:
    index = bisect_right(starts, pc) - 1
    if index < 0 or pc >= funcs[index]["end"]:
        return None
    return funcs[index]


def _type_before_newobject(core, instructions: list, call_index: int,
                           module: dict) -> dict | None:
    """Accept only direct ``LEA AX, [RIP+type]`` immediately before CALL.

    Another branch, CALL, or AX write makes the type argument unknown.  The
    descriptor itself must pass the same parser used by the type index.
    """
    for i in range(call_index - 1, max(-1, call_index - 9), -1):
        insn = instructions[i]
        if insn.mnemonic.startswith(("j", "ret")) or insn.mnemonic == "call":
            return None
        _reads, writes = insn.regs_access()
        if not any(insn.reg_name(reg).lower() in ("rax", "eax", "ax", "al", "ah")
                   for reg in writes):
            continue
        if (insn.mnemonic != "lea" or len(insn.operands) != 2 or
                insn.operands[0].type != X86_OP_REG or
                insn.reg_name(insn.operands[0].reg).lower() != "rax" or
                insn.operands[1].type != X86_OP_MEM or
                insn.operands[1].mem.base != X86_REG_RIP or
                insn.operands[1].mem.index):
            return None
        address = insn.address + insn.size + insn.operands[1].mem.disp
        layout = module["layout"]
        begin, end = layout["type_descriptor_range"]
        _, type_end = layout["all_type_data_range"]
        if not begin <= address < end:
            return None
        try:
            typ = _descriptor(core, begin, end, type_end, address)
        except (TypeIndexError, ValueError):
            return None
        return {"type": typ["name"], "type_kind": typ["kind"],
                "descriptor_va": address, "definition_pc": insn.address,
                "descriptor_evidence": typ["evidence"]}
    return None


def _type_hint_for_store(core, instructions: list, store_index: int,
                         functions: list[dict], starts: list[int],
                         module: dict) -> dict | None:
    """Prove a narrow newobject -> AX -> global STORE straight-line path.

    Go's write-barrier branch usually breaks this proof, intentionally.  A
    nearby type LEA and a later store are insufficient if a branch or another
    CALL can change the object pointer.
    """
    store = instructions[store_index]
    if (store.mnemonic != "mov" or len(store.operands) != 2 or
            store.operands[1].type != X86_OP_REG or
            store.reg_name(store.operands[1].reg).lower() != "rax"):
        return None
    for i in range(store_index - 1, max(-1, store_index - 17), -1):
        insn = instructions[i]
        if insn.mnemonic.startswith(("j", "ret")):
            return None
        if insn.mnemonic == "call":
            if not insn.operands or insn.operands[0].type != X86_OP_IMM:
                return None
            callee = _function_at(insn.operands[0].imm, starts, functions)
            if callee is None or callee["name"] != "runtime.newobject":
                return None
            typ = _type_before_newobject(core, instructions, i, module)
            if typ is None:
                return None
            return {**typ, "newobject_call_pc": insn.address,
                    "global_store_pc": store.address,
                    "claim": "straight_line_type_hint_not_runtime_instance_proof"}
        _reads, writes = insn.regs_access()
        if any(insn.reg_name(reg).lower() in ("rax", "eax", "ax", "al", "ah")
               for reg in writes):
            return None
    return None


def _app_store_references(core, recovery: dict, slots: list[dict]) -> int:
    """Associate classified app STORE instructions with GC pointer slots.

    A function in the main module's subpackage is app code even when its name
    does not start with ``main.``.  Unknown provenance is never promoted here.
    """
    by_va = {row["slot_va"]: row for row in slots}
    functions = sorted(recovery["functions"], key=lambda f: f["entry"])
    starts = [f["entry"] for f in functions]
    modules = recovery["modules"]
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    linked = 0
    for function in functions:
        if function.get("category") != "application" or not function["code_range_stored"]:
            continue
        size = function["end"] - function["entry"]
        if not 0 < size <= (1 << 20):
            continue
        instructions = list(engine.disasm(core.va(function["entry"], size),
                                           function["entry"]))
        module = next((m for m in modules if m["text"] <= function["entry"] < m["etext"]), None)
        if module is None:
            continue
        for index, insn in enumerate(instructions):
            for position, operand in enumerate(insn.operands):
                if (operand.type != X86_OP_MEM or operand.mem.base != X86_REG_RIP or
                        operand.mem.index or not operand.access & CS_AC_WRITE):
                    continue
                target = insn.address + insn.size + operand.mem.disp
                slot = by_va.get(target)
                if slot is None:
                    continue
                raw = core.va(insn.address, insn.size)
                reference = {
                    "function": function["name"],
                    "instruction_pc": insn.address,
                    "instruction": f"{insn.mnemonic} {insn.op_str}",
                    "destination_va": target,
                    "evidence": core.loc(va=insn.address, length=insn.size,
                                         raw=raw, kind="Go127_app_global_store_opcode"),
                    "meaning": "static app code writes this GC pointer slot; no execution assertion",
                }
                slot["app_store_references"].append(reference)
                linked += 1
                # A type hint is only valid for MOV [global],AX.  A Go GC
                # write barrier adds a conditional path and therefore makes
                # this narrow proof fail safely.
                if position == 0:
                    hint = _type_hint_for_store(core, instructions, index,
                                                functions, starts, module)
                    if hint is not None:
                        slot["type_hints"].append(hint)
    return linked


def index_global_roots(core, recovery: dict, profile: dict) -> dict:
    """Return module masks and pointer slots after GC program cross-checks."""
    if profile.get("runtime_private_profile_id") != "go1.27.3-linux-amd64-lp64" or \
            profile.get("runtime_private_layout_status") != "eligible_tested_baseline":
        raise GlobalRootError(
            "global-mask offsets require the tested Go 1.27.3 build settings")
    if core.bits != 64 or core.endian != "<" or core.machine != 62:
        raise GlobalRootError("ELF Core is not little-endian AMD64 LP64")
    masks, slots = [], []
    for module in recovery["modules"]:
        for region in ("data", "bss"):
            mask = _mask_for_region(core, module, region)
            slots.extend(_slot_rows(core, mask, module["address"]))
            masks.append({key: value for key, value in mask.items() if key != "bitmap"})
    linked = _app_store_references(core, recovery, slots)
    return {
        "status": "validated_gc_global_pointer_slots",
        "profile": profile["id"],
        "masks": masks,
        "summary": {
            "modules": len(recovery["modules"]),
            "gc_pointer_slots": len(slots),
            "nil_pointer_slots": sum(s["pointer_status"] == "nil" for s in slots),
            "stored_target_slots": sum(s["pointer_status"] == "stored_target" for s in slots),
            "missing_slot_bytes": sum(s["pointer_status"] == "evidence_missing" for s in slots),
            "app_store_references": linked,
            "slots_with_app_store": sum(bool(s["app_store_references"]) for s in slots),
            "slots_with_type_hint": sum(bool(s["type_hints"]) for s in slots),
        },
        "slots": slots,
        "limits": [
            "Mask covers Go GC-scannable module globals, not stack, heap, C, or uintptr roots.",
            "A GC pointer slot may be nil; nonnil pointer is not proof of a live typed object.",
            "RIP-relative STORE is static code evidence, not evidence the store executed.",
            "Variable names are unavailable in stripped Core; app writer function is a hint only.",
            "Type hint requires a straight-line newobject-to-store path and may be absent behind GC write barriers.",
        ],
    }
