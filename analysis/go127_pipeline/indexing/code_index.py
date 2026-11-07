"""모든 Go 함수의 저장된 코드와 정적 제어 이전 지점을 색인한다.

ftab의 연속한 두 entry는 함수 바이트의 *상한*을 준다. 경계 뒤의 패딩도
포함될 수 있다. CALL/JMP는 정적 가능성일 뿐 실행 사실이 아니다. 이전의
``main.*`` 전용 역어셈블 제한은 이 색인에는 적용하지 않는다.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


def _source_rank(function: dict) -> int:
    """Rank only *recorded build provenance*, never inferred maliciousness.

    Older reports lack a source category, so retain their name/file heuristic.
    Unknown code stays near the front because its provenance is unresolved.
    """
    ranks = {
        "application": -1,
        "other_or_unknown": 0,
        "unknown": 0,
        "dependency": 1,
        "standard_library": 2,
        "stdlib": 2,
        "runtime": 3,
        "compiler": 3,
    }
    category = function.get("category")
    if category in ranks:
        return ranks[category]
    source = (function.get("file") or "").replace("\\", "/")
    if function["name"].startswith("main."):
        return -1
    if function["name"].startswith(("runtime.", "internal/runtime.")):
        return 3
    if "/toolchain@" in source and "/src/" in source:
        return 2
    if "/pkg/mod/" in source:
        return 1
    return 0


def index_control_transfers(core, functions: list[dict], byte_budget: int,
                            prioritize_application: bool = False):
    """저장된 함수에서 CALL, 함수 시작점 JMP, 간접 JMP를 색인한다.

    같은 (호출자, 피호출자) 쌍이어도 서로 다른 지점이면 별도 근거다.
    JMP는 tail call이나 스위치 디스패치의 *후보*일 뿐이며, 실제 실행이나
    간접 JMP의 목적지는 이 정적 색인만으로 판정하지 않는다.

    ``prioritize_application``은 한도에 닿을 때 출처가 확인된 앱 함수를
    먼저 읽는다. 반환 순서는 항상 코드 주소 순서이며, 출처 없는 이전
    결과는 기존의 주소 순서로 처리한다.
    """
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    ordered = sorted(functions, key=lambda f: f["entry"])
    decode_order = (sorted(ordered, key=lambda f: (_source_rank(f), f["entry"]))
                    if prioritize_application else ordered)
    starts = [f["entry"] for f in ordered]
    start_set = set(starts)
    transfers, used, decoded, skipped = [], 0, 0, 0
    decoded_by_category = Counter()
    skipped_by_category = Counter()
    skip_reasons_by_category = defaultdict(Counter)
    direct_calls = tail_jumps = indirect_jumps = 0
    for func in decode_order:
        size = func["upper_bound_bytes"]
        category = func.get("category") or "unclassified"
        if not 0 < size <= (1 << 20):
            reason = "invalid_interval"
        elif not func["code_range_stored"]:
            reason = "evidence_missing"
        elif not func["code_range_executable"]:
            reason = "not_executable"
        elif used + size > byte_budget:
            reason = "byte_budget"
        else:
            reason = None
        if reason is not None:
            skipped += 1
            skipped_by_category[category] += 1
            skip_reasons_by_category[category][reason] += 1
            continue
        raw = core.va(func["entry"], size)
        used += size
        decoded += 1
        decoded_by_category[category] += 1
        func["code_evidence"] = core.loc(
            va=func["entry"], length=size, raw=raw,
            kind="Go127_function_interval_upper_bound")
        for insn in engine.disasm(raw, func["entry"]):
            if insn.mnemonic not in ("call", "jmp") or not insn.operands:
                continue
            operand = insn.operands[0]
            if insn.mnemonic == "call":
                if operand.type != X86_OP_IMM:
                    # Existing direct-CALL index does not resolve CALLIND.
                    continue
                kind = "direct_call"
                target = operand.imm
                direct_calls += 1
            elif operand.type == X86_OP_IMM:
                target = operand.imm
                # An intra-function JMP is ordinary control flow.  A jump
                # into the middle of another function is not an entry-point
                # tail call either; neither becomes a cross-function edge.
                if target == func["entry"] or target not in start_set:
                    continue
                kind = "tail_jump_candidate"
                tail_jumps += 1
            elif operand.type in (X86_OP_REG, X86_OP_MEM):
                target = None
                kind = "indirect_jump_unresolved"
                indirect_jumps += 1
            else:
                continue
            index = bisect_right(starts, target) - 1 if target is not None else -1
            callee = (ordered[index] if index >= 0 and target is not None
                      and target < ordered[index]["end"] else None)
            transfers.append({
                "kind": kind,
                "site_pc": insn.address,
                # Legacy field consumed by the direct-CALL P-code bridge.
                "call_pc": insn.address,
                "caller_entry": func["entry"],
                "caller_name": func["name"],
                "caller_category": func.get("category"),
                "target_pc": target,
                "callee_entry": callee["entry"] if callee else None,
                "target_name": callee["name"] if callee else None,
                "target_category": callee.get("category") if callee else None,
                "evidence": core.loc(
                    va=insn.address, length=insn.size,
                    raw=bytes(insn.bytes), kind={
                        "direct_call": "Go127_direct_call_opcode",
                        "tail_jump_candidate": "Go127_direct_jump_opcode",
                        "indirect_jump_unresolved": "Go127_indirect_jump_opcode",
                    }[kind]),
            })
    # Priority affects which intervals fit the byte budget, not evidence order.
    transfers.sort(key=lambda row: row["site_pc"])
    return transfers, {"decoded_functions": decoded,
                       "skipped_functions": skipped,
                       "decoded_by_category": dict(decoded_by_category),
                       "skipped_by_category": dict(skipped_by_category),
                       "skip_reasons_by_category": {
                           category: dict(reasons)
                           for category, reasons in skip_reasons_by_category.items()},
                       "code_bytes_read": used,
                       "call_sites": direct_calls,
                       "tail_jump_candidates": tail_jumps,
                       "indirect_jump_candidates": indirect_jumps,
                       "budget_bytes": byte_budget}


def index_direct_calls(core, functions: list[dict], byte_budget: int):
    """기존 호출자용 직접 CALL 전용 호환 API."""
    transfers, stats = index_control_transfers(core, functions, byte_budget)
    return [row for row in transfers if row["kind"] == "direct_call"], stats


def make_ghidra_bundle(core, modules: list[dict], functions: list[dict],
                       folder: Path, max_functions: int = 0) -> dict:
    """Core의 *저장된* 코드 바이트를 Ghidra raw-binary 입력으로 만든다.

    Ghidra에 원본 실행파일이나 소스를 제공하지 않는다. 함수 시작점은
    pclntab/ftab에서 얻은 것만 전달한다. 여러 Go moduledata를 포함한
    Core라면 모듈별 .bin을 따로 만든다. 코드가 누락된 모듈은 0으로 채워
    가짜 명령을 만들지 않고 제외한다.
    """
    folder.mkdir(parents=True, exist_ok=True)
    bundles = []
    for module_index, module in enumerate(modules):
        start, end = module["text"], module["etext"]
        if end <= start or end - start > (128 << 20):
            bundles.append({"module_va": module["address"],
                            "status": "invalid_code_range"})
            continue
        if not core.is_stored(start, end - start):
            bundles.append({"module_va": module["address"],
                            "status": "evidence_missing_code_range",
                            "stored_intersections": core.stored_intersections(start, end)})
            continue
        raw = core.va(start, end - start)
        path = folder / f"module_{module_index}_{start:x}.bin"
        path.write_bytes(raw)
        members = [f for f in functions if start <= f["entry"] < end
                   and f["code_range_stored"] and f["end"] <= end]
        # 함수 수 제한이 있을 때 확인된 앱 출처와 미분류 코드를 먼저 보낸다.
        # 이는 선택 우선순위일 뿐 악성 여부 판정이 아니다. 전체 함수 목록은
        # 이미 index_control_transfers에서 보존되어 있다.
        members.sort(key=lambda f: (_source_rank(f), f["entry"]))
        # 0은 제한 없음. 비영(非零) 예산은 결과가 어떻게 잘렸는지 표시한다.
        selected = members[:max_functions] if max_functions else members
        function_list = folder / f"module_{module_index}_{start:x}.functions.tsv"
        # 이 간단한 TSV는 Ghidra Script가 JSON 라이브러리 의존 없이 읽는다.
        # 이름은 표시용이며 실제 함수 경계/주소는 첫 두 정수 열이 결정한다.
        function_list.write_text(
            "".join("%x\t%x\t%s\n" %
                    (f["entry"], f["end"], f["name"].replace("\t", " "))
                    for f in selected), encoding="utf-8")
        bundles.append({
            "module_va": module["address"],
            "status": "ready",
            "code_path": str(path.resolve()),
            "function_list_path": str(function_list.resolve()),
            "base_va": start,
            "end_va": end,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "function_count_available": len(members),
            "function_count_selected": len(selected),
            "selection_truncated": len(selected) != len(members),
            "functions": [
                {"entry_va": f["entry"], "end_upper_bound_va": f["end"],
                 "name": f["name"], "source_file": f.get("file")}
                for f in selected],
        })
    request = {"schema": "kkudrok-ghidra-request/1", "modules": bundles,
               "meaning": "raw code from Core; function ends are ftab upper bounds"}
    (folder / "ghidra_request.json").write_text(
        json.dumps(request, ensure_ascii=False, indent=2), encoding="utf-8")
    return request


def render_app_disassembly(core, result, out_dir):
    """`application`으로 판정된 함수의 바이트를 .bin/.asm으로 꺼낸다.

    출력된 바이트의 원본 실행파일 대조는 별도 사후 평가에서 수행한다.
    """
    app_dir = out_dir / "app_code"
    app_dir.mkdir(parents=True, exist_ok=True)
    funcs = result["functions"]
    starts = [row["entry"] for row in funcs]
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    total_instructions = 0
    total_decoded_including_trailing_int3 = 0
    for row in funcs:
        if row["category"] != "application":
            continue
        size = row["upper_bound_bytes"]
        if size == 0:
            row["disassembly_status"] = "zero-sized function-table entry"
            continue
        if size > 1 << 20:
            row["disassembly_status"] = "interval exceeds safety bound"
            continue
        if not row["code_range_stored"] or not row["code_range_executable"]:
            row["disassembly_status"] = "stored executable bytes incomplete"
            row["stored_subranges"] = core.stored_intersections(
                row["entry"], row["end"])
            continue
        raw = core.va(row["entry"], size)
        provenance = core.loc(
            va=row["entry"], length=len(raw), raw=raw, kind="Go127_function_code")
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", row["name"])[:100]
        stem = f"{safe}_{row['entry']:x}"
        binary_path = app_dir / f"{stem}.bin"
        asm_path = app_dir / f"{stem}.asm"
        binary_path.write_bytes(raw)
        lines = [
            f"; {row['name']} 0x{row['entry']:x}-0x{row['end']:x}",
            f"; Core offset {provenance['file_offset']}; SHA256 {provenance['sha256']}",
            "; End is next ftab entry: upper bound may include padding.",
        ]
        trailing_int3 = len(raw) - len(raw.rstrip(b"\xcc"))
        if trailing_int3:
            lines.append(
                f"; Last {trailing_int3} byte(s) are 0xCC; reported separately "
                "from other decoded instructions.")
        calls = []
        decoded = 0
        decoded_count = 0
        count_excluding_trailing_int3 = 0
        for insn in engine.disasm(raw, row["entry"]):
            annotation = ""
            if insn.mnemonic == "call" and insn.operands and insn.operands[0].type == X86_OP_IMM:
                target = insn.operands[0].imm
                index = bisect_right(starts, target) - 1
                callee = funcs[index] if index >= 0 and target < funcs[index]["end"] else None
                if callee:
                    annotation = f" ; {callee['name']}"
                calls.append({
                    "call_pc": insn.address, "target_pc": target,
                    "target_name": callee["name"] if callee else None,
                    "meaning": "static direct-call candidate",
                })
            lines.append(
                f"0x{insn.address:016x}  {insn.bytes.hex():<24} "
                f"{insn.mnemonic:<8} {insn.op_str}{annotation}")
            decoded = insn.address + insn.size - row["entry"]
            decoded_count += 1
            if not (insn.mnemonic == "int3" and
                    insn.address >= row["end"] - trailing_int3):
                count_excluding_trailing_int3 += 1
        if decoded < len(raw):
            lines.append(
                f"; decoder stopped at +0x{decoded:x}; "
                f"{len(raw) - decoded} trailing bytes undecoded")
        asm_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        row.update(
            code_evidence=provenance,
            extracted_binary=str(binary_path),
            disassembly_file=str(asm_path),
            disassembly_status="complete" if decoded == len(raw) else "partial",
            decoded_bytes=decoded,
            trailing_int3_bytes=trailing_int3,
            decoded_instruction_count_including_trailing_int3=decoded_count,
            instruction_count=count_excluding_trailing_int3,
            direct_call_candidates=calls,
        )
        total_instructions += count_excluding_trailing_int3
        total_decoded_including_trailing_int3 += decoded_count
    result["summary"]["application_disassembled_instructions"] = total_instructions
    result["summary"]["application_decoded_instructions_including_trailing_int3"] = (
        total_decoded_including_trailing_int3)
