"""선택 단계인 Ghidra: headless 실행과 캐시, P-code 값 흐름 후보 (이전 ghidra_runner.py + pcode_flow.py).

1. run_ghidra: 사용자가 headless 경로를 줄 때만 Core에서 꺼낸 코드 바이트를
   Ghidra에 넣는다. 원본 실행파일을 열지 않는다. 캐시 키는 Go 버전이 아니라
   코드 SHA-256, 기준 주소, 함수 경계, Ghidra 빌드, 스크립트와 옵션이다.
2. combine_flows/link_pcode: Ghidra P-code에서 CALL 결과가 다음 CALL 인자로
   가는 함수 내부 def-use *후보*를 찾는다. Go ABI의 AX 규칙으로 Ghidra가 놓친
   인자 하나를 제한적으로 보충한다. LOAD/STORE와 별칭은 넘지 않는다.
   후보는 실행 사실이나 실제 값이 아니다.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_REG_RAX


SCRIPT = Path(__file__).with_name("ghidra") / "GoPcodeExport.java"
SCHEMA = "kkudrok-ghidra-pcode/1"
CACHE_SCHEMA = "kkudrok-ghidra-pcode-cache/1"
PROCESSOR = "x86:LE:64:default"
RUN_OPTIONS = {"loader": "BinaryLoader", "processor": PROCESSOR,
               "auto_analysis": False, "post_script": SCRIPT.name}


def _ghidra_install_identity(headless: Path) -> dict | None:
    """Bind a cached P-code result to the installed Ghidra build.

    Ghidra's version alone is not enough: distributions can carry different
    revisions.  ``application.properties`` records the version and revisions.
    If it is unavailable, analysis still runs, but persistent reuse is off.
    """
    properties = headless.parent.parent / "Ghidra" / "application.properties"
    try:
        raw = properties.read_bytes()
    except OSError:
        return None
    values = {}
    for line in raw.decode("utf-8", "replace").splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    if not values.get("application.version"):
        return None
    return {
        "version": values["application.version"],
        "revision": values.get("application.revision.ghidra"),
        "properties_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _cache_identity(module: dict, function_file: Path,
                    ghidra: dict) -> tuple[str, dict]:
    """Key a P-code result to *this code and analysis configuration*.

    Go patch versions and build settings are intentionally absent.  Identical
    Core code, image base, requested function boundaries, Ghidra build and
    script/options may reuse an export; a shared Go version alone never may.
    The TSV hash also binds the exact names and ordering supplied to Ghidra.
    """
    payload = {
        "schema": CACHE_SCHEMA,
        "module_sha256": module["sha256"],
        "module_base_va": module["base_va"],
        "module_end_va": module.get("end_va"),
        "function_list_sha256": hashlib.sha256(function_file.read_bytes()).hexdigest(),
        "function_bounds": [
            [row["entry_va"], row["end_upper_bound_va"]]
            for row in module["functions"]],
        "ghidra": ghidra,
        "script_sha256": hashlib.sha256(SCRIPT.read_bytes()).hexdigest(),
        "options": RUN_OPTIONS,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest(), payload


def _validated_export(result_file: Path, module: dict) -> tuple[dict, list] | None:
    """Check that Ghidra's output belongs to the requested Core code/function set."""
    try:
        payload = json.loads(result_file.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return None
        if (payload.get("schema") != SCHEMA
                or payload.get("module_sha256") != module["sha256"]
                or payload.get("module_base_va") != module["base_va"]):
            return None
        functions = payload.get("functions")
        if not isinstance(functions, list) or not all(
                isinstance(row, dict) for row in functions):
            return None
        requested = {f["entry_va"] for f in module["functions"]}
        reported = [f.get("entry_va") for f in functions]
        if len(reported) != len(set(reported)) or not set(reported) <= requested:
            return None
        return payload, reported
    except (OSError, UnicodeError, ValueError, TypeError):
        return None


def _result(ordinal: int, result_file: Path, module: dict,
            payload: dict, reported: list, cache_key: str | None,
            cache_hit: bool) -> dict:
    requested = {f["entry_va"] for f in module["functions"]}
    return {
        "module_index": ordinal,
        "status": "ok" if len(reported) == len(requested) else "partial",
        "output_path": str(result_file.resolve()),
        "requested_functions": len(requested),
        "reported_functions": len(reported),
        "decompiled_functions": sum(
            f.get("status") == "ok" for f in payload["functions"]),
        "module_sha256": module["sha256"],
        "cache_key": cache_key,
        "cache_hit": cache_hit,
    }


def run_ghidra(request: dict, headless: Path, output_dir: Path,
               timeout_seconds: int = 600) -> list[dict]:
    """모듈별 raw 바이너리를 분석하고 P-code JSON 경로를 돌려준다.

    입력 무결성은 실행 전·후 둘 다 검사한다. Ghidra가 에러를 로그에만 남기고
    0으로 종료하는 경우가 있으므로 종료 코드 외에 출력 JSON의 스키마,
    SHA-256, 기준 가상주소까지 반드시 대조한다. 실패한 모듈의 출력은
    이후 값 흐름 분석에 전달하지 않는다.

    ``-noanalysis``를 쓰는 이유는 Ghidra가 외부 심볼/호출 규약을 임의로
    상정하지 않게 하기 위함이다. Java postScript가 ftab 시작점에서 필요한
    디스어셈블과 함수를 직접 생성한다. 이 선택은 결과의 완전성을 보장하지
    않으며, 각 함수의 성공/실패 상태는 출력 JSON에 남는다.
    """
    headless = headless.resolve()
    if not headless.is_file():
        raise FileNotFoundError(f"Ghidra headless launcher missing: {headless}")
    if not SCRIPT.is_file():
        raise FileNotFoundError(f"Ghidra script missing: {SCRIPT}")
    output_dir.mkdir(parents=True, exist_ok=True)
    results = []
    for ordinal, module in enumerate(request.get("modules", [])):
        if module.get("status") != "ready":
            results.append({"module_index": ordinal,
                            "status": module.get("status", "not_ready")})
            continue
        code_file = Path(module["code_path"]).resolve()
        function_file = Path(module["function_list_path"]).resolve()
        expected_sha = module["sha256"]
        actual_sha = hashlib.sha256(code_file.read_bytes()).hexdigest()
        if actual_sha != expected_sha:
            results.append({"module_index": ordinal,
                            "status": "bundle_sha256_mismatch"})
            continue
        if not function_file.is_file():
            results.append({"module_index": ordinal,
                            "status": "function_list_missing"})
            continue

        # A previous export may be reused only when its code, loading base,
        # function boundaries, Ghidra build, script and options all match.
        # Without trustworthy installation metadata, run afresh.
        ghidra = _ghidra_install_identity(headless)
        cache_key, cache_payload = (
            _cache_identity(module, function_file, ghidra)
            if ghidra is not None else (None, None))
        result_file = output_dir / f"pcode_{ordinal}.json"
        cache_file = output_dir / f"pcode_{ordinal}.cache.json"
        if cache_key is not None and result_file.is_file() and cache_file.is_file():
            try:
                saved = json.loads(cache_file.read_text(encoding="utf-8"))
                output_sha = hashlib.sha256(result_file.read_bytes()).hexdigest()
            except (OSError, UnicodeError, json.JSONDecodeError):
                saved, output_sha = {}, None
            cached = _validated_export(result_file, module)
            if (saved.get("schema") == CACHE_SCHEMA
                    and saved.get("key") == cache_key
                    and saved.get("output_sha256") == output_sha
                    and cached is not None
                    and hashlib.sha256(code_file.read_bytes()).hexdigest() == expected_sha):
                payload, reported = cached
                results.append(_result(ordinal, result_file, module,
                                       payload, reported, cache_key, True))
                continue

        # subprocess.run에 인자 *목록*을 주어 PowerShell/cmd 문자열 평가를
        # 거치지 않는다. 작업 프로젝트는 이 출력 디렉터리 안에만 생긴다.
        project_dir = output_dir / f"project_{ordinal}"
        project_dir.mkdir(exist_ok=True)
        if result_file.exists():
            result_file.unlink()  # 같은 이름의 지난 성공 파일을 오인하지 않는다.
        if cache_file.exists():
            cache_file.unlink()  # 실패 후 예전 캐시 키가 남지 않도록 한다.
        command = [
            str(headless), str(project_dir), f"KKUDROKGoCore{ordinal}",
            "-import", str(code_file),
            "-loader", "BinaryLoader",
            # BinaryLoader의 baseAddr는 0x 접두어 없는 16진수다.
            "-loader-baseAddr", f"{module['base_va']:x}",
            "-processor", PROCESSOR,
            "-noanalysis",
            "-scriptPath", str(SCRIPT.parent),
            "-postScript", SCRIPT.name, str(function_file),
            str(result_file), expected_sha,
            "-overwrite",
            "-deleteProject",
        ]
        try:
            completed = subprocess.run(
                command, capture_output=True, text=True, errors="replace",
                timeout=timeout_seconds, check=False)
        except subprocess.TimeoutExpired:
            results.append({"module_index": ordinal, "status": "ghidra_timeout"})
            continue
        if completed.returncode != 0 or not result_file.is_file():
            results.append({
                "module_index": ordinal, "status": "ghidra_failed",
                "exit_code": completed.returncode,
                # 로그 전체에는 Core의 주소/상수가 섞일 수 있으므로 짧게만 기록.
                "stderr_tail": completed.stderr[-2000:],
            })
            continue
        validated = _validated_export(result_file, module)
        if (validated is None
                or hashlib.sha256(code_file.read_bytes()).hexdigest() != expected_sha):
            results.append({"module_index": ordinal,
                            "status": "ghidra_output_binding_mismatch"})
            continue
        payload, reported = validated
        if cache_key is not None:
            # The result is useful even if writing a cache sidecar fails.
            sidecar = {"schema": CACHE_SCHEMA, "key": cache_key,
                       "identity": cache_payload,
                       "output_sha256": hashlib.sha256(result_file.read_bytes()).hexdigest()}
            try:
                cache_file.write_text(json.dumps(sidecar, sort_keys=True),
                                      encoding="utf-8")
            except OSError:
                pass
        results.append(_result(ordinal, result_file, module,
                               payload, reported, cache_key, False))
    return results


# ---- P-code 값 흐름 후보 (이전 pcode_flow.py) ----


# 값만 바꾸는, 함수 내부에서 정의를 따라갈 수 있는 연산. 이 집합에 없는
# 연산은 자동으로 '안전하다'고 가정하지 않는다. MULTIEQUAL은 분기 합류라
# 여러 경로 중 하나일 수 있으므로 별도 ambiguity 표지를 단다.
PASS_THROUGH = {
    "COPY", "CAST", "INT_ZEXT", "INT_SEXT", "SUBPIECE", "PIECE",
    "INT_ADD", "INT_SUB", "INT_MULT", "INT_AND", "INT_OR", "INT_XOR",
    "PTRADD", "PTRSUB", "MULTIEQUAL", "INDIRECT",
}


def _go_abi_ax_bridge(ops: list[dict], module: dict,
                      call_lookup: dict[int, dict]) -> list[dict]:
    """Ghidra의 C 호출 규약이 누락한 Go AX 인자 *후보*를 제한적으로 복구한다.

    Go 1.27 amd64 ABIInternal에서 첫 정수/포인터 인자와 반환은 AX다.
    하지만 Ghidra의 기본 x86 C ABI는 Go CALL의 AX 입력을 빠뜨릴 수 있다.
    여기서는 다음 조건이 모두 참일 때만 정적 경로 후보를 만든다.

    * 첫 CALL의 P-code 출력은 64비트 RAX다.
    * 두 CALL 사이에는 분기/다른 CALL/AX 덮어쓰기가 없고 코드가 모두 해독된다.
    * 두 번째 CALL의 대상 함수가 ftab에 있고, 시작 fallthrough 경로에서
      AX를 덮어쓰기 전에 읽는다.

    조건을 만족해도 실행 여부, 지역변수의 실제 값, 분기 전체의 의미는
    증명하지 못한다. 문자열/슬라이스처럼 여러 레지스터인 반환은 다루지 않는다.
    """
    raw = Path(module["code_path"]).read_bytes()
    base = module["base_va"]
    bounds = {f["entry_va"]: f["end_upper_bound_va"] for f in module["functions"]}
    machine = Cs(CS_ARCH_X86, CS_MODE_64)
    machine.detail = True

    def code(start: int, end: int) -> bytes | None:
        if not base <= start < end <= base + len(raw):
            return None
        return raw[start - base:end - base]

    def gap_is_straight_ax_preserved(first_pc: int, second_pc: int,
                                     first_target: int) -> tuple[bool, str]:
        # 4 KiB 한도는 무관한 긴 경로를 우연히 이어 붙이는 일을 막는다.
        if second_pc <= first_pc or second_pc - first_pc > 4096:
            return False, "gap_out_of_bounds"
        data = code(first_pc, second_pc)
        if data is None:
            return False, "gap_not_stored"
        insns = list(machine.disasm(data, first_pc))
        if not insns or insns[0].address != first_pc or insns[0].mnemonic != "call":
            return False, "producer_not_machine_call"
        if (len(insns[0].operands) != 1 or
                insns[0].operands[0].type != X86_OP_IMM or
                insns[0].operands[0].imm != first_target):
            return False, "producer_target_differs_from_core_index"
        if insns[-1].address + insns[-1].size != second_pc:
            return False, "gap_not_fully_disassembled"
        for insn in insns[1:]:
            if insn.group(1) or insn.group(2):
                # Capstone groups 1=JUMP, 2=CALL. A RET/SYS instruction도
                # straight-line 연결이 아니므로 mnemonic으로 한 번 더 막는다.
                return False, "branch_or_intermediate_call"
            if insn.mnemonic.startswith(("ret", "sys", "int")):
                return False, "control_transfer"
            _reads, writes = insn.regs_access()
            if any(machine.reg_name(reg).lower() in ("rax", "eax", "ax", "al", "ah")
                   for reg in writes):
                return False, "ax_overwritten_between_calls"
        return True, "straight_line_ax_preserved"

    def consumer_target_matches(pc: int, expected: int) -> bool:
        data = code(pc, min(pc + 15, base + len(raw)))
        if data is None:
            return False
        insn = next(machine.disasm(data, pc), None)
        return bool(insn and insn.address == pc and insn.mnemonic == "call" and
                    len(insn.operands) == 1 and
                    insn.operands[0].type == X86_OP_IMM and
                    insn.operands[0].imm == expected)

    def callee_reads_ax(entry: int) -> tuple[int | None, bool]:
        end = bounds.get(entry)
        if end is None:
            return None, False
        data = code(entry, min(end, entry + 256))
        if data is None:
            return None, False
        saw_conditional_branch = False
        for insn in machine.disasm(data, entry):
            # Jcc 이전의 AX read가 아니라면 다른 경로는 검사하지 않았음을
            # 결과에 명시한다. 무조건 점프/리턴은 fallthrough 분석을 끝낸다.
            if insn.mnemonic.startswith("j"):
                if insn.mnemonic == "jmp":
                    return None, saw_conditional_branch
                saw_conditional_branch = True
                continue
            if insn.mnemonic.startswith("ret"):
                return None, saw_conditional_branch
            reads, writes = insn.regs_access()
            if X86_REG_RAX in reads or any(
                machine.reg_name(reg).lower() in ("rax", "eax", "ax", "al", "ah")
                for reg in reads):
                return insn.address, saw_conditional_branch
            if X86_REG_RAX in writes or any(
                machine.reg_name(reg).lower() in ("rax", "eax", "ax", "al", "ah")
                for reg in writes):
                return None, saw_conditional_branch
        return None, saw_conditional_branch

    pcode_calls = sorted((op for op in ops if op["op"].upper() == "CALL"),
                         key=lambda row: row["pc"])
    out = []
    for producer, consumer in zip(pcode_calls, pcode_calls[1:]):
        source, target = call_lookup.get(producer["pc"]), call_lookup.get(consumer["pc"])
        if source is None or target is None or target.get("callee_entry") is None:
            continue
        value = producer.get("output") or {}
        if (value.get("register_name") or "").upper() != "RAX" or value.get("size") != 8:
            continue
        if any(((ref or {}).get("register_name") or "").upper() == "RAX"
               for ref in consumer.get("inputs", [])[1:]):
            continue  # 이미 Ghidra가 AX를 인자로 모델링했다면 중복 추론 금지.
        if not consumer_target_matches(consumer["pc"], target["target_pc"]):
            continue
        okay, gap_reason = gap_is_straight_ax_preserved(
            producer["pc"], consumer["pc"], source["target_pc"])
        if not okay:
            continue
        callee_read_pc, alternate_path = callee_reads_ax(target["callee_entry"])
        if callee_read_pc is None:
            continue
        out.append({
            "function_entry_va": source["caller_entry"],
            "producer_call_pc": producer["pc"],
            "producer_target": source["target_name"],
            "consumer_call_pc": consumer["pc"],
            "consumer_target": target["target_name"],
            "consumer_pcode_input_index": None,
            "consumer_input_varnode": {
                "space": "register", "register_name": "RAX", "size": 8,
                "def": producer["id"]},
            "pcode_producer_op_id": producer["id"],
            "pcode_consumer_op_id": consumer["id"],
            "bridge_method": "Go ABIInternal AX; bounded straight-line machine-code check",
            "callee_fallthrough_ax_read_pc": callee_read_pc,
            "module_code_sha256": module["sha256"],
            "static_path_ambiguity": (
                ["alternate_predecessors_unchecked", "callee_abi_unverified"] +
                (["callee_alternate_branch_unchecked"] if alternate_path else [])),
            "abi_validation": "Go1.27 amd64 AX rule; per-function signature unverified",
            "core_value_validation": "not_done",
            "execution_validation": "not_done",
            "locations": [source["evidence"], target["evidence"]],
            "meaning": "static ABI register-flow candidate only",
        })
    return out


def _read_export(path: Path, module: dict) -> dict:
    """오래되거나 다른 모듈에서 나온 내보내기 결과의 혼입을 막는다."""
    export = json.loads(path.read_text(encoding="utf-8"))
    if export.get("schema") != "kkudrok-ghidra-pcode/1":
        raise ValueError("unsupported Ghidra export schema")
    if export.get("module_sha256") != module["sha256"]:
        raise ValueError("Ghidra export does not match this Core code SHA256")
    if export.get("module_base_va") != module["base_va"]:
        raise ValueError("Ghidra export has a different code base VA")
    raw = Path(module["code_path"]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != module["sha256"]:
        raise ValueError("Ghidra input binary changed after bundle creation")
    return export


def _trace_origin(ref: dict, by_id: dict[str, dict], seen: set[str],
                  depth: int = 0) -> tuple[set[str], set[str]]:
    """한 CALL 입력의 SSA 정의를 거꾸로 탐색한다.

    반환값을 담은 임시 varnode가 COPY/CAST/산술/PHI를 거쳐 인자로 쓰이면
    원래 CALL을 반환한다. LOAD와 STORE는 주소만으로 메모리의 같은 값을
    뜻하지 않는다. 따라서 alias proof 없이 여기서 멈춘다.
    """
    if depth > 64:
        return set(), {"depth_limit"}
    def_id = ref.get("def")
    if not def_id:
        return set(), {"undefined_or_input_value"}
    if def_id in seen:
        return set(), {"definition_cycle"}
    op = by_id.get(def_id)
    if op is None:
        return set(), {"missing_definition"}
    mnemonic = op["op"].upper()
    if mnemonic in ("CALL", "CALLIND"):
        return {def_id}, set()
    if mnemonic not in PASS_THROUGH:
        return set(), {"memory_or_unmodeled_op:" + mnemonic}
    next_seen = seen | {def_id}
    origins, reasons = set(), set()
    for parent in op.get("inputs", []):
        source, issue = _trace_origin(parent, by_id, next_seen, depth + 1)
        origins |= source
        reasons |= issue
    if mnemonic in ("MULTIEQUAL", "INDIRECT"):
        reasons.add("path_or_side_effect_ambiguous")
    return origins, reasons


def link_pcode(export_path: Path, module: dict, static_calls: list[dict]) -> dict:
    """실제 Core CALL opcode와 일치하는 P-code 경로만 보고한다.

    Ghidra는 같은 기계어에 여러 P-code 연산을 낼 수 있다. CALL의 op.id는
    함수 내에서 유일해야 하고, 원본 VA는 Capstone이 확인한 직접 CALL PC에
    일치해야 한다. 실패한 경로도 숫자로 남겨 선택 편향을 드러낸다.
    """
    export = _read_export(export_path, module)
    # The control-transfer index also includes JMP candidates.  A P-code
    # CALL can only be bridged to an actual direct CALL opcode, never a JMP.
    call_lookup = {row["call_pc"]: row for row in static_calls
                   if row.get("kind", "direct_call") == "direct_call"}
    allowed_functions = {f["entry_va"] for f in module["functions"]}
    counts = Counter()
    candidates = []
    for func in export.get("functions", []):
        entry = func.get("entry_va")
        if entry not in allowed_functions:
            raise ValueError(f"unrequested function in Ghidra export: {entry}")
        if func.get("status") != "ok":
            counts["functions_decompilation_failed"] += 1
            continue
        ops = func.get("ops", [])
        if len(ops) > 100000:
            raise ValueError("unreasonably large P-code function")
        by_id = {op["id"]: op for op in ops}
        if len(by_id) != len(ops):
            raise ValueError("duplicate P-code op id")
        counts["functions_decompiled"] += 1
        for consumer in ops:
            if consumer["op"].upper() not in ("CALL", "CALLIND"):
                continue
            consumer_pc = consumer["pc"]
            if consumer_pc not in call_lookup:
                counts["consumer_not_in_core_direct_call_index"] += 1
                continue
            # P-code CALL의 첫 입력은 호출 대상. 인자 후보는 index 1부터.
            # ABI 해석이 틀리면 이 분류도 틀릴 수 있어 결과는 candidate다.
            for index, arg in enumerate(consumer.get("inputs", [])[1:], 1):
                origins, reasons = _trace_origin(arg, by_id, set())
                for producer_id in origins:
                    producer = by_id[producer_id]
                    producer_pc = producer["pc"]
                    if producer_pc not in call_lookup or producer_pc >= consumer_pc:
                        counts["producer_not_in_core_or_ordered_after"] += 1
                        continue
                    source = call_lookup[producer_pc]
                    target = call_lookup[consumer_pc]
                    candidates.append({
                        "function_entry_va": entry,
                        "producer_call_pc": producer_pc,
                        "producer_target": source["target_name"],
                        "consumer_call_pc": consumer_pc,
                        "consumer_target": target["target_name"],
                        "consumer_pcode_input_index": index,
                        "consumer_input_varnode": arg,
                        "pcode_producer_op_id": producer_id,
                        "pcode_consumer_op_id": consumer["id"],
                        "static_path_ambiguity": sorted(reasons),
                        "abi_validation": "not_done",
                        "core_value_validation": "not_done",
                        "execution_validation": "not_done",
                        "locations": [source["evidence"], target["evidence"]],
                        "meaning": "static intraprocedural def-use candidate only",
                    })
                    counts["call_result_to_later_call_input_candidates"] += 1
                if not origins:
                    counts["inputs_without_traced_call_origin"] += 1
        # Ghidra의 기본 C ABI가 Go AX 인자를 누락하는 경우를 같은 함수의
        # P-code CALL 출력과 저장된 기계어로 교차 확인한다. 이 후보 역시
        # 실제 호출/반환값 판정은 아니다.
        bridged = _go_abi_ax_bridge(ops, module, call_lookup)
        candidates.extend(bridged)
        counts["go_abi_ax_static_bridge_candidates"] += len(bridged)
    return {
        "status": "static_candidates_only",
        "export_path": str(export_path.resolve()),
        "module_sha256": module["sha256"],
        "counts": dict(counts),
        "candidates": candidates,
        "limits": [
            "Only one function's SSA graph is traversed; interprocedural returns are not solved.",
            "LOAD/STORE and pointer aliasing are not inferred.",
            "Go register ABI and runtime values have not been checked.",
            "Candidates are not observed execution or observed argument values.",
        ],
    }


def combine_flows(paths: list[Path], request: dict, calls: list[dict]) -> dict:
    """모듈별 내보내기 파일과 해당 Core 코드 묶음을 SHA/기준 VA로 대응한다."""
    ready = [row for row in request["modules"] if row["status"] == "ready"]
    if len(paths) != len(ready):
        raise ValueError("one Ghidra export is required for each ready module")
    pieces = [link_pcode(path, module, calls)
              for path, module in zip(paths, ready)]
    totals = Counter()
    for piece in pieces:
        totals.update(piece["counts"])
    return {
        "status": "static_candidates_only",
        "counts": dict(totals),
        "candidates": [row for p in pieces for row in p["candidates"]],
        "exports": [p["export_path"] for p in pieces],
        "limits": pieces[0]["limits"] if pieces else [],
    }


def attach_stopped_thread_registers(flows: dict, threads: list[dict]) -> dict:
    """CALL 직전 RIP와 64비트 레지스터가 정확히 맞는 경우만 값을 붙인다.

    RIP가 다른 위치이면 이전/이후 레지스터 값을 그 호출에 귀속할 수 없다.
    P-code의 스택 슬롯은 실제 RSP 상대 위치가 아닐 수 있어 읽지 않는다.
    동일 주소에 둘 이상의 스레드가 있다면 각자의 값을 별도 배열로 둔다.
    관측된 값은 CALL이 *실행되기 전* 값이지 호출 성공의 증거가 아니다.
    """
    by_pc: dict[int, list[dict]] = {}
    for thread in threads:
        by_pc.setdefault(thread["rip"], []).append(thread)
    bound = 0
    for candidate in flows.get("candidates", []):
        ref = candidate.get("consumer_input_varnode", {})
        name = (ref.get("register_name") or "").lower()
        if ref.get("size") != 8 or not name:
            candidate["live_register_status"] = "no_direct_64bit_register"
            continue
        matches = []
        for thread in by_pc.get(candidate["consumer_call_pc"], []):
            value = thread["registers"].get(name)
            if value is None:
                continue
            matches.append({
                "tid": thread["tid"], "register": name,
                "value_hex": f"0x{value:016x}",
                "rip": thread["rip"],
                "evidence": thread["evidence"],
                "meaning": "register value immediately before this CALL, if RIP is exact",
            })
        candidate["live_register_observations"] = matches
        candidate["live_register_status"] = (
            "exact_rip_register_observed" if matches else "no_matching_stopped_thread")
        bound += len(matches)
    flows.setdefault("counts", {})["exact_rip_register_observations"] = bound
    return flows
