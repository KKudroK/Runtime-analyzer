"""Go 1.27.3 goroutine 색인과 저장 스택 후보 (이전 goroutine_index.py + stack_candidates.py).

1. index_goroutines: runtime.allgs를 *코드 참조*로 찾는다. runtime.forEachG가
   읽고 runtime.allgadd가 쓰는 같은 24바이트 slice 머리여야 하며, 모든 g 머리를
   Core 값으로 검증한다. 힙에서 g처럼 생긴 바이트를 찾지 않는다.
2. index_parked_stack_slices: 대기 goroutine의 저장 스택에서 (ptr, len, cap)
   모양의 값을 후보로만 낸다. 타입, 생존, 변수 이름은 주장하지 않는다.

레이아웃은 go1.27.3 Linux/amd64 프로파일 전용이다.
* https://github.com/golang/go/blob/go1.27.3/src/runtime/proc.go (allgs, gfput)
* https://github.com/golang/go/blob/go1.27.3/src/runtime/runtime2.go (g, gobuf)
* https://github.com/golang/go/blob/go1.27.3/src/runtime/asm_amd64.s (gogo)

프레임 인자, 지역값, 힙 객체, 채널, 과거 실행은 해독하지 않는다. OS 스레드
레지스터를 g.sched 대신 쓰지 않는다.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP


# Layout obtained from the cited source's field order and LP64 alignment,
# then checked against actual Core values before any result is accepted.
G = {
    "stack_lo": 0, "stack_hi": 8,
    "sched_sp": 56, "sched_pc": 64, "sched_g": 72, "sched_bp": 96,
    "atomicstatus": 144, "goid": 152, "waitreason": 176,
}
G_HEADER_BYTES = 184
# 64비트 Go의 maxstacksize는 1e9이고 스택은 2배씩 커지므로 512 MiB를 넘지 않는다.
G_STACK_MAX = 1 << 30
DEAD_STATUSES = (6, 11)          # _Gdead, _Gdeadextra
TRANSIENT_STATUSES = (0, 8)      # _Gidle, _Gcopystack
PARKED_STATUSES = ("waiting", "preempted", "leaked")
STATUS = {
    0: "idle", 1: "runnable", 2: "running", 3: "syscall",
    4: "waiting", 5: "moribund_unused", 6: "dead",
    7: "enqueue_unused", 8: "copystack", 9: "preempted",
    10: "leaked", 11: "deadextra",
}
WAIT_REASONS = (
    "", "GC assist marking", "IO wait", "dumping heap",
    "garbage collection", "garbage collection scan", "panicwait",
    "GC assist wait", "GC sweep wait", "GC scavenge wait",
    "finalizer wait", "force gc (idle)", "GOMAXPROCS updater (idle)",
    "semacquire", "sleep", "chan receive (nil chan)",
    "chan send (nil chan)", "select (no cases)", "select",
    "chan receive", "chan send", "sync.Cond.Wait", "sync.Mutex.Lock",
    "sync.RWMutex.RLock", "sync.RWMutex.Lock", "sync.WaitGroup.Wait",
    "trace reader (blocked)", "wait for GC cycle", "GC worker (idle)",
    "GC worker (active)", "preempted", "debug call",
    "GC mark termination", "stopping the world", "flushing proc caches",
    "trace goroutine status", "trace proc status", "page trace flush",
    "coroutine", "GC weak to strong wait", "synctest.Run", "synctest.Wait",
    "chan receive (durable)", "chan send (durable)", "select (durable)",
    "sync.WaitGroup.Wait (durable)", "cleanup wait",
)


class GoroutineIndexError(ValueError):
    """No uniquely validated allgs/g layout can be read from this Core."""


def _u64(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", raw, offset)[0]


def _function_map(recovery: dict) -> tuple[list[int], list[dict]]:
    funcs = sorted(recovery["functions"], key=lambda row: row["entry"])
    return [row["entry"] for row in funcs], funcs


def _function_at(pc: int, starts: list[int], funcs: list[dict]) -> dict | None:
    index = bisect_right(starts, pc) - 1
    if index < 0 or pc >= funcs[index]["end"]:
        return None
    return funcs[index]


def _rip_refs(core, function: dict) -> list[dict]:
    """Read RIP-relative operands from a validated, stored runtime function."""
    start, end = function["entry"], function["end"]
    if not function["code_range_stored"] or not 0 < end - start <= (1 << 20):
        raise GoroutineIndexError(f"{function['name']} code interval missing")
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    engine.detail = True
    refs = []
    for insn in engine.disasm(core.va(start, end - start), start):
        for operand in insn.operands:
            if operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                refs.append({
                    "instruction_va": insn.address,
                    "instruction_size": insn.size,
                    "mnemonic": insn.mnemonic,
                    "target_va": insn.address + insn.size + operand.mem.disp,
                })
    return refs


def _candidate_headers(core, recovery: dict) -> list[dict]:
    """Find a slice header referenced by both runtime readers and writers.

    Go 1.27.3 runtime.forEachG reads the allgs data and length; allgadd
    updates the same three-word slice header.  Requiring both functions and
    the contiguous 24-byte header is stronger than matching a plausible
    pointer/length pair somewhere in writable memory.
    """
    by_name = {f["name"]: f for f in recovery["functions"]}
    reader = by_name.get("runtime.forEachG")
    writer = by_name.get("runtime.allgadd")
    if reader is None or writer is None:
        raise GoroutineIndexError("runtime.forEachG or runtime.allgadd absent from ftab")
    reads = _rip_refs(core, reader)
    writes = _rip_refs(core, writer)
    writer_targets = {row["target_va"] for row in writes}
    candidates = []
    for first in reads:
        # Only actual qword MOV reads are used as the leading slice pointer.
        if first["mnemonic"] != "mov":
            continue
        base = first["target_va"]
        second = next((row for row in reads if row["mnemonic"] == "mov"
                       and row["target_va"] == base + 8), None)
        if second is None or not {base, base + 8, base + 16} <= writer_targets:
            continue
        if not core.is_stored(base, 24):
            continue
        pointer, length, capacity = struct.unpack("<3Q", core.va(base, 24))
        if (pointer % 8 or not 0 < length <= capacity <= 1_000_000
                or not core.is_stored(pointer, length * 8)):
            continue
        candidates.append({
            "slice_header_va": base, "backing_array_va": pointer,
            "length": length, "capacity": capacity,
            "reader_references": [first, second],
            "writer_references": [row for row in writes
                                  if row["target_va"] in (base, base + 8, base + 16)],
        })
    # Deduplicate repeated instructions that happen to point at one header.
    return list({row["slice_header_va"]: row for row in candidates}.values())


def _validate_g(core, address: int, starts: list[int], funcs: list[dict]) -> dict:
    """한 g 머리를 Go 1.27.3 규칙으로 검증한다.

    상태마다 g.sched의 뜻이 다르다. 이 차이를 무시하면 정상적인 g 하나 때문에
    allgs 전체를 버리게 된다 (1차 코드 수정 사항).

    * _Grunning: gogo가 실행을 시작하며 sched.sp/bp/ctxt를 0으로 지운다
      (go1.27.3 runtime/asm_amd64.s gogo). 저장 SP가 없는 것이 정상이다.
    * _Gdead/_Gdeadextra: gfput 또는 markrootFreeGStacks가 스택을 반납하면
      stack.lo = stack.hi = 0이 된다 (runtime/proc.go gfput,
      runtime/mgcmark.go markrootFreeGStacks).
    * _Gidle/_Gcopystack: 생성 또는 스택 복사 중인 짧은 상태라 SP를 검사하지 않는다.
    * 그 밖의 상태(runnable, syscall, waiting, preempted, leaked)는 저장된 SP가
      스택 안에 있고 Core에 저장돼 있어야 한다.
    """
    if address % 8 or not core.is_stored(address, G_HEADER_BYTES):
        raise GoroutineIndexError(f"g header unavailable at 0x{address:x}")
    raw = core.va(address, G_HEADER_BYTES)
    lo, hi = _u64(raw, G["stack_lo"]), _u64(raw, G["stack_hi"])
    sp, pc = _u64(raw, G["sched_sp"]), _u64(raw, G["sched_pc"])
    saved_g, bp = _u64(raw, G["sched_g"]), _u64(raw, G["sched_bp"])
    raw_status = struct.unpack_from("<I", raw, G["atomicstatus"])[0]
    status = raw_status & ~0x1000
    goid = _u64(raw, G["goid"])
    wait_code = raw[G["waitreason"]]
    stack_released = status in DEAD_STATUSES and lo == 0 and hi == 0
    stack_ok = stack_released or (2_048 <= hi - lo <= G_STACK_MAX and lo % 16 == 0)
    if (not stack_ok or status not in STATUS or raw_status & ~0x100f
            or not 0 < goid < (1 << 62) or wait_code >= len(WAIT_REASONS)):
        raise GoroutineIndexError(f"g fields fail Go 1.27 profile at 0x{address:x}")
    if saved_g not in (0, address):
        raise GoroutineIndexError(f"g.sched.g disagrees at 0x{address:x}")
    if status in DEAD_STATUSES:
        saved_context = "not_applicable_dead"
    elif status == 2:
        # 실행 중인 g의 저장 문맥은 비어 있다. 실제 위치는 그 g를 돌리던
        # OS 스레드의 NT_PRSTATUS에 있고, 둘을 잇는 일은 m/curg 해독이 필요하다.
        saved_context = "cleared_while_running" if sp == 0 else "stale_while_running"
    elif status in TRANSIENT_STATUSES:
        saved_context = "transient_unchecked"
    else:
        if not lo <= sp < hi or not core.is_stored(sp, 8):
            raise GoroutineIndexError(f"g.sched.sp outside stored stack at 0x{address:x}")
        saved_context = "saved"
    if saved_context in ("saved", "stale_while_running") and pc and \
            _function_at(pc, starts, funcs) is None:
        raise GoroutineIndexError(f"g.sched.pc not in indexed text at 0x{address:x}")
    return {
        "g_va": address, "goid": goid,
        "status_code": raw_status, "status": STATUS[status],
        "scan_in_progress": bool(raw_status & 0x1000),
        "wait_reason_code": wait_code,
        "wait_reason": WAIT_REASONS[wait_code] if status == 4 else None,
        "stack": {"lo": lo, "hi": hi},
        "stack_released": stack_released,
        "sched": {"sp": sp, "pc": pc, "bp": bp},
        "saved_context": saved_context,
        "locations": {
            "g_header": core.loc(va=address, length=G_HEADER_BYTES,
                                 raw=raw, kind="Go127_g_header"),
            "stack_bounds": core.loc(va=address, length=16,
                                     kind="Go127_g_stack_bounds"),
            "status_goid_reason": core.loc(va=address + G["atomicstatus"],
                                           length=33,
                                           kind="Go127_g_status_goid_waitreason"),
        },
    }


def _frames(core, g: dict, starts: list[int], funcs: list[dict],
            max_frames: int) -> tuple[list[dict], str]:
    """Walk the saved BP chain only when g is parked and stack bytes exist.

    g.sched.pc commonly points to runtime.gopark.  The first saved BP's
    return address then identifies its caller, and subsequent BP links
    identify older frames.  We never invent a value for an absent or
    overwritten stack slot.
    """
    if g["status"] not in PARKED_STATUSES or g["scan_in_progress"]:
        return [], "not_safe_to_walk_saved_stack"
    lo, hi = g["stack"]["lo"], g["stack"]["hi"]
    bp, pc = g["sched"]["bp"], g["sched"]["pc"]
    rows = []
    initial = _function_at(pc, starts, funcs)
    if initial is not None:
        rows.append({
            "depth": 0, "pc": pc, "function": initial["name"],
            "basis": "g.sched.pc", "location": core.loc(
                va=g["g_va"] + G["sched_pc"], length=8,
                kind="Go127_g_sched_pc"),
        })
    else:
        return rows, "saved_pc_unmapped"
    seen = set()
    while len(rows) < max_frames:
        if bp == 0:
            return rows, "frame_chain_end"
        if bp in seen or not lo <= bp <= hi - 16 or not core.is_stored(bp, 16):
            return rows, "frame_pointer_invalid_or_bytes_missing"
        seen.add(bp)
        saved_bp, return_pc = struct.unpack("<2Q", core.va(bp, 16))
        caller = _function_at(return_pc - 1, starts, funcs) if return_pc else None
        if caller is None:
            return rows, "return_pc_unmapped"
        rows.append({
            "depth": len(rows), "pc": return_pc - 1,
            "return_pc": return_pc, "function": caller["name"],
            "basis": "saved_frame_pointer_and_return_pc",
            "location": core.loc(va=bp, length=16,
                                 kind="Go127_saved_bp_and_return_pc"),
        })
        if saved_bp and saved_bp <= bp:
            return rows, "frame_pointer_not_increasing"
        bp = saved_bp
    return rows, "frame_limit_reached"


def index_goroutines(core, recovery: dict, profile: dict, *,
                     max_frames: int = 64) -> dict:
    """Return validated allgs and parked goroutine frames, or fail closed."""
    if profile.get("runtime_private_profile_id") != "go1.27.3-linux-amd64-lp64" or \
            profile.get("runtime_private_layout_status") != "eligible_tested_baseline":
        raise GoroutineIndexError(
            "goroutine offsets require the tested Go 1.27.3 build settings")
    if not 1 <= max_frames <= 256:
        raise ValueError("max_frames must be in 1..256")
    starts, funcs = _function_map(recovery)
    headers = _candidate_headers(core, recovery)
    validated = []
    rejected = []
    for header in headers:
        try:
            raw = core.va(header["backing_array_va"], header["length"] * 8)
            addresses = struct.unpack("<" + "Q" * header["length"], raw)
            if len(set(addresses)) != len(addresses) or any(a == 0 for a in addresses):
                raise GoroutineIndexError("allgs contains duplicate/null g pointer")
            goroutines = [_validate_g(core, addr, starts, funcs)
                          for addr in addresses]
            if len({g["goid"] for g in goroutines}) != len(goroutines):
                raise GoroutineIndexError("duplicate goid in allgs")
            validated.append((header, goroutines))
        except (GoroutineIndexError, struct.error) as exc:
            rejected.append({"slice_header_va": header["slice_header_va"],
                             "reason": str(exc)})
    if len(validated) != 1:
        raise GoroutineIndexError(
            f"expected one fully validated allgs; found {len(validated)}; "
            f"candidate_count={len(headers)}; rejected={rejected[:3]}")
    header, goroutines = validated[0]
    for g in goroutines:
        g["frames"], g["frame_status"] = _frames(
            core, g, starts, funcs, max_frames)
    status_counts = Counter(g["status"] for g in goroutines)
    return {
        "status": "validated_go127_allgs",
        "profile": profile["id"],
        "root": {
            **header,
            "slice_header_location": core.loc(
                va=header["slice_header_va"], length=24,
                kind="Go127_allgs_slice_header"),
            "backing_array_location": core.loc(
                va=header["backing_array_va"], length=header["length"] * 8,
                kind="Go127_allgs_pointer_array"),
        },
        "count": len(goroutines), "status_counts": dict(status_counts),
        "goroutines": goroutines,
        "limits": [
            "allgs includes dead goroutines; count is not active count",
            "a running goroutine has an empty g.sched; its position is only in an OS-thread register note",
            "BP walk reports only saved frames of parked/preempted goroutines",
            "return PC maps to an indexed function, not a recovered source call",
            "frame arguments, locals, object values, and past execution are not decoded",
        ],
    }


def index_parked_stack_slices(core, goroutine_index: dict, *,
                              max_stack_bytes: int = 8 << 20,
                              max_value_bytes: int = 1 << 20,
                              max_candidates: int = 10_000) -> dict:
    """Scan validated saved stacks without source, canaries or fixture names."""
    if goroutine_index.get("status") != "validated_go127_allgs":
        return {"status": "evidence_missing", "reason":
                "validated goroutine index required", "candidates": []}
    if min(max_stack_bytes, max_value_bytes, max_candidates) <= 0:
        raise ValueError("stack scan limits must be positive")
    candidates, seen = [], set()
    scanned = 0
    skipped = []
    for g in goroutine_index["goroutines"]:
        if (g.get("status") not in PARKED_STATUSES or
                g.get("scan_in_progress")):
            continue
        lo = max(g["stack"]["lo"], g["sched"]["sp"])
        hi = g["stack"]["hi"]
        size = hi - lo
        if size <= 0 or size > max_stack_bytes - scanned:
            skipped.append({"goid": g["goid"], "reason": "stack scan budget"})
            continue
        if not core.is_stored(lo, size):
            skipped.append({"goid": g["goid"], "reason": "stack bytes missing"})
            continue
        stack = core.va(lo, size)
        scanned += size
        for va in range((lo + 7) & ~7, hi - 23, 8):
            data_va, length, capacity = struct.unpack_from("<QQQ", stack, va - lo)
            if not 8 <= length <= capacity <= max_value_bytes:
                continue
            if not core.is_stored(data_va, length):
                continue
            key = (g["goid"], va, data_va, length)
            if key in seen:
                continue
            seen.add(key)
            sample = core.va(data_va, min(length, 64))
            printable = sum(32 <= byte < 127 for byte in sample)
            row = {
                "goid": g["goid"], "wait_reason": g["wait_reason"],
                "frame_functions": [frame["function"] for frame in g["frames"]],
                "stack_slot_va": va, "data_va": data_va,
                "length": length, "capacity": capacity,
                "sample_hex": sample.hex(),
                "sample_ascii": "".join(chr(byte) if 32 <= byte < 127 else "."
                                        for byte in sample),
                "sample_printable_ratio": round(printable / len(sample), 3),
                "status": "slice_shaped_candidate_untyped",
                "locations": [
                    core.loc(va=va, length=24,
                             kind="Go127_saved_stack_slice_shaped_triple"),
                    core.loc(va=data_va, length=len(sample), raw=sample,
                             kind="Go127_stack_candidate_backing_sample"),
                ],
            }
            candidates.append(row)
            if len(candidates) >= max_candidates:
                return {"status": "candidate_limit_reached", "candidates": candidates,
                        "scanned_stack_bytes": scanned, "skipped": skipped}
    candidates.sort(key=lambda row: (-row["sample_printable_ratio"],
                                     row["goid"], row["stack_slot_va"]))
    return {"status": "bounded_scan_complete", "candidates": candidates,
            "candidate_count": len(candidates), "scanned_stack_bytes": scanned,
            "skipped": skipped,
            "limits": ["Slice shape does not prove static type, liveness or argument slot.",
                       "Only saved parked goroutine stacks were scanned.",
                       "Text ranking is for review and is not a maliciousness score."]}
