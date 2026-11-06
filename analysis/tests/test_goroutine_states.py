"""g 상태별 저장 문맥 규칙: 정상 상태의 g 하나가 allgs 전체를 무효로 만들지 않는다.

go1.27.3 근거
* runtime/asm_amd64.s gogo: 실행을 시작하며 g.sched.sp/bp/ctxt를 0으로 지운다.
* runtime/proc.go gfput, runtime/mgcmark.go markrootFreeGStacks: 죽은 g의
  스택을 반납하면 stack.lo = stack.hi = 0이 된다.
"""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.goroutines import (  # noqa: E402
    G, G_HEADER_BYTES, GoroutineIndexError, _validate_g,
)

G_VA = 0x100000
STACK_LO, STACK_HI = 0x200000, 0x202000          # 8 KiB
TEXT_START, TEXT_END = 0x401000, 0x402000


class FakeCore:
    def __init__(self, memory: dict[int, bytes]):
        self.memory = memory

    def _find(self, address, length):
        for base, raw in self.memory.items():
            if base <= address and address + length <= base + len(raw):
                return base, raw
        return None

    def is_stored(self, address, length=1):
        return self._find(address, length) is not None

    def va(self, address, length):
        base, raw = self._find(address, length)
        return raw[address - base:address - base + length]

    def loc(self, **kwargs):
        return dict(kwargs)


def g_header(*, lo, hi, sp, pc, bp, status, goid=7, wait=0, saved_g=G_VA):
    raw = bytearray(G_HEADER_BYTES)
    struct.pack_into("<QQ", raw, G["stack_lo"], lo, hi)
    struct.pack_into("<QQQ", raw, G["sched_sp"], sp, pc, saved_g)
    struct.pack_into("<Q", raw, G["sched_bp"], bp)
    struct.pack_into("<I", raw, G["atomicstatus"], status)
    struct.pack_into("<Q", raw, G["goid"], goid)
    raw[G["waitreason"]] = wait
    return bytes(raw)


FUNCS = [{"name": "runtime.gopark", "entry": TEXT_START, "end": TEXT_END}]
STARTS = [TEXT_START]


def validate(header: bytes):
    core = FakeCore({G_VA: header, STACK_LO: bytes(STACK_HI - STACK_LO)})
    return _validate_g(core, G_VA, STARTS, FUNCS)


class GoroutineStateTests(unittest.TestCase):
    def test_running_goroutine_with_cleared_sched_is_accepted(self):
        row = validate(g_header(lo=STACK_LO, hi=STACK_HI, sp=0,
                                pc=TEXT_START + 4, bp=0, status=2))
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["saved_context"], "cleared_while_running")

    def test_dead_goroutine_with_released_stack_is_accepted(self):
        row = validate(g_header(lo=0, hi=0, sp=0, pc=0, bp=0, status=6))
        self.assertTrue(row["stack_released"])
        self.assertEqual(row["saved_context"], "not_applicable_dead")

    def test_waiting_goroutine_still_requires_sp_inside_stack(self):
        with self.assertRaises(GoroutineIndexError):
            validate(g_header(lo=STACK_LO, hi=STACK_HI, sp=0,
                              pc=TEXT_START + 4, bp=0, status=4, wait=19))
        row = validate(g_header(lo=STACK_LO, hi=STACK_HI, sp=STACK_HI - 0x80,
                                pc=TEXT_START + 4, bp=STACK_HI - 0x40,
                                status=4, wait=19))
        self.assertEqual(row["saved_context"], "saved")
        self.assertEqual(row["wait_reason"], "chan receive")

    def test_released_stack_is_only_legal_for_dead_states(self):
        with self.assertRaises(GoroutineIndexError):
            validate(g_header(lo=0, hi=0, sp=0, pc=0, bp=0, status=1))

    def test_stack_larger_than_old_128mib_bound_is_accepted(self):
        lo, hi = 0x10000000, 0x10000000 + (256 << 20)
        core = FakeCore({G_VA: g_header(lo=lo, hi=hi, sp=hi - 0x100,
                                        pc=TEXT_START + 4, bp=0, status=4,
                                        wait=14),
                         hi - 0x100: bytes(0x100)})
        row = _validate_g(core, G_VA, STARTS, FUNCS)
        self.assertEqual(row["stack"]["hi"] - row["stack"]["lo"], 256 << 20)


if __name__ == "__main__":
    unittest.main()
