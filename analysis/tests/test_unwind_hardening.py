"""Go frame semantics across live RIP, saved PC, syscall, and injected trap."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.core_flow.extended import _block_for
from go127_pipeline.indexing.unwind import _trace


class FakeCore:
    def __init__(self, chunks):
        self.chunks = chunks

    def va(self, address, length):
        for base, raw in self.chunks.items():
            if base <= address and address + length <= base + len(raw):
                return bytes(raw[address - base:address - base + length])
        raise ValueError("missing Core bytes")

    def is_stored(self, address, length):
        try:
            self.va(address, length)
            return True
        except ValueError:
            return False

    def loc(self, **kwargs):
        return dict(kwargs)


class Probe:
    def pcvalue(self, *_args):
        return 16


def fixture(*, func_id=0, flag=0, initial_pc=0x4004):
    first, second, stack = 0x5000, 0x5100, 0x6000
    desc_a, desc_b = bytearray(44), bytearray(44)
    struct.pack_into("<I", desc_a, 16, 1)
    struct.pack_into("<I", desc_b, 16, 1)
    desc_a[40], desc_a[41], desc_b[41] = func_id, flag, 1
    stack_raw = bytearray(0x100)
    struct.pack_into("<Q", stack_raw, 16, 0x4014)
    recovery = {"functions": [
        {"name": "pkg.current", "entry": 0x4000, "end": 0x4010,
         "descriptor_va": first, "module_va": 0x7000},
        {"name": "pkg.caller", "entry": 0x4010, "end": 0x4020,
         "descriptor_va": second, "module_va": 0x7000}],
        "modules": [{"address": 0x7000, "pc_header": {}}]}
    g = {"goid": 7, "g_va": 0x8000,
         "stack": {"lo": stack, "hi": stack + 0x100}}
    return FakeCore({first: desc_a, second: desc_b, stack: stack_raw}), recovery, g


class UnwindHardeningTests(unittest.TestCase):
    def test_saved_continuation_and_live_rip_use_different_source_pcs(self):
        core, rec, g = fixture()
        saved = _trace(core, Probe(), rec, g, start_sp=0x6000,
                       start_pc=0x4004, start_basis="g.sched_sp_pc", max_frames=4)
        live = _trace(core, Probe(), rec, g, start_sp=0x6000,
                      start_pc=0x4004, start_basis="NT_PRSTATUS_RSP_RIP", max_frames=4)
        self.assertEqual(saved["frames"][0]["symbol_pc"], 0x4003)
        self.assertEqual(live["frames"][0]["symbol_pc"], 0x4004)
        # pcsp must always see the unadjusted PC.
        self.assertEqual(saved["frames"][0]["pc"], 0x4004)
        self.assertEqual(saved["coverage"], "complete_to_top")

    def test_injected_trap_caller_is_not_shifted_back_one_byte(self):
        core, rec, g = fixture(func_id=20)  # abi.FuncID_sigpanic
        row = _trace(core, Probe(), rec, g, start_sp=0x6000,
                     start_pc=0x4004, start_basis="g.sched_sp_pc", max_frames=4)
        self.assertEqual(row["frames"][1]["pc_semantics"],
                         "injected_trap_instruction")
        self.assertEqual(row["frames"][1]["symbol_pc"], 0x4014)

    def test_initial_syscall_spwrite_is_allowed_but_saved_spwrite_stops(self):
        core, rec, g = fixture(flag=2)
        syscall = _trace(core, Probe(), rec, g, start_sp=0x6000,
                         start_pc=0x4004,
                         start_basis="g.syscallsp_syscallpc", max_frames=4)
        self.assertEqual(syscall["status"], "top_frame_flag")
        saved = _trace(core, Probe(), rec, g, start_sp=0x6000,
                       start_pc=0x4004, start_basis="g.sched_sp_pc", max_frames=4)
        self.assertEqual(saved["status"], "arbitrary_sp_write_function")
        self.assertEqual(saved["frames"], [])

    def test_nil_initial_pc_requires_stored_validated_caller(self):
        core, rec, g = fixture()
        # Runtime nil-PC fallback reads a return address at the initial SP.
        struct.pack_into("<Q", core.chunks[0x6000], 0, 0x4004)
        struct.pack_into("<Q", core.chunks[0x6000], 24, 0x4014)
        row = _trace(core, Probe(), rec, g, start_sp=0x6000,
                     start_pc=0, start_basis="g.sched_sp_pc", max_frames=4)
        self.assertTrue(row["nil_initial_pc_recovered"])
        self.assertEqual(row["frames"][0]["sp"], 0x6008)
        core.chunks[0x6000][0:8] = b"\x00" * 8
        invalid = _trace(core, Probe(), rec, g, start_sp=0x6000,
                         start_pc=0, start_basis="g.sched_sp_pc", max_frames=4)
        self.assertEqual(invalid["status"], "nil_pc_return_unvalidated")
        self.assertFalse(invalid["frames"])

    def test_cfg_block_locates_pc_within_call_instruction(self):
        cfg = {0x4000: {"status": "partial", "blocks": [
            {"start_pc": 0x4000, "end_pc": 0x4010,
             "instruction_pcs": [0x4000, 0x4005, 0x400b]}]}}
        location = _block_for(0x4009, 0x4000, cfg)
        self.assertEqual(location["instruction_pc"], 0x4005)
        self.assertEqual(location["pc_offset_in_instruction"], 4)
        self.assertEqual(location["cfg_function_status"], "partial")


if __name__ == "__main__":
    unittest.main()
