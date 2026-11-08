"""Related regression cases grouped without dropping assertions."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.unwind import _thread_links, _trace, index_execution_context
from go127_pipeline.indexing.waits import index_wait_objects
from go127_pipeline.indexing.stack_maps import _stackmap, _arg_components, index_frame_storage
from go127_pipeline.profile import G, M, SUDOG, HCHAN
from go127_pipeline.core_flow.extended import _block_for
from go127_pipeline.indexing.unwind import _trace


# test_execution_extensions
class FakeCore:
    bits, endian, machine = 64, "<", 62

    def __init__(self, memory=None, threads=None):
        self.memory = memory or {}
        self.threads = threads or []

    def _find(self, address, length):
        for base, raw in self.memory.items():
            if base <= address and address + length <= base + len(raw):
                return base, raw
        return None

    def is_stored(self, address, length=1):
        return self._find(address, length) is not None

    def va(self, address, length):
        found = self._find(address, length)
        if found is None:
            raise ValueError("missing Core bytes")
        base, raw = found
        return bytes(raw[address - base: address - base + length])

    def loc(self, **kwargs):
        return dict(kwargs)


PROFILE = {"runtime_private_profile_id": "go1.27.3-linux-amd64-lp64",
           "runtime_private_layout_status": "eligible_tested_baseline"}


class ExecutionExtensionTests(unittest.TestCase):
    def test_r14_fs_m_and_curg_must_agree(self):
        g0, user, m = 0x10000, 0x20000, 0x30000
        g0_raw, user_raw, m_raw = bytearray(256), bytearray(256), bytearray(256)
        struct.pack_into("<Q", g0_raw, G["m"], m)
        struct.pack_into("<Q", user_raw, G["m"], m)
        struct.pack_into("<Q", m_raw, M["g0"], g0)
        struct.pack_into("<Q", m_raw, M["curg"], user)
        core = FakeCore({g0: g0_raw, user: user_raw, m: m_raw},
                        [{"tid": 12, "registers": {"r14": user,
                                                     "fs_base": m + M["fs_base_anchor"],
                                                     "rip": 0x400100,
                                                     "rsp": 0x600100}},
                         {"tid": 13, "registers": {"r14": user,
                                                     "fs_base": m + M["fs_base_anchor"] + 8}}])
        gs = {"goroutines": [{"g_va": user, "goid": 7}]}
        rows = _thread_links(core, gs)
        self.assertEqual(rows[0]["status"], "user_g_current")
        self.assertEqual(rows[0]["goid"], 7)
        self.assertEqual(rows[1]["status"], "unlinked")
        self.assertIn("FS base", rows[1]["reason"])

    def test_channel_wait_requires_sudog_and_hchan_queue_back_reference(self):
        g, sg, chan = 0x10000, 0x20000, 0x30000
        g_raw, sg_raw, ch_raw = bytearray(400), bytearray(112), bytearray(112)
        struct.pack_into("<Q", g_raw, G["waiting"], sg)
        struct.pack_into("<Q", sg_raw, SUDOG["g"], g)
        struct.pack_into("<Q", sg_raw, SUDOG["chan_vu"], chan)
        struct.pack_into("<Q", ch_raw, HCHAN["recvq_first"], sg)
        struct.pack_into("<Q", ch_raw, HCHAN["recvq_first"] + 8, sg)
        core = FakeCore({g: g_raw, sg: sg_raw, chan: ch_raw})
        gs = {"status": "validated_go127_allgs",
              "goroutines": [{"g_va": g, "goid": 5, "status": "waiting",
                              "scan_in_progress": False,
                              "wait_reason": "chan receive"}]}
        result = index_wait_objects(core, {}, PROFILE, gs)
        self.assertEqual(result["summary"]["confirmed_channel_waits"], 1)
        self.assertEqual(result["waits"][0]["sudogs"][0]["channel"]["queue_membership"], "recv")
        # A plausible hchan header without the queue edge is not enough.
        struct.pack_into("<Q", ch_raw, HCHAN["recvq_first"], 0)
        struct.pack_into("<Q", ch_raw, HCHAN["recvq_first"] + 8, 0)
        result = index_wait_objects(core, {}, PROFILE, gs)
        self.assertEqual(result["summary"]["confirmed_channel_waits"], 0)

    def test_missing_sudog_bytes_and_unsupported_profile_fail_closed(self):
        g, sg = 0x10000, 0x20000
        g_raw = bytearray(400)
        struct.pack_into("<Q", g_raw, G["waiting"], sg)
        core = FakeCore({g: g_raw})
        gs = {"status": "validated_go127_allgs",
              "goroutines": [{"g_va": g, "goid": 1, "status": "waiting",
                              "scan_in_progress": False,
                              "wait_reason": "chan send"}]}
        self.assertEqual(index_wait_objects(core, {}, PROFILE, gs)["waits"][0]["status"],
                         "evidence_missing")
        self.assertEqual(index_wait_objects(core, {}, {}, gs)["status"],
                         "layout_unsupported")
        self.assertEqual(index_execution_context(core, {}, {}, gs)["status"],
                         "layout_unsupported")
        self.assertEqual(index_frame_storage(core, {}, {}, {})["status"],
                         "layout_unsupported")

    def test_send_wait_requires_reachable_queue_edge_and_respects_cycles(self):
        g, other, wanted, chan = 0x10000, 0x20000, 0x21000, 0x30000
        g_raw, other_raw, wanted_raw, ch_raw = (bytearray(400), bytearray(112),
                                                 bytearray(112), bytearray(112))
        struct.pack_into("<Q", g_raw, G["waiting"], wanted)
        struct.pack_into("<Q", wanted_raw, SUDOG["g"], g)
        struct.pack_into("<Q", wanted_raw, SUDOG["chan_vu"], chan)
        struct.pack_into("<Q", other_raw, SUDOG["next"], wanted)
        struct.pack_into("<Q", ch_raw, HCHAN["sendq_first"], other)
        struct.pack_into("<Q", ch_raw, HCHAN["sendq_first"] + 8, wanted)
        core = FakeCore({g: g_raw, other: other_raw,
                         wanted: wanted_raw, chan: ch_raw})
        gs = {"status": "validated_go127_allgs", "goroutines": [
            {"g_va": g, "goid": 6, "status": "waiting",
             "scan_in_progress": False, "wait_reason": "chan send"}]}
        result = index_wait_objects(core, {}, PROFILE, gs)
        channel = result["waits"][0]["sudogs"][0]["channel"]
        self.assertEqual(channel["status"], "validated_wait_queue")
        self.assertEqual(channel["queue_membership"], "send")
        struct.pack_into("<Q", other_raw, SUDOG["next"], other)
        result = index_wait_objects(core, {}, PROFILE, gs)
        channel = result["waits"][0]["sudogs"][0]["channel"]
        self.assertEqual(channel["status"], "queue_link_unconfirmed")
        self.assertEqual(channel["queue_search"]["send"], "unknown_cycle")

    def test_stackmap_selected_bitmap_is_bounded(self):
        addr = 0x40000
        raw = struct.pack("<ii", 2, 8) + bytes([0b00000101, 0b00000010])
        core = FakeCore({addr: raw})
        bitmap, status = _stackmap(core, addr, 1)
        self.assertEqual(status, "available")
        self.assertEqual(bitmap["data"], b"\x02")
        self.assertIsNone(_stackmap(core, addr, 2)[0])
        self.assertEqual(_stackmap(FakeCore(), addr, 0)[1],
                         "stackmap header bytes missing")

    def test_pcsp_unwind_uses_stored_return_and_stops_at_missing_bytes(self):
        desc_a, desc_b, stack = 0x41000, 0x42000, 0x60000
        a, b = bytearray(44), bytearray(44)
        struct.pack_into("<I", a, 16, 1)  # pcsp table offset
        struct.pack_into("<I", b, 16, 1)
        b[41] = 1  # FuncFlagTopFrame
        raw_stack = bytearray(0x1000)
        struct.pack_into("<Q", raw_stack, 16, 0x4014)
        recovery = {"functions": [
            {"name": "app.current", "entry": 0x4000, "end": 0x4010,
             "descriptor_va": desc_a, "module_va": 0x50000},
            {"name": "app.caller", "entry": 0x4010, "end": 0x4020,
             "descriptor_va": desc_b, "module_va": 0x50000}],
            "modules": [{"address": 0x50000, "pc_header": {}}]}
        goroutine = {"goid": 1, "g_va": 0x70000,
                     "stack": {"lo": stack, "hi": stack + 0x1000}}

        class Probe:
            targets = []

            def pcvalue(self, *_args):
                self.targets.append(_args[-1])
                return 16

        core = FakeCore({desc_a: a, desc_b: b, stack: raw_stack})
        probe = Probe()
        result = _trace(core, probe, recovery, goroutine,
                        start_sp=stack, start_pc=0x4004,
                        start_basis="g.sched_sp_pc", max_frames=4)
        self.assertEqual([f["function"] for f in result["frames"]],
                         ["app.current", "app.caller"])
        self.assertEqual(result["status"], "top_frame_flag")
        self.assertEqual(probe.targets, [0x4004, 0x4014])
        self.assertEqual(result["frames"][1]["symbol_pc"], 0x4013)
        missing = FakeCore({desc_a: a, desc_b: b, stack: bytearray(8)})
        result = _trace(missing, Probe(), recovery, goroutine,
                        start_sp=stack, start_pc=0x4004,
                        start_basis="g.sched_sp_pc", max_frames=4)
        self.assertEqual(result["status"], "return_slot_bytes_missing")

    def test_arginfo_reads_only_live_spill_components(self):
        desc, gofunc, stack = 0x40000, 0x50000, 0x60000
        raw_desc = bytearray(100)
        struct.pack_into("<I", raw_desc, 28, 4)  # npcdata
        raw_desc[43] = 7                         # nfuncdata
        struct.pack_into("<I", raw_desc, 44 + 3 * 4, 0x300)  # PCDATA ArgLive
        struct.pack_into("<I", raw_desc, 44 + 4 * 4 + 5 * 4, 0x100)
        struct.pack_into("<I", raw_desc, 44 + 4 * 4 + 6 * 4, 0x200)
        core = FakeCore({desc: raw_desc,
                         gofunc + 0x100: bytes([0, 8, 8, 8, 0xff]),
                         gofunc + 0x200: bytes([0, 0b00000001]),
                         stack: struct.pack("<QQ", 0x70000, 29)})
        frame = {"function_descriptor_va": desc, "function_entry": 0x1000,
                 "pc": 0x1008, "argp": stack, "stack_lo": stack,
                 "stack_hi": stack + 0x1000}
        module = {"layout": {"gofunc": gofunc}, "pc_header": {}}

        class Probe:
            def pcvalue(self, *_args):
                return 1

        rows, state = _arg_components(core, Probe(), frame, module)
        self.assertEqual(state, "available")
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["liveness"], "live_spill_slot")
        self.assertEqual(rows[1]["liveness"], "not_live_spill_slot")
        self.assertEqual(rows[0]["value_hex"], struct.pack("<Q", 0x70000).hex())


# test_unwind_hardening
class UnwindFakeCore:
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
    return UnwindFakeCore({first: desc_a, second: desc_b, stack: stack_raw}), recovery, g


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
