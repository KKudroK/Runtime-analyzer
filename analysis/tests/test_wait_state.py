"""Select, pending send, channel timer and sleep timer evidence rules."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.waits import index_wait_objects
from go127_pipeline.profile import G, HCHAN, SUDOG, TIMER


PROFILE = {"runtime_private_profile_id": "go1.27.3-linux-amd64-lp64",
           "runtime_private_layout_status": "eligible_tested_baseline"}
RECOVERY = {"functions": [{"entry": 0x4000, "name": "runtime.goroutineReady"},
                          {"entry": 0x4010, "name": "time.sendTime"}],
            "modules": [{"layout": {"all_type_data_range": [0x5000, 0x6000]}}]}


class FakeCore:
    bits, endian, machine = 64, "<", 62

    def __init__(self, memory):
        self.memory = memory

    def _find(self, va, length):
        for base, raw in self.memory.items():
            if base <= va and va + length <= base + len(raw):
                return raw, va - base
        return None

    def is_stored(self, va, length=1):
        return self._find(va, length) is not None

    def va(self, va, length):
        found = self._find(va, length)
        if found is None:
            raise ValueError("bytes missing")
        raw, offset = found
        return bytes(raw[offset:offset + length])

    def loc(self, **values):
        return values


def goroutine(g_va, reason):
    return {"status": "validated_go127_allgs", "goroutines": [{
        "status": "waiting", "g_va": g_va, "goid": 9,
        "wait_reason": reason, "scan_in_progress": False}]}


def timer_bytes(*, when, arg_data, callback, is_chan=False):
    raw = bytearray(TIMER["header_bytes"])
    raw[TIMER["state"]] = raw[TIMER["astate"]] = 1
    raw[TIMER["is_chan"]] = int(is_chan)
    struct.pack_into("<q", raw, TIMER["when"], when)
    struct.pack_into("<Q", raw, TIMER["funcval"], callback)
    struct.pack_into("<Q", raw, TIMER["arg_type"], 0x5010)
    struct.pack_into("<Q", raw, TIMER["arg_data"], arg_data)
    struct.pack_into("<Q", raw, TIMER["ts"], 0x80000)
    return raw


def channel_bytes(*, send=0, recv=0, timer=0, qcount=0, capacity=0,
                  buf=0, elem_size=0, elem_type=0):
    raw = bytearray(HCHAN["header_bytes"])
    struct.pack_into("<QQQ", raw, HCHAN["qcount"], qcount, capacity, buf)
    struct.pack_into("<H", raw, HCHAN["elem_size"], elem_size)
    struct.pack_into("<Q", raw, HCHAN["timer"], timer)
    struct.pack_into("<Q", raw, HCHAN["elem_type"], elem_type)
    struct.pack_into("<Q", raw, HCHAN["recvq_first"], recv)
    struct.pack_into("<Q", raw, HCHAN["recvq_first"] + 8, recv)
    struct.pack_into("<Q", raw, HCHAN["sendq_first"], send)
    struct.pack_into("<Q", raw, HCHAN["sendq_first"] + 8, send)
    return raw


def sudog_bytes(*, g, channel, select=False, waitlink=0, elem=0):
    raw = bytearray(SUDOG["header_bytes"])
    struct.pack_into("<Q", raw, SUDOG["g"], g)
    struct.pack_into("<Q", raw, SUDOG["chan_vu"], channel)
    struct.pack_into("<Q", raw, SUDOG["waitlink"], waitlink)
    struct.pack_into("<Q", raw, SUDOG["elem_vu"], elem)
    raw[SUDOG["is_select"]] = int(select)
    return raw


class WaitStateTests(unittest.TestCase):
    def test_unseen_private_layout_and_missing_wait_bytes_fail_closed(self):
        g, sg, ch = 0x10000, 0x20000, 0x30000
        grow = bytearray(400)
        struct.pack_into("<Q", grow, G["waiting"], sg)
        memory = {g: grow, sg: sudog_bytes(g=g, channel=ch),
                  ch: channel_bytes(send=sg)}
        unknown = dict(PROFILE, runtime_private_profile_id="go1.27.4-unseen")
        rejected = index_wait_objects(FakeCore(memory), RECOVERY, unknown,
                                      goroutine(g, "chan send"))
        self.assertEqual(rejected["status"], "layout_unsupported")
        self.assertEqual(rejected["waits"], [])

        # Missing hchan bytes leave the g→sudog link visible, but there is
        # no confirmed wait relation until the channel queue is readable.
        del memory[ch]
        missing = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                     goroutine(g, "chan send"))["waits"][0]
        self.assertEqual(missing["status"], "queue_link_unconfirmed")
        self.assertEqual(missing["sudogs"][0]["channel"]["status"],
                         "evidence_missing")

    def test_sleep_deadline_requires_timer_and_g_cross_checks(self):
        g, t, callback = 0x10000, 0x20000, 0x30000
        grow = bytearray(400)
        struct.pack_into("<Q", grow, G["timer"], t)
        struct.pack_into("<q", grow, G["sleep_when"], 123456)
        memory = {g: grow, t: timer_bytes(when=123456, arg_data=g,
                                          callback=callback),
                  callback: struct.pack("<Q", 0x4000)}
        result = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                    goroutine(g, "sleep"))
        row = result["waits"][0]
        self.assertEqual(row["status"], "validated_sleep_timer_state")
        self.assertEqual(row["timer"]["function"], "runtime.goroutineReady")
        self.assertEqual(row["timer"]["when_runtime_monotonic_ns"], 123456)
        self.assertEqual(result["summary"]["validated_sleep_timers"], 1)
        struct.pack_into("<q", grow, G["sleep_when"], 123457)
        row = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                 goroutine(g, "sleep"))["waits"][0]
        self.assertEqual(row["status"], "timer_state_unconfirmed")
        self.assertIn("does not match", row["timer"]["checks_failed"][-1])
        struct.pack_into("<q", grow, G["sleep_when"], 123456)
        struct.pack_into("<Q", memory[t], TIMER["arg_data"], g + 8)
        row = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                 goroutine(g, "sleep"))["waits"][0]
        self.assertEqual(row["status"], "timer_state_unconfirmed")
        self.assertTrue(any("does not point back" in reason
                            for reason in row["timer"]["checks_failed"]))

    def test_select_wait_set_channel_timer_and_pending_send_bytes(self):
        g, sg_recv, sg_send = 0x10000, 0x20000, 0x20100
        ch_recv, ch_send = 0x30000, 0x30100
        t, callback, value, ring = 0x40000, 0x50000, 0x60000, 0x70000
        grow = bytearray(400)
        struct.pack_into("<Q", grow, G["waiting"], sg_recv)
        struct.pack_into("<I", grow, G["select_done"], 0)
        memory = {
            g: grow,
            sg_recv: sudog_bytes(g=g, channel=ch_recv, select=True,
                                 waitlink=sg_send),
            sg_send: sudog_bytes(g=g, channel=ch_send, select=True,
                                 elem=value),
            ch_recv: channel_bytes(recv=sg_recv, timer=t),
            ch_send: channel_bytes(send=sg_send, qcount=2, capacity=4,
                                   buf=ring, elem_size=4),
            t: timer_bytes(when=987654, arg_data=ch_recv,
                           callback=callback, is_chan=True),
            callback: struct.pack("<Q", 0x4010),
            value: b"PEND", ring: b"AAAABBBBCCCCDDDD",
        }
        result = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                    goroutine(g, "select"))
        row = result["waits"][0]
        self.assertEqual(row["status"], "validated_select_wait_set")
        self.assertEqual(len(row["sudogs"]), 2)
        self.assertEqual([case["direction"] for case in row["select_cases"]],
                         ["recv", "send"])
        self.assertEqual(result["summary"]["confirmed_select_wait_sets"], 1)
        self.assertEqual(result["summary"]["validated_channel_timers"], 1)
        self.assertEqual(row["sudogs"][0]["channel"]["timer"]["status"],
                         "validated_channel_timer_state")
        self.assertEqual(row["sudogs"][1]["pending_element"]["value_hex"],
                         b"PEND".hex())
        self.assertEqual([x["value_hex"] for x in
                          row["sudogs"][1]["channel"]["buffered_elements_sample"]],
                         [b"AAAA".hex(), b"BBBB".hex()])

        # After a different select case wins, queue membership can briefly
        # remain.  It must not be emitted as an active wait edge.
        struct.pack_into("<I", grow, G["select_done"], 1)
        row = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                 goroutine(g, "select"))["waits"][0]
        self.assertEqual(row["status"], "select_wake_transition")
        self.assertNotIn("select_cases", row)
        self.assertTrue(all(s["channel"]["status"] != "validated_wait_queue"
                            for s in row["sudogs"]))
        self.assertEqual(row["sudogs"][1]["pending_element"]["status"],
                         "candidate_bytes_unconfirmed_wait_state")
        struct.pack_into("<I", grow, G["select_done"], 0)
        memory[sg_send][SUDOG["is_select"]] = 0
        row = index_wait_objects(FakeCore(memory), RECOVERY, PROFILE,
                                 goroutine(g, "select"))["waits"][0]
        self.assertEqual(row["status"], "select_sudog_flag_mismatch")
        self.assertTrue(all(s["channel"]["status"] != "validated_wait_queue"
                            for s in row["sudogs"]))

    def test_direct_channel_reason_must_match_queue_direction(self):
        g, sg, ch = 0x10000, 0x20000, 0x30000
        grow = bytearray(400)
        struct.pack_into("<Q", grow, G["waiting"], sg)
        core = FakeCore({g: grow, sg: sudog_bytes(g=g, channel=ch),
                         ch: channel_bytes(recv=sg)})
        row = index_wait_objects(core, RECOVERY, PROFILE,
                                 goroutine(g, "chan send"))["waits"][0]
        self.assertEqual(row["status"], "queue_direction_mismatch")
        self.assertEqual(row["sudogs"][0]["channel"]["status"],
                         "queue_link_unconfirmed_wait_state")

    def test_pending_send_uses_descriptor_only_when_size_matches(self):
        g, sg, ch, value = 0x10000, 0x20000, 0x30000, 0x40000
        grow = bytearray(400)
        struct.pack_into("<Q", grow, G["waiting"], sg)
        channel = channel_bytes(send=sg, elem_size=4, elem_type=0x5010)
        core = FakeCore({g: grow, sg: sudog_bytes(g=g, channel=ch, elem=value),
                         ch: channel, value: b"DATA"})
        with patch("go127_pipeline.indexing.waits._type",
                   return_value={"name": "[4]uint8", "value_size": 4}), patch(
                   "go127_pipeline.indexing.waits._read_value",
                   return_value={"status": "decoded", "hex_preview": "44415441"}):
            row = index_wait_objects(core, RECOVERY, PROFILE,
                                     goroutine(g, "chan send"))["waits"][0]
        self.assertEqual(row["sudogs"][0]["pending_element"]["element_type"],
                         "[4]uint8")
        self.assertEqual(row["sudogs"][0]["pending_element"]["typed_value"]
                         ["hex_preview"], "44415441")


if __name__ == "__main__":
    unittest.main()
