"""The ArgInfo/GC/type-descriptor join must not promote stale stack words."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.analyst_tools.objects import (
    _pointer_method_receiver, decode_live_method_receivers)
from go127_pipeline.analyst_tools.ref_graph import (
    build_reference_graph, paths_to_roots)
from go127_pipeline.profile import TYPE_OFFSETS


class Core:
    bits, endian, machine = 64, "<", 62

    def is_stored(self, _va, _length):
        return True

    def va(self, va, length):
        if va == 0x5000 + TYPE_OFFSETS["element_type"] and length == 8:
            return struct.pack("<Q", 0x6000)
        return b"\0" * length


def fixture(*, live="live_spill_slot", ptr=0x9000, gc_ptr=None,
            module_va=0x3000):
    component = {"goid": 7, "frame_depth": 2,
                 "function": "example.com/agent/internal/job.(*Worker).Run",
                 "function_entry": 0x402000, "module_va": module_va,
                 "kind": "input_argument_component", "offset_from_fp": 0,
                 "aggregate_depth": 0, "size": 8, "slot_va": 0x7000,
                 "value_hex": struct.pack("<Q", ptr).hex(),
                 "status": "captured_component", "liveness": live,
                 "locations": [{"va": 0x7000, "file_offset": 0x100, "length": 8}]}
    slot = {"goid": 7, "frame_depth": 2, "kind": "argument_pointer_slot",
            "slot_va": 0x7000, "pointer_va": ptr if gc_ptr is None else gc_ptr,
            "status": "pointer_bytes_observed",
            "locations": [{"va": 0x7000, "file_offset": 0x100, "length": 8}]}
    frame_storage = {"status": "bounded_complete",
                     "argument_components": [component], "pointer_slots": [slot]}
    recovery = {"modules": [{"address": 0x3000, "layout": {"all_type_data_range":
                                                (0x5000, 0x8000)}}]}
    types = {"modules": [{"module_va": 0x3000,
                          "descriptors": [{"kind": "ptr", "descriptor_va": 0x5000,
                                           "name": "*example.com/agent/internal/job.Worker",
                                           "evidence": [{"va": 0x5000}]}]}]}
    return component, frame_storage, recovery, types


class ReceiverTests(unittest.TestCase):
    def test_method_name_parsing_handles_module_path_and_rejects_wrapper(self):
        self.assertEqual(_pointer_method_receiver(
            "example.com/a/b.(*Worker).Run"), "*example.com/a/b.Worker")
        self.assertIsNone(_pointer_method_receiver("main.main"))
        self.assertIsNone(_pointer_method_receiver("os.(*File).Read-fm"))
        self.assertIsNone(_pointer_method_receiver("os/exec.(*Cmd).Start.func2"))

    def _decode(self, frame, recovery, types):
        fake_obj = {"status": "decoded_bytes", "type": "example.com/agent/internal/job.Worker",
                    "object_va": 0x9000, "type_va": 0x6000, "fields": [],
                    "locations": [{"va": 0x9000}]}
        with patch("go127_pipeline.analyst_tools.objects.private_layout_eligible",
                   return_value=True), patch(
                "go127_pipeline.analyst_tools.objects._type",
                return_value={"kind": "struct",
                              "name": "example.com/agent/internal/job.Worker"}), patch(
                "go127_pipeline.analyst_tools.objects.decode_struct",
                return_value=fake_obj) as decoder:
            result = decode_live_method_receivers(Core(), recovery, {}, types, frame)
        return result, decoder

    def test_live_receiver_is_typed_and_added_to_root_graph(self):
        _, frame, recovery, types = fixture()
        result, decoder = self._decode(frame, recovery, types)
        self.assertEqual(result["counts"]["typed_receiver_candidates"], 1)
        self.assertEqual(decoder.call_args.args[3], 0x9000)
        row = result["receivers"][0]
        self.assertEqual(row["evidence_axes"]["allocation"], "not_assessed")
        graph = build_reference_graph([], method_receivers=result["receivers"])
        target = "object:9000:6000"
        self.assertEqual(paths_to_roots(graph, target)["paths"][0]["nodes"],
                         ["method_receiver_root:7:2:7000", target])

    def test_stale_or_uncorroborated_spill_rejected(self):
        for kwargs, reason in (({"live": "not_live_spill_slot"}, "ArgLiveInfo"),
                               ({"gc_ptr": 0xA000}, "GC argument"),
                               ({"ptr": 0}, "nil receiver"),
                               ({"module_va": 0x4000}, "module layout")):
            with self.subTest(kwargs=kwargs):
                _, frame, recovery, types = fixture(**kwargs)
                result, decoder = self._decode(frame, recovery, types)
                self.assertEqual(result["receivers"], [])
                self.assertIn(reason, result["unresolved"][0]["reason"])
                decoder.assert_not_called()

    def test_profile_and_type_mismatch_do_not_guess(self):
        _, frame, recovery, types = fixture()
        with patch("go127_pipeline.analyst_tools.objects.private_layout_eligible",
                   return_value=False):
            out = decode_live_method_receivers(Core(), recovery, {}, types, frame)
        self.assertEqual(out["status"], "layout_unsupported")
        types["modules"][0]["descriptors"][0]["name"] = "*other.Worker"
        out, decoder = self._decode(frame, recovery, types)
        self.assertEqual(out["receivers"], [])
        self.assertIn("descriptor absent", out["unresolved"][0]["reason"])
        decoder.assert_not_called()


if __name__ == "__main__":
    unittest.main()
