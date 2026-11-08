"""A manual type hypothesis may start at a *validated* GC frame slot."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.core_flow.pipeline import _decode_manual_pointer, _select_manual_root
from go127_pipeline.analyst_tools.objects import ObjectDecodeError
from go127_pipeline.analyst_tools.ref_graph import build_reference_graph
from go127_pipeline.analyst_tools.analysis_graph import join_analysis_graph


class _Core:
    def is_stored(self, address, length=1):
        return 0x2000 <= address and address + length <= 0x2100


def _slot():
    return {"status": "pointer_bytes_observed", "goid": 7,
            "frame_depth": 2, "function": "pkg.handle",
            "slot_va": 0x1010, "pointer_va": 0x2000,
            "locations": [{"va": 0x1010, "file_offset": 0x500,
                           "length": 8, "kind": "Go127_frame_pointer_slot"}]}


class ManualFrameRootTests(unittest.TestCase):
    def test_frame_root_keeps_frame_provenance_through_both_graphs(self):
        original = _slot()
        selected = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="frame",
            global_roots=None,
            frame_storage={"status": "bounded_complete", "pointer_slots": [original]})
        self.assertEqual(selected["source"], "gc_frame_pointer_slot")
        self.assertEqual(selected["frame_id"], "pcsp:7:2")
        self.assertEqual(selected["pointer_status"], "stored_target")
        partial = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="frame", global_roots=None,
            frame_storage={"status": "partial", "pointer_slots": [original]})
        self.assertEqual(partial["frame_id"], "pcsp:7:2")

        obj = {"status": "decoded_bytes", "object_va": 0x2000,
               "type_va": 0x3000, "type": "pkg.State", "fields": []}
        report = {"root": selected, "root_source": selected["source"],
                  "objects": [obj], "type_hypothesis_origin":
                  "analyst_cli_argument_not_automatic_inference"}
        frame_slots = [{**original, "status": "validated_pointer_slot",
                        "frame_id": selected["frame_id"]}]
        graph = build_reference_graph(report, frame_slots=frame_slots)
        root_id = "frame_root:pcsp:7:2:1010"
        self.assertFalse(any(n["kind"] == "global_root" for n in graph["nodes"]))
        self.assertTrue(next(n for n in graph["nodes"]
                             if n["id"] == root_id)["analyst_selected"])
        self.assertTrue(any(e["from"] == root_id and
                            e["to"] == "object:2000:3000" and
                            e["relation"] == "frame_pointer_slot"
                            for e in graph["edges"]))
        linked = join_analysis_graph(
            graph, {"status": "bounded_complete", "artifacts": [], "edges": []},
            {"goroutines": [{"goid": 7, "g_va": 0x7000,
                             "status": "waiting", "locations": {}}]}, frame_slots)
        self.assertTrue(any(e["from"] == "goroutine:7" and e["to"] == root_id
                            for e in linked["edges"]))

    def test_unmapped_or_unreadable_frame_words_fail_closed(self):
        core = _Core()
        valid = {"status": "bounded_complete", "pointer_slots": [_slot()]}
        for bad_slot in (0x1018, 0x2000):
            with self.subTest(slot=bad_slot), self.assertRaisesRegex(
                    ValueError, "not a unique captured GC frame pointer slot"):
                _select_manual_root(core, root_slot=bad_slot,
                                    root_source="frame", global_roots=None,
                                    frame_storage=valid)
        stale = {"status": "bounded_complete", "pointer_slots": [
            {**_slot(), "status": "slot_bytes_missing"}]}
        with self.assertRaises(ValueError):
            _select_manual_root(core, root_slot=0x1010,
                                root_source="frame", global_roots=None,
                                frame_storage=stale)
        with self.assertRaisesRegex(ValueError, "map unavailable"):
            _select_manual_root(core, root_slot=0x1010,
                                root_source="frame", global_roots=None,
                                frame_storage={"status": "layout_unsupported",
                                               "pointer_slots": [_slot()]})

    def test_nil_frame_root_and_original_global_root(self):
        nil = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="frame", global_roots=None,
            frame_storage={"status": "bounded_complete", "pointer_slots": [
                {**_slot(), "status": "nil_pointer", "pointer_va": 0}]})
        self.assertEqual(nil["pointer_status"], "nil")
        global_root = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="global",
            global_roots={"slots": [{"slot_va": 0x1010, "pointer_value": 0x2000,
                                     "pointer_status": "stored_target"}]},
            frame_storage={})
        self.assertEqual(global_root["source"], "gc_global_pointer_slot")

    def test_rejected_type_hypothesis_never_claims_decoded_bytes(self):
        with patch("go127_pipeline.core_flow.pipeline.decode_struct",
                   side_effect=ObjectDecodeError("target struct bytes missing")):
            obj, status = _decode_manual_pointer(_Core(), {}, 0x3000, 0x2000, 2)
        self.assertEqual(status, "typed_object_unresolved")
        self.assertEqual(obj["status"], "unresolved")
        self.assertIn("target struct bytes missing", obj["reason"])


if __name__ == "__main__":
    unittest.main()
