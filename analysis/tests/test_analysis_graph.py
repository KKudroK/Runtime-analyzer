"""A resource may join a goroutine only through captured pointer evidence."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from go127_pipeline.analyst_tools.analysis_graph import join_analysis_graph  # noqa: E402


class AnalysisGraphTests(unittest.TestCase):
    def test_frame_pointer_to_object_to_resource(self):
        root_id = "frame_root:pcsp:7:0:2000"
        graph = {"status": "bounded_complete", "nodes": [
            {"id": root_id, "kind": "frame_root"},
            {"id": "object:3000:4000", "kind": "typed_object"}],
                 "edges": [{"from": root_id, "to": "object:3000:4000",
                            "relation": "frame_pointer_slot"}]}
        artifacts = {"status": "bounded_complete", "artifacts": [
            {"id": "resource_reference:netfd:3000", "kind": "netfd_reference"}],
                     "edges": [{"from": "object:3000:4000",
                                "to": "resource_reference:netfd:3000",
                                "relation": "typed_object_contains_resource_reference"}]}
        goroutines = {"goroutines": [{"goid": 7, "g_va": 0x1000,
                                      "status": "waiting", "locations": {}}]}
        slot = {"status": "validated_pointer_slot", "goid": 7,
                "frame_id": "pcsp:7:0", "slot_va": 0x2000, "locations": []}
        result = join_analysis_graph(graph, artifacts, goroutines, [slot])
        self.assertEqual(result["status"], "bounded_complete")
        self.assertTrue(any(e["from"] == "goroutine:7" and e["to"] == root_id
                            for e in result["edges"]))
        self.assertTrue(any(e["to"] == "resource_reference:netfd:3000"
                            for e in result["edges"]))

    def test_unvalidated_slot_cannot_create_goroutine_link(self):
        result = join_analysis_graph(
            {"status": "bounded_complete", "nodes": [], "edges": []},
            {"status": "bounded_complete", "artifacts": [], "edges": []},
            {"goroutines": [{"goid": 7}]},
            [{"status": "unvalidated", "goid": 7,
              "frame_id": "pcsp:7:0", "slot_va": 0x2000}])
        self.assertEqual(result["nodes"], [])


if __name__ == "__main__":
    unittest.main()
