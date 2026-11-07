"""Evidence graphs must not attach one image's build origin to another."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.core_flow.evidence import buildinfo_nodes, bound_module_edge


class BuildinfoEvidenceTests(unittest.TestCase):
    def test_two_builds_are_distinct_and_ambiguous_module_has_no_edge(self):
        context = SimpleNamespace(identity={}, interval_ns=(1, 2))
        recovery = {"build_info": [
            {"address": 0x1000, "version": "go1.27.3",
             "evidence": {"va": 0x1000},
             "settings": {"values": {"GOAMD64": "v1"}},
             "module_info": {"status": "ok", "main_module": {
                 "path": "example.org/app-one"}, "evidence": {"va": 0x1020}}},
            {"address": 0x2000, "version": "go1.27.3",
             "evidence": {"va": 0x2000},
             "settings": {"values": {"GOAMD64": "v3"}},
             "module_info": {"status": "ok", "main_module": {
                 "path": "example.org/app-two"}, "evidence": {"va": 0x2020}}},
        ]}
        rows, ids = buildinfo_nodes(context, recovery, {"settings": {}})
        self.assertEqual([row["id"] for row in rows], ["build:1000", "build:2000"])
        self.assertEqual(rows[1]["values"]["build_settings"]["GOAMD64"], "v3")
        bound = {"address": 0x3000, "build_info_binding": {
            "status": "resident_elf_bound", "buildinfo_va": 0x2000}}
        self.assertEqual(bound_module_edge(bound, ids)["from"], "build:2000")
        ambiguous = {"address": 0x4000, "build_info_binding": {
            "status": "ambiguous", "buildinfo_va": None}}
        self.assertIsNone(bound_module_edge(ambiguous, ids))


if __name__ == "__main__":
    unittest.main()
