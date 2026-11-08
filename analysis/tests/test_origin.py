"""Executable origin classification must keep Core and kernel claims apart."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from go127_pipeline.indexing.exec_regions import index_executable_origins  # noqa: E402


class FakeCore:
    loads = [
        {"va": 0x1000, "memsz": 0x1000, "filesz": 0x800, "flags": 5},
        {"va": 0x3000, "memsz": 0x1000, "filesz": 0x1000, "flags": 7},
    ]
    mappings = [
        {"start": 0x1000, "end": 0x2000, "path": "/app/main",
         "evidence": {"kind": "NT_FILE_path"}},
        {"start": 0x3000, "end": 0x4000, "path": "/memfd:stage (deleted)",
         "evidence": {"kind": "NT_FILE_path"}},
    ]
    auxv = []

    def loc(self, *, va: int, length: int, kind: str) -> dict:
        return {"va": va, "length": length, "kind": kind}


class OriginTests(unittest.TestCase):
    def test_gap_memfd_wx_and_missing_bytes_are_distinct(self):
        recovery = {"modules": [{"text": 0x1000, "etext": 0x1500,
                                 "minpc": 0x1000, "maxpc": 0x1400}]}
        result = index_executable_origins(FakeCore(), recovery)
        rows = result["rows"]
        self.assertEqual(result["status"], "complete")
        self.assertEqual(rows[0]["classification"], "go_indexed_text")
        self.assertEqual(rows[1]["classification"], "go_text_envelope_outside_ftab")
        self.assertEqual(rows[2]["classification"],
                         "nt_file_mapped_executable_outside_go_text")
        self.assertLess(rows[2]["stored_fraction"], 1)
        self.assertTrue(rows[3]["memfd_path_candidate"])
        self.assertTrue(rows[3]["writable_executable"])
        self.assertEqual(result["kernel_correlation"]["status"],
                         "input_not_provided")

    def test_cap_is_visible(self):
        result = index_executable_origins(FakeCore(), {"modules": []}, max_regions=1)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["stop_reason"], "region_limit_reached")


if __name__ == "__main__":
    unittest.main()
