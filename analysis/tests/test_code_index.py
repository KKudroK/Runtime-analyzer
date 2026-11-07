"""Go 1.27 direct CALL and JMP candidate indexing boundaries."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.code_index import (
    index_control_transfers, index_direct_calls, make_ghidra_bundle)


class FakeCore:
    def __init__(self, code: bytes):
        self.code = code

    def va(self, address: int, length: int) -> bytes:
        start = address - 0x1000
        return self.code[start:start + length]

    def is_stored(self, address: int, length: int) -> bool:
        start = address - 0x1000
        return 0 <= start and start + length <= len(self.code)

    def loc(self, *, va: int, length: int, raw: bytes, kind: str) -> dict:
        return {"va": va, "length": length, "raw_hex": raw.hex(), "kind": kind}


class ControlTransferTests(unittest.TestCase):
    def setUp(self):
        # CALL 0x1020; JMP 0x1020; JMP RAX; JMP [RAX]; local JMP 0x1015.
        # The local jump is ordinary control flow and must not be a tail call.
        self.code = (b"\xe8\x1b\x00\x00\x00"
                     b"\xe9\x16\x00\x00\x00"
                     b"\xff\xe0\xff\x20\xeb\x05"
                     + b"\x90" * (0x20 - 16)
                     + b"\xc3" + b"\x90" * 15)
        self.functions = [
            {"entry": 0x1000, "end": 0x1020, "name": "main.caller",
             "upper_bound_bytes": 0x20, "code_range_stored": True,
             "code_range_executable": True},
            {"entry": 0x1020, "end": 0x1030, "name": "main.target",
             "upper_bound_bytes": 0x10, "code_range_stored": True,
             "code_range_executable": True},
        ]

    def test_direct_call_and_jumps_remain_separate_evidence(self):
        rows, stats = index_control_transfers(
            FakeCore(self.code), self.functions, 0x40)
        self.assertEqual(stats["call_sites"], 1)
        self.assertEqual(stats["tail_jump_candidates"], 1)
        self.assertEqual(stats["indirect_jump_candidates"], 2)
        self.assertEqual([(row["site_pc"], row["kind"]) for row in rows], [
            (0x1000, "direct_call"), (0x1005, "tail_jump_candidate"),
            (0x100a, "indirect_jump_unresolved"),
            (0x100c, "indirect_jump_unresolved"),
        ])
        self.assertEqual(rows[1]["callee_entry"], 0x1020)
        self.assertIsNone(rows[2]["target_pc"])
        self.assertEqual(rows[1]["evidence"]["raw_hex"], "e916000000")

    def test_legacy_direct_call_api_filters_jump_candidates(self):
        rows, stats = index_direct_calls(
            FakeCore(self.code), self.functions, 0x40)
        self.assertEqual([row["kind"] for row in rows], ["direct_call"])
        self.assertEqual(stats["tail_jump_candidates"], 1)

    def test_unsorted_function_list_does_not_change_target_mapping(self):
        rows, _ = index_control_transfers(
            FakeCore(self.code), list(reversed(self.functions)), 0x40)
        self.assertEqual(rows[1]["target_name"], "main.target")

    def test_byte_budget_skips_unexamined_function(self):
        rows, stats = index_control_transfers(
            FakeCore(self.code), self.functions, 0x10)
        self.assertEqual(rows, [])
        self.assertEqual(stats["skipped_functions"], 1)
        self.assertEqual(stats["decoded_functions"], 1)

    def test_category_priority_preserves_app_under_budget(self):
        functions = [dict(row) for row in self.functions]
        functions[0]["category"] = "runtime"
        functions[1]["category"] = "application"
        rows, stats = index_control_transfers(
            FakeCore(self.code), functions, 0x10,
            prioritize_application=True)
        self.assertEqual(rows, [])
        self.assertEqual(stats["decoded_by_category"], {"application": 1})
        self.assertEqual(stats["skipped_by_category"], {"runtime": 1})
        self.assertEqual(stats["skip_reasons_by_category"],
                         {"runtime": {"byte_budget": 1}})
        self.assertIn("code_evidence", functions[1])
        self.assertNotIn("code_evidence", functions[0])

    def test_priority_does_not_reorder_returned_evidence(self):
        functions = [dict(row) for row in self.functions]
        functions[0]["category"] = "runtime"
        functions[1]["category"] = "application"
        # App function at 0x1020 CALLs runtime function at 0x1000.
        code = self.code[:0x20] + b"\xe8\xdb\xff\xff\xff" + self.code[0x25:]
        rows, _ = index_control_transfers(
            FakeCore(code), functions, 0x40,
            prioritize_application=True)
        self.assertEqual([row["site_pc"] for row in rows], sorted(
            row["site_pc"] for row in rows))
        self.assertEqual(rows[-1]["caller_entry"], 0x1020)
        self.assertEqual(rows[-1]["caller_category"], "application")
        self.assertEqual(rows[-1]["target_category"], "runtime")

    def test_ghidra_cap_prefers_category_over_main_prefix(self):
        functions = [dict(row) for row in self.functions]
        functions[0]["category"] = "runtime"
        functions[1]["category"] = "application"
        module = {"address": 0x3000, "text": 0x1000, "etext": 0x1030}
        with tempfile.TemporaryDirectory() as folder:
            result = make_ghidra_bundle(
                FakeCore(self.code), [module], functions, Path(folder),
                max_functions=1)
        selected = result["modules"][0]
        self.assertEqual(selected["function_count_selected"], 1)
        self.assertEqual(selected["functions"][0]["entry_va"], 0x1020)

    def test_ghidra_cap_keeps_name_fallback_without_category(self):
        functions = [dict(row) for row in self.functions]
        functions[0]["name"] = "runtime.first"
        functions[1]["name"] = "main.app"
        module = {"address": 0x3000, "text": 0x1000, "etext": 0x1030}
        with tempfile.TemporaryDirectory() as folder:
            result = make_ghidra_bundle(
                FakeCore(self.code), [module], functions, Path(folder),
                max_functions=1)
        self.assertEqual(result["modules"][0]["functions"][0]["entry_va"],
                         0x1020)


if __name__ == "__main__":
    unittest.main()
