"""Go 1.27 direct CALL and JMP candidate indexing boundaries."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.code_index import index_control_transfers, index_direct_calls


class FakeCore:
    def __init__(self, code: bytes):
        self.code = code

    def va(self, address: int, length: int) -> bytes:
        start = address - 0x1000
        return self.code[start:start + length]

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


if __name__ == "__main__":
    unittest.main()
