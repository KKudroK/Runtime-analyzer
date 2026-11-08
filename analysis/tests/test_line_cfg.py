"""Source metadata and CFG boundaries, including missing/ambiguous bytes."""
from __future__ import annotations

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.cfg import index_cfg
from go127_pipeline.indexing.line_table import index_line_table, lookup_pc


class FakeCore:
    def __init__(self, chunks: dict[int, bytes]):
        self.chunks = chunks

    def _chunk(self, address: int, length: int) -> bytes:
        for base, data in self.chunks.items():
            if base <= address and address + length <= base + len(data):
                return data[address - base:address - base + length]
        raise ValueError(f"missing Core bytes 0x{address:x}+{length}")

    def va(self, address: int, length: int) -> bytes:
        return self._chunk(address, length)

    def is_stored(self, address: int, length: int) -> bool:
        try:
            self._chunk(address, length)
            return True
        except ValueError:
            return False

    def read_cstring(self, address: int, limit: int) -> bytes:
        for base, data in self.chunks.items():
            if base <= address < base + len(data):
                raw = data[address - base:address - base + min(len(data), limit)]
                return raw.split(b"\x00", 1)[0]
        raise ValueError("missing string")

    def loc(self, *, va, length, raw=None, kind):
        return {"va": va, "length": length, "kind": kind,
                "raw_hex": (raw if raw is not None else self.va(va, length)).hex()}


def make_line_fixture(*, omit_inline_record=False):
    desc = bytearray(128)
    struct.pack_into("<IIII", desc, 20, 0x20, 0x30, 3, 0)
    desc[43] = 4
    struct.pack_into("<I", desc, 52, 0x40)  # pcdata[InlTreeIndex]
    struct.pack_into("<I", desc, 68, 0)     # funcdata[InlTree] from gofunc
    pctab = bytearray(0x100)
    pctab[0x20:0x23] = b"\x02\x10\x00"            # file index 0
    pctab[0x30:0x35] = b"\x16\x08\x02\x08\x00"  # line 10, then 11
    pctab[0x40:0x45] = b"\x02\x08\x01\x08\x00"  # inline 0, then -1
    chunks = {0x4000: bytes(desc), 0x7300: bytes(pctab),
              0x7000: b"main.small\x00", 0x7100: struct.pack("<I", 0),
              0x7200: b"app.go\x00"}
    if not omit_inline_record:
        chunks[0x8000] = struct.pack("<B3xiii", 0, 0, 0x0c, 5)
    function = {"entry": 0x1000, "end": 0x1010,
                "name": "main.outer", "descriptor_va": 0x4000,
                "module_va": 0x3000, "category": "application"}
    header = {"pctab_base": 0x7300, "pcln_base": 0x7400,
              "funcname_base": 0x7000, "cu_base": 0x7100,
              "file_base": 0x7200, "nfiles": 1, "quantum": 1}
    module = {"address": 0x3000, "pc_header": header,
              "layout": {"gofunc": 0x8000}}
    return FakeCore(chunks), {"functions": [function], "modules": [module]}


class SourceLineTests(unittest.TestCase):
    def test_instruction_pc_expands_inline_and_physical_frames(self):
        core, recovery = make_line_fixture()
        result = lookup_pc(core, recovery, 0x1004)
        self.assertEqual(result["status"], "mapped")
        self.assertEqual([(f["name"], f["line"], f["kind"]) for f in result["frames"]],
                         [("main.small", 10, "inlined"),
                          ("main.outer", 11, "physical")])
        self.assertEqual(result["frames"][0]["tree_evidence"]["va"], 0x8000)

    def test_return_pc_is_adjusted_only_when_requested(self):
        core, recovery = make_line_fixture()
        result = lookup_pc(core, recovery, 0x1010, return_pc=True)
        self.assertEqual(result["lookup_pc"], 0x100f)
        self.assertEqual(result["frames"][0]["line"], 11)
        self.assertEqual(lookup_pc(core, recovery, 0x1010)["status"],
                         "outside_go_function")

    def test_missing_inline_tree_does_not_create_a_fake_frame(self):
        core, recovery = make_line_fixture(omit_inline_record=True)
        result = lookup_pc(core, recovery, 0x1004)
        self.assertEqual(result["status"], "source_unavailable")
        self.assertEqual(result["frames"], [])
        self.assertIn("missing", result["reason"])

    def test_missing_inline_index_retains_position_without_false_frame(self):
        core, recovery = make_line_fixture()
        # pcfile/pcln stay present, but the inline pcdata offset falls beyond
        # pctab.  A source line alone cannot identify an inlined callee.
        descriptor = bytearray(core.chunks[0x4000])
        struct.pack_into("<I", descriptor, 52, 0x110)
        core.chunks[0x4000] = bytes(descriptor)
        result = lookup_pc(core, recovery, 0x1004)
        self.assertEqual(result["status"], "source_partial")
        self.assertEqual(result["source_position"],
                         {"file": "app.go", "line": 10})
        self.assertEqual(result["frames"], [])
        self.assertEqual(result["inline_status"], "unavailable")

    def test_explicit_pcs_are_bounded_and_report_unavailable(self):
        core, recovery = make_line_fixture()
        report = index_line_table(core, recovery, pcs=[0x1000, 0x9999])
        self.assertEqual(report["queried"], 2)
        self.assertEqual(report["mapped"], 1)
        self.assertEqual(report["locations"][1]["status"], "outside_go_function")
        limited = index_line_table(core, recovery, pcs=(x for x in
                              [0x1000, 0x1004, 0x100c]), max_instructions=2)
        self.assertEqual(limited["queried"], 2)
        self.assertTrue(limited["input_truncated"])
        self.assertEqual(limited["status"], "partial")


class CFGTests(unittest.TestCase):
    def _fixture(self, code: bytes, *, stored=True):
        core = FakeCore({0x1000: code} if stored else {})
        function = {"entry": 0x1000, "end": 0x1000 + len(code),
                    "name": "example/worker.Run", "category": "application",
                    "code_range_stored": stored,
                    "code_range_executable": stored}
        return core, {"functions": [function]}

    def test_branch_blocks_and_call_fallthrough(self):
        # test al,al ; je ret ; call outside function ; ret ; unreachable padding
        code = b"\x84\xc0\x74\x05\xe8\x07\x00\x00\x00\xc3" + b"\x90" * 6
        core, recovery = self._fixture(code)
        report = index_cfg(core, recovery)
        row = report["functions"][0]
        self.assertEqual(row["status"], "complete")
        self.assertEqual([b["start_pc"] for b in row["blocks"]],
                         [0x1000, 0x1004, 0x1009])
        self.assertEqual({(e["from_block"], e["to_block"], e["kind"])
                          for e in row["edges"]},
                         {(0x1000, 0x1009, "conditional_taken"),
                          (0x1000, 0x1004, "conditional_fallthrough"),
                          (0x1004, 0x1009, "fallthrough")})
        self.assertEqual(row["instruction_count"], 4)

    def test_indirect_jump_is_unresolved_not_a_proven_target(self):
        core, recovery = self._fixture(b"\xff\x24\xc5\x00\x20\x00\x00")
        report = index_cfg(core, recovery)
        row = report["functions"][0]
        self.assertEqual(row["status"], "partial")
        self.assertEqual(row["edges"][0]["target_status"], "unresolved")
        self.assertIsNone(row["edges"][0]["to_pc"])
        self.assertTrue(row["indirect_branch_candidates"][0]["operand"]["jump_table_candidate"])

    def test_branch_into_instruction_middle_is_not_accepted_as_block(self):
        core, recovery = self._fixture(b"\xb8\x78\x56\x34\x12\xeb\xfb")
        row = index_cfg(core, recovery)["functions"][0]
        self.assertEqual(row["status"], "partial")
        self.assertTrue(any(p["kind"] == "overlapping_instruction_target"
                            for p in row["problems"]))
        self.assertNotIn(0x1002, [b["start_pc"] for b in row["blocks"]])

    def test_missing_code_and_budget_are_explicit(self):
        core, recovery = self._fixture(b"\x90\xc3", stored=False)
        self.assertEqual(index_cfg(core, recovery)["functions"][0]["reason"],
                         "code_missing_or_not_executable")
        core, recovery = self._fixture(b"\x90\xc3")
        self.assertEqual(index_cfg(core, recovery, byte_budget=1)["skipped"][0]["reason"],
                         "byte_budget")

    def test_observed_runtime_function_precedes_app_under_budget(self):
        core = FakeCore({0x1000: b"\x90\xc3\x90\xc3"})
        functions = [
            {"entry": 0x1000, "end": 0x1002, "name": "runtime.park",
             "category": "runtime", "code_range_stored": True,
             "code_range_executable": True},
            {"entry": 0x1002, "end": 0x1004, "name": "project/worker.Run",
             "category": "application", "code_range_stored": True,
             "code_range_executable": True},
        ]
        report = index_cfg(core, {"functions": functions},
                           priority_entries={0x1000}, max_functions=1)
        self.assertEqual(report["functions"][0]["function_entry"], 0x1000)
        self.assertEqual(report["priority_entries_analyzed"], 1)


if __name__ == "__main__":
    unittest.main()
