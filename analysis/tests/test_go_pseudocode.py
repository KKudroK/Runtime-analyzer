"""Core byte provenance and deliberately incomplete Go-like reconstruction."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.indexing.go_pseudocode import generate_go_pseudocode


class TinyCore:
    def __init__(self, base: int, code: bytes):
        self.base, self.code = base, code

    def va(self, address: int, length: int) -> bytes:
        offset = address - self.base
        if offset < 0 or offset + length > len(self.code):
            raise ValueError("outside stored Core bytes")
        return self.code[offset:offset + length]

    def loc(self, *, va: int, length: int, raw: bytes, kind: str) -> dict:
        self_assert = self.va(va, length)
        if self_assert != raw:
            raise ValueError("opcode location does not match Core bytes")
        return {"va": va, "file_offset": va - self.base,
                "length": length, "raw_hex": raw.hex(), "kind": kind}


class PseudocodeTests(unittest.TestCase):
    def _function(self, entry: int, end: int, name: str) -> dict:
        return {"entry": entry, "end": end, "name": name,
                "category": "other_or_unknown", "code_range_stored": True,
                "code_range_executable": True, "module_va": 0x3000}

    def test_branch_call_return_and_core_opcode_evidence(self):
        # TEST AL,AL; JE 0x1009; CALL 0x1010; RET; unreachable NOP padding.
        code = b"\x84\xc0\x74\x05\xe8\x07\x00\x00\x00\xc3" + b"\x90" * 6
        core = TinyCore(0x1000, code)
        target = self._function(0x1010, 0x1011, "example/worker.Handle")
        selected = self._function(0x1000, 0x1010, "example/worker.Run")
        report = generate_go_pseudocode(core, {"functions": [selected, target],
                                               "modules": []}, selected)
        text = "\n".join(row["text"] for row in report["lines"])
        self.assertEqual(report["status"], "partial_static_pseudocode")
        self.assertTrue(report["not_original_source"])
        self.assertIn('call("example/worker.Handle")', text)
        self.assertIn('if test_bits("al", "al") == 0', text)
        self.assertIn("return /* value unresolved */", text)
        self.assertNotIn("func example/worker.Run", text)
        for line in report["lines"]:
            location = line["core_location"]
            if location is not None:
                self.assertEqual(bytes.fromhex(location["raw_hex"]),
                                 core.va(location["va"], location["length"]))

    def test_nonadjacent_flag_source_is_not_invented(self):
        # CMP EAX,0; INC ECX changes flags; JNE must not be attributed to CMP.
        code = b"\x83\xf8\x00\xff\xc1\x75\x01\xc3\xc3"
        core = TinyCore(0x1000, code)
        selected = self._function(0x1000, 0x1009, "example/worker.Check")
        report = generate_go_pseudocode(core, {"functions": [selected],
                                               "modules": []}, selected)
        branches = [row for row in report["lines"]
                    if row["kind"] == "conditional_branch"]
        self.assertEqual(len(branches), 1)
        self.assertEqual(branches[0]["status"], "unresolved_condition")
        self.assertIn('condition_unknown("jne")', branches[0]["text"])

    def test_line_budget_retains_closing_syntax(self):
        core = TinyCore(0x1000, b"\xc3")
        selected = self._function(0x1000, 0x1001, "example/worker.Short")
        report = generate_go_pseudocode(core, {"functions": [selected],
                                               "modules": []}, selected, max_lines=3)
        self.assertTrue(report["summary"]["truncated"])
        self.assertEqual(report["lines"][-1]["text"], "}")


if __name__ == "__main__":
    unittest.main()
