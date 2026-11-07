"""Application provenance must reach consumers beyond ``main.*``."""
from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.analyst_tools.kkudrok_view import cmd_calls, cmd_functions
from go127_pipeline.indexing.global_roots import _app_store_references


class GlobalStoreCore:
    """A single x86-64 ``mov [rip+disp32], rax`` at VA 0x1000."""

    def __init__(self):
        displacement = 0x2000 - (0x1000 + 7)
        self.code = b"\x48\x89\x05" + struct.pack("<i", displacement)

    def va(self, address: int, length: int) -> bytes:
        if 0x1000 <= address < 0x1000 + len(self.code):
            offset = address - 0x1000
            return self.code[offset:offset + length]
        raise ValueError("unexpected Core read")

    def loc(self, *, va: int, length: int, raw: bytes, kind: str) -> dict:
        return {"va": va, "length": length, "kind": kind}


class AppScopeConsumerTests(unittest.TestCase):
    def test_subpackage_store_links_a_global_slot(self):
        function = {"name": "example.org/agent/internal/c2.Beacon",
                    "entry": 0x1000, "end": 0x1007,
                    "category": "application", "code_range_stored": True}
        slot = {"slot_va": 0x2000, "app_store_references": [],
                "type_hints": []}
        recovery = {"functions": [function],
                    "modules": [{"text": 0x1000, "etext": 0x1010}]}
        self.assertEqual(_app_store_references(GlobalStoreCore(), recovery, [slot]), 1)
        self.assertEqual(slot["app_store_references"][0]["function"], function["name"])

    def test_unknown_subpackage_is_not_promoted_to_app(self):
        function = {"name": "example.org/agent/internal/c2.Beacon",
                    "entry": 0x1000, "end": 0x1007,
                    "category": "other_or_unknown", "code_range_stored": True}
        slot = {"slot_va": 0x2000, "app_store_references": [],
                "type_hints": []}
        recovery = {"functions": [function],
                    "modules": [{"text": 0x1000, "etext": 0x1010}]}
        self.assertEqual(_app_store_references(GlobalStoreCore(), recovery, [slot]), 0)

    def test_view_defaults_to_classified_app_functions_and_calls(self):
        report = {"evidence_nodes": [
            {"kind": "go_function", "values": {
                "entry_va": 0x1000, "name": "example.org/agent/internal/c2.Beacon",
                "category": "application", "category_basis": {
                    "rule": "main_module", "module_path": "example.org/agent"}}},
            {"kind": "go_function", "values": {
                "entry_va": 0x2000, "name": "example.org/other.Send",
                "category": "dependency"}},
            {"kind": "static_direct_call", "values": {
                "site_pc": 0x1002, "caller_entry_va": 0x1000,
                "caller": "example.org/agent/internal/c2.Beacon",
                "target": "example.org/other.Send"}},
            {"kind": "static_direct_call", "values": {
                "site_pc": 0x2002, "caller_entry_va": 0x2000,
                "caller": "example.org/other.Send", "target": "runtime.newobject"}},
        ]}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "evidence.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            output = StringIO()
            with redirect_stdout(output):
                cmd_functions(SimpleNamespace(evidence=path, category="application",
                                              grep=None, limit=20))
            self.assertIn("c2.Beacon", output.getvalue())
            self.assertNotIn("other.Send", output.getvalue())
            output = StringIO()
            with redirect_stdout(output):
                cmd_calls(SimpleNamespace(evidence=path, caller=None,
                                          target=None, limit=20))
            self.assertIn("c2.Beacon", output.getvalue())
            self.assertNotIn("0x2002", output.getvalue())


if __name__ == "__main__":
    unittest.main()
