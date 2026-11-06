"""P-code reuse must be bound to the bytes and analysis configuration."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from go127_pipeline.ghidra_support import ghidra_pcode as ghidra_runner  # noqa: E402


class GhidraCacheTests(unittest.TestCase):
    def _fixture(self, root: Path) -> tuple[Path, dict]:
        install = root / "ghidra" / "support"
        install.mkdir(parents=True)
        headless = install / "analyzeHeadless.bat"
        headless.write_text("launcher", encoding="utf-8")
        props = root / "ghidra" / "Ghidra" / "application.properties"
        props.parent.mkdir(parents=True)
        props.write_text("application.version=12.2\n"
                         "application.revision.ghidra=revision-a\n",
                         encoding="utf-8")
        code = root / "module.bin"
        code.write_bytes(b"\x90\xc3")
        functions = root / "functions.tsv"
        functions.write_text("1000\t1002\tmain.main\n", encoding="utf-8")
        module = {
            "status": "ready", "code_path": str(code),
            "function_list_path": str(functions),
            "sha256": hashlib.sha256(code.read_bytes()).hexdigest(),
            "base_va": 0x1000, "end_va": 0x1002,
            "functions": [{"entry_va": 0x1000,
                           "end_upper_bound_va": 0x1002}],
        }
        return headless, module

    def _fake_ghidra(self, command, **_kwargs):
        script_index = command.index("-postScript")
        function_list = Path(command[script_index + 2])
        result_file = Path(command[script_index + 3])
        code_sha = command[script_index + 4]
        base = int(command[command.index("-loader-baseAddr") + 1], 16)
        entries = [int(line.split("\t", 1)[0], 16)
                   for line in function_list.read_text(encoding="utf-8").splitlines()]
        result_file.write_text(json.dumps({
            "schema": ghidra_runner.SCHEMA,
            "module_sha256": code_sha, "module_base_va": base,
            "functions": [{"entry_va": entry, "status": "ok"}
                          for entry in entries],
        }), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    def test_cache_hit_and_input_changes_force_new_analysis(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            headless, module = self._fixture(root)
            request = {"modules": [module]}
            output_dir = root / "output"
            with patch.object(ghidra_runner.subprocess, "run",
                              side_effect=self._fake_ghidra) as run:
                first = ghidra_runner.run_ghidra(request, headless, output_dir)
                second = ghidra_runner.run_ghidra(request, headless, output_dir)
                self.assertEqual(run.call_count, 1)
                self.assertFalse(first[0]["cache_hit"])
                self.assertTrue(second[0]["cache_hit"])
                self.assertEqual(first[0]["cache_key"], second[0]["cache_key"])

                # Identical Go release is insufficient: different code bytes
                # demand a fresh decompile, even with the same function names.
                code = Path(module["code_path"])
                code.write_bytes(b"\x90\x90\xc3")
                module["sha256"] = hashlib.sha256(code.read_bytes()).hexdigest()
                module["end_va"] = 0x1003
                module["functions"][0]["end_upper_bound_va"] = 0x1003
                Path(module["function_list_path"]).write_text(
                    "1000\t1003\tmain.main\n", encoding="utf-8")
                third = ghidra_runner.run_ghidra(request, headless, output_dir)
                self.assertEqual(run.call_count, 2)
                self.assertFalse(third[0]["cache_hit"])
                self.assertNotEqual(first[0]["cache_key"], third[0]["cache_key"])

                # The same bytes loaded elsewhere change absolute PC values.
                module["base_va"] = 0x2000
                module["end_va"] = 0x2003
                module["functions"][0].update(
                    entry_va=0x2000, end_upper_bound_va=0x2003)
                Path(module["function_list_path"]).write_text(
                    "2000\t2003\tmain.main\n", encoding="utf-8")
                fourth = ghidra_runner.run_ghidra(request, headless, output_dir)
                self.assertEqual(run.call_count, 3)
                self.assertFalse(fourth[0]["cache_hit"])

                # Same input under another Ghidra build cannot reuse P-code.
                props = root / "ghidra" / "Ghidra" / "application.properties"
                props.write_text("application.version=12.3\n"
                                 "application.revision.ghidra=revision-b\n",
                                 encoding="utf-8")
                fifth = ghidra_runner.run_ghidra(request, headless, output_dir)
                self.assertEqual(run.call_count, 4)
                self.assertFalse(fifth[0]["cache_hit"])

                # Keeping bytes/base fixed but changing the function's upper
                # bound also changes the decompiler input.
                module["functions"][0]["end_upper_bound_va"] = 0x2002
                Path(module["function_list_path"]).write_text(
                    "2000\t2002\tmain.main\n", encoding="utf-8")
                sixth = ghidra_runner.run_ghidra(request, headless, output_dir)
                self.assertEqual(run.call_count, 5)
                self.assertFalse(sixth[0]["cache_hit"])

    def test_tampered_export_does_not_hit_cache(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            headless, module = self._fixture(root)
            output_dir = root / "output"
            with patch.object(ghidra_runner.subprocess, "run",
                              side_effect=self._fake_ghidra) as run:
                ghidra_runner.run_ghidra({"modules": [module]}, headless, output_dir)
                (output_dir / "pcode_0.json").write_text("{}", encoding="utf-8")
                again = ghidra_runner.run_ghidra(
                    {"modules": [module]}, headless, output_dir)
                self.assertEqual(run.call_count, 2)
                self.assertFalse(again[0]["cache_hit"])

    def test_unknown_ghidra_build_disables_persistent_cache(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            headless, module = self._fixture(root)
            props = root / "ghidra" / "Ghidra" / "application.properties"
            props.unlink()
            output_dir = root / "output"
            with patch.object(ghidra_runner.subprocess, "run",
                              side_effect=self._fake_ghidra) as run:
                first = ghidra_runner.run_ghidra(
                    {"modules": [module]}, headless, output_dir)
                second = ghidra_runner.run_ghidra(
                    {"modules": [module]}, headless, output_dir)
                self.assertEqual(run.call_count, 2)
                self.assertIsNone(first[0]["cache_key"])
                self.assertFalse(second[0]["cache_hit"])


if __name__ == "__main__":
    unittest.main()
