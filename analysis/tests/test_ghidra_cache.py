"""Related regression cases grouped without dropping assertions."""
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
from go127_pipeline.ghidra_support.ghidra_pcode import (  # noqa: E402
    attach_stopped_thread_registers, link_pcode)


# test_ghidra_cache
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


# test_pcode_flow
class PcodeBoundaryTests(unittest.TestCase):
    def test_go_ax_bridge_requires_unmodified_register_and_callee_read(self):
        # Ghidra의 기본 C ABI가 두 번째 CALL의 RAX 인자를 누락한 경우를
        # 모사한다. 실제 Go 코드에서는 첫 CALL의 결과가 RAX에 있고,
        # 그 사이 mov [rsp+8],rax는 RAX를 읽기만 한다.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            raw = bytearray(b"\x90" * 0x100)
            raw[0:5] = b"\xe8\x3b\x00\x00\x00"  # CALL 0x1040
            raw[5:10] = b"\x48\x89\x44\x24\x08" # save AX in stack slot
            raw[10:15] = b"\xe8\x11\x00\x00\x00" # CALL 0x1020
            raw[32:36] = b"\x48\x85\xc0\xc3"    # test RAX; ret
            binary = path / "code.bin"
            binary.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            module = {"sha256": digest, "base_va": 0x1000,
                      "code_path": str(binary),
                      "functions": [
                          {"entry_va": 0x1000, "end_upper_bound_va": 0x1020},
                          {"entry_va": 0x1020, "end_upper_bound_va": 0x1030}]}
            ops = [
                {"id": "1000:1", "pc": 0x1000, "op": "CALL",
                 "output": {"register_name": "RAX", "size": 8},
                 "inputs": [{"def": None}]},
                {"id": "100a:1", "pc": 0x100a, "op": "CALL",
                 "output": None, "inputs": [{"def": None}]},
            ]
            export = {"schema": "kkudrok-ghidra-pcode/1", "module_sha256": digest,
                      "module_base_va": 0x1000,
                      "functions": [{"entry_va": 0x1000,
                                     "status": "ok", "ops": ops}]}
            output = path / "pcode.json"
            output.write_text(json.dumps(export), encoding="utf-8")
            calls = [
                {"call_pc": 0x1000, "caller_entry": 0x1000,
                 "target_name": "producer", "target_pc": 0x1040,
                 "callee_entry": None,
                 "evidence": {"va": 0x1000}},
                {"call_pc": 0x100a, "caller_entry": 0x1000,
                 "target_name": "consumer", "target_pc": 0x1020,
                 "callee_entry": 0x1020,
                 "evidence": {"va": 0x100a}},
            ]
            result = link_pcode(output, module, calls)
            self.assertEqual(result["counts"]["go_abi_ax_static_bridge_candidates"], 1)
            self.assertEqual(result["candidates"][0]["consumer_target"], "consumer")

            # CALL 사이 AX를 덮어쓰면 이전 반환값이라는 연결은 끊긴다.
            raw[5:10] = b"\x31\xc0\x90\x90\x90" # xor eax,eax; nop...
            binary.write_bytes(raw)
            module["sha256"] = hashlib.sha256(raw).hexdigest()
            export["module_sha256"] = module["sha256"]
            output.write_text(json.dumps(export), encoding="utf-8")
            result = link_pcode(output, module, calls)
            self.assertEqual(result["counts"]["go_abi_ax_static_bridge_candidates"], 0)

    def test_call_result_can_reach_later_call_but_load_cannot(self):
        # 이 작은 그래프는 실제 Ghidra 실행 결과가 아니다. importer가
        # COPY 경로를 추적하고 LOAD에서 멈추는지 확인하는 단위 검증이다.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            raw = b"\x90" * 0x100
            binary = path / "module.bin"
            binary.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            module = {"sha256": digest, "base_va": 0x1000,
                      "code_path": str(binary),
                      "functions": [{"entry_va": 0x1000,
                                     "end_upper_bound_va": 0x1100}]}
            ops = [
                {"id": "a", "pc": 0x1010, "op": "CALL",
                 "inputs": [{"def": None}], "output": {"def": "a"}},
                {"id": "b", "pc": 0x1015, "op": "COPY",
                 "inputs": [{"def": "a"}], "output": {"def": "b"}},
                {"id": "c", "pc": 0x1020, "op": "CALL",
                 "inputs": [{"def": None}, {"def": "b", "size": 8,
                                             "register_name": "RAX"}], "output": None},
                {"id": "d", "pc": 0x1028, "op": "LOAD",
                 "inputs": [{"def": None}, {"def": "b"}], "output": {"def": "d"}},
                {"id": "e", "pc": 0x1030, "op": "CALL",
                 "inputs": [{"def": None}, {"def": "d"}], "output": None},
            ]
            export = {"schema": "kkudrok-ghidra-pcode/1",
                      "module_sha256": digest, "module_base_va": 0x1000,
                      "functions": [{"entry_va": 0x1000,
                                     "status": "ok", "ops": ops}]}
            output = path / "pcode.json"
            output.write_text(json.dumps(export), encoding="utf-8")
            calls = [{"call_pc": pc, "target_name": f"target_{pc:x}",
                      "evidence": {"va": pc}} for pc in (0x1010, 0x1020, 0x1030)]
            result = link_pcode(output, module, calls)
            self.assertEqual(len(result["candidates"]), 1)
            candidate = result["candidates"][0]
            self.assertEqual((candidate["producer_call_pc"],
                              candidate["consumer_call_pc"]), (0x1010, 0x1020))
            self.assertEqual(candidate["core_value_validation"], "not_done")
            self.assertEqual(candidate["execution_validation"], "not_done")
            attach_stopped_thread_registers(result, [{
                "tid": 7, "rip": 0x1020, "registers": {"rax": 0x1234},
                "evidence": {"note_offset": 99}}])
            self.assertEqual(result["counts"]["exact_rip_register_observations"], 1)
            self.assertEqual(candidate["live_register_observations"][0]["value_hex"],
                             "0x0000000000001234")

            # A JMP candidate at the same PC must not be silently treated as
            # a direct CALL by the Ghidra def-use bridge.
            with_jump = [dict(row, kind="tail_jump_candidate")
                         if row["call_pc"] == 0x1020 else row
                         for row in calls]
            jump_result = link_pcode(output, module, with_jump)
            self.assertEqual(jump_result["candidates"], [])
            self.assertGreaterEqual(
                jump_result["counts"]["consumer_not_in_core_direct_call_index"], 1)

            # 같은 구조라도 Core 코드 SHA가 다르면 stale 결과를 거절한다.
            export["module_sha256"] = "0" * 64
            output.write_text(json.dumps(export), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "does not match"):
                link_pcode(output, module, calls)


if __name__ == "__main__":
    unittest.main()
