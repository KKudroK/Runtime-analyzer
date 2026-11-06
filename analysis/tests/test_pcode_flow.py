"""P-code가 '정적 후보' 범위를 넘어 주장하지 않는지 확인한다."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "deps"))
from go127_pipeline.ghidra_support.ghidra_pcode import (  # noqa: E402
    attach_stopped_thread_registers, link_pcode)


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
            export = {"schema": "kdfs-ghidra-pcode/1", "module_sha256": digest,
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
            export = {"schema": "kdfs-ghidra-pcode/1",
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
