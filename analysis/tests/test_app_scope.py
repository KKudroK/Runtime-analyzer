"""Application ownership is derived from Core buildinfo, not `main.*` alone."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.core_flow.metadata import Probe, read_build_settings  # noqa: E402
from go127_pipeline.core_flow.module_origin import (  # noqa: E402
    INFO_END, INFO_START, bind_buildinfo_to_modules, classify_function,
    function_package, read_module_origin,
)


def uvarint(value: int) -> bytes:
    out = bytearray()
    while value >= 128:
        out.append((value & 127) | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


class MemoryProbe:
    def __init__(self, modinfo: bytes):
        version = b"go1.27.3"
        self.data = bytes(32) + uvarint(len(version)) + version + uvarint(len(modinfo)) + modinfo

    def raw(self, address: int, length: int) -> bytes:
        if address < 0 or address + length > len(self.data):
            raise ValueError("missing Core bytes")
        return self.data[address:address + length]

    def varint(self, address: int):
        return Probe.varint(self, address)

    def evidence(self, address: int, length: int, kind: str) -> dict:
        return {"va": address, "length": length, "kind": kind}


def origin(payload: bytes) -> dict:
    framed = INFO_START + payload + INFO_END
    return read_module_origin(MemoryProbe(framed), {"address": 0})


class AppScopeTests(unittest.TestCase):
    def test_framed_main_dependency_and_replacement(self):
        result = origin(
            b"path\tgithub.com/acme/agent/cmd/agent\n"
            b"mod\tgithub.com/acme/agent\t(devel)\t\n"
            b"dep\tgithub.com/acme/agent/sdk\tv1.2.0\n"
            b"=>\t../sdk\t(devel)\t\n"
            b"build\tGOOS=linux\n")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["main_module"]["path"], "github.com/acme/agent")
        self.assertEqual(result["dependencies"][0]["replace"]["path"], "../sdk")
        self.assertEqual(result["evidence"]["kind"], "Go_inline_modinfo")

    def test_main_package_without_mod_row_remains_supported(self):
        result = origin(b"path\tcommand-line-arguments\nbuild\tGOOS=linux\n")
        self.assertEqual(result["status"], "module_path_missing")
        binding = {"status": "single_candidate", "buildinfo_va": 0}
        main = classify_function({"name": "main.main"}, result, binding)
        subpackage = classify_function(
            {"name": "github.com/acme/agent/internal/c2.Beacon"}, result, binding)
        self.assertEqual(main["category"], "application")
        self.assertEqual(subpackage["category"], "other_or_unknown")
        self.assertEqual(subpackage["category_basis"]["rule"], "unavailable")

    def test_invalid_framing_cannot_promote_embedded_mod_row(self):
        raw = INFO_START + b"mod\tgithub.com/acme/agent\t(devel)\t\n" + b"x" * 16
        result = read_module_origin(MemoryProbe(raw), {"address": 0})
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["main_module"])

    def test_invalid_framing_cannot_assert_build_settings(self):
        raw = (INFO_START + b"build\tGOOS=linux\nbuild\tGOARCH=amd64\n"
               + b"x" * 16)
        probe = MemoryProbe(raw)
        info = read_module_origin(probe, {"address": 0})
        result = read_build_settings(probe, {"address": 0,
                                             "module_info": info})
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["values"], {})

    def test_empty_modinfo_has_location_but_no_false_byte_evidence(self):
        result = read_module_origin(MemoryProbe(b""), {"address": 0})
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["location"]["length"], 0)
        self.assertIsNone(result["evidence"])

    def test_modinfo_over_remaining_budget_is_not_read(self):
        payload = INFO_START + b"mod\tgithub.com/acme/agent\t(devel)\t\n" + INFO_END
        result = read_module_origin(MemoryProbe(payload), {"address": 0},
                                    max_modinfo_bytes=8)
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("budget", result["reason"])
        self.assertEqual(result["location"]["length"], len(payload))
        self.assertIsNone(result["evidence"])

    def test_package_extraction_handles_generics_and_escaped_dots(self):
        self.assertEqual(function_package(
            "github.com/acme/agent/internal/c2.(*Client[net/http.X]).Beacon"),
            "github.com/acme/agent/internal/c2")
        self.assertEqual(function_package("gopkg.in/yaml%2ev3.Decode"),
                         "gopkg.in/yaml.v3")
        self.assertIsNone(function_package("go:func.*"))

    def test_module_path_boundary_and_nested_dependency(self):
        info = origin(
            b"path\tgithub.com/acme/agent/cmd/agent\n"
            b"mod\tgithub.com/acme/agent\t(devel)\t\n"
            b"dep\tgithub.com/acme/agent/sdk\tv1.2.0\th1:fake\n")
        binding = {"status": "resident_elf_bound", "buildinfo_va": 0}
        app = classify_function(
            {"name": "github.com/acme/agent/internal/c2.Beacon"}, info, binding)
        dependency = classify_function(
            {"name": "github.com/acme/agent/sdk.Client.Send"}, info, binding)
        unrelated = classify_function(
            {"name": "github.com/acme/agent-v2.Send"}, info, binding)
        self.assertEqual(app["category"], "application")
        self.assertEqual(app["category_basis"]["rule"], "main_module_path")
        self.assertEqual(dependency["category"], "dependency")
        self.assertEqual(unrelated["category"], "other_or_unknown")

    def test_multiple_unbound_buildinfos_cannot_assign_app_origin(self):
        modules = [{"address": 0x1000, "resident_elf_headers": []}]
        builds = [{"address": 0x2000}, {"address": 0x3000}]
        bind_buildinfo_to_modules(modules, builds, [], lambda *_: False)
        binding = modules[0]["build_info_binding"]
        self.assertEqual(binding["status"], "ambiguous")
        result = classify_function(
            {"name": "github.com/acme/agent/internal/c2.Beacon"},
            {"status": "ok", "main_module": {"path": "github.com/acme/agent"},
             "dependencies": []}, binding)
        self.assertEqual(result["category"], "other_or_unknown")
        self.assertEqual(result["category_basis"]["rule"], "unavailable")

    def test_single_candidate_and_resident_elf_binding(self):
        single = [{"address": 0x1000, "resident_elf_headers": []}]
        bind_buildinfo_to_modules(single, [{"address": 0x2000}], [], lambda *_: False)
        self.assertEqual(single[0]["build_info_binding"], {
            "status": "single_candidate", "buildinfo_va": 0x2000, "reason": None})

        bound = [{"address": 0x1000, "resident_elf_headers": [0x4000]}]
        elf = {"header_address": 0x4000, "ranges": [[0x2000, 0x2100]]}
        bind_buildinfo_to_modules(
            bound, [{"address": 0x2050}, {"address": 0x3000}], [elf],
            lambda image, address: any(start <= address < end
                                       for start, end in image["ranges"]))
        self.assertEqual(bound[0]["build_info_binding"]["status"],
                         "resident_elf_bound")
        self.assertEqual(bound[0]["build_info_binding"]["buildinfo_va"], 0x2050)


if __name__ == "__main__":
    unittest.main()
