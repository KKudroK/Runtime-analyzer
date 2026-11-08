"""Related regression cases grouped without dropping assertions."""
from __future__ import annotations

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from go127_pipeline.analyst_tools.ref_graph import build_reference_graph, paths_to_roots
from go127_pipeline.analyst_tools.resources import extract_resources
from go127_pipeline.analyst_tools.artifacts import build_artifact_candidates
from go127_pipeline.analyst_tools.analysis_graph import join_analysis_graph  # noqa: E402
from go127_pipeline.core_flow.pipeline import _decode_manual_pointer, _select_manual_root
from go127_pipeline.analyst_tools.objects import ObjectDecodeError
from go127_pipeline.analyst_tools.ref_graph import build_reference_graph
from go127_pipeline.analyst_tools.analysis_graph import join_analysis_graph


# test_reference_graph_artifacts
def loc(va: int) -> dict:
    return {"va": va, "file_offset": va + 0x100, "length": 8,
            "kind": "test_stored_bytes"}


def object_at(va: int, type_va: int, name: str, fields: list[dict] | None = None) -> dict:
    return {"status": "decoded_bytes", "object_va": va, "type_va": type_va,
            "type": name, "layout_source": "in_core_abi_struct_descriptor",
            "locations": [loc(va)], "fields": fields or []}


def field(name: str, kind: str, value: dict) -> dict:
    return {"name": name, "index": 0, "offset": 0, "type_kind": kind,
            "value": value, "locations": [loc(0x40)]}


class ReferenceGraphTests(unittest.TestCase):
    def test_root_to_nested_object_and_backing_path(self):
        child = object_at(0x3000, 0x9030, "pkg.Child", [
            field("text", "string", {"status": "decoded", "data_va": 0x5000,
                                      "length": 3, "value_location": loc(0x3010),
                                      "backing": {"utf8_preview": "abc", "location": loc(0x5000)}})])
        parent = object_at(0x2000, 0x9020, "pkg.Parent", [
            field("next", "ptr", {"status": "decoded", "pointer_va": 0x3000,
                                   "value_location": loc(0x2008), "pointee": child})])
        report = {"objects": [parent], "root": {"slot_va": 0x1000,
                  "pointer_value": 0x2000, "pointer_status": "stored_target",
                  "evidence": [loc(0x1000)]},
                  "type_hypothesis_origin": "analyst_cli_argument_not_automatic_inference"}
        graph = build_reference_graph(report)
        self.assertEqual(graph["counts"]["typed_objects"], 2)
        self.assertIn("typed_pointer_field", {e["relation"] for e in graph["edges"]})
        self.assertIn("backing_bytes", {e["relation"] for e in graph["edges"]})
        result = paths_to_roots(graph, "data:5000")
        self.assertEqual(result["paths"][0]["nodes"], [
            "global_root:1000", "object:2000:9020", "object:3000:9030", "data:5000"])
        self.assertTrue(all(edge["locations"] for edge in result["paths"][0]["edges"]))

    def test_unknown_pointer_not_assigned_type_or_liveness(self):
        parent = object_at(0x2000, 0x9020, "pkg.Parent", [
            field("next", "ptr", {"status": "decoded", "pointer_va": 0x3010,
                                   "value_location": loc(0x2008)})])
        graph = build_reference_graph([parent])
        target = next(n for n in graph["nodes"] if n["id"] == "address:3010")
        self.assertEqual(target["status"], "type_unresolved")
        self.assertEqual(target["allocation"], "not_assessed")
        self.assertEqual(paths_to_roots(graph, "address:3010")["status"],
                         "no_root_path_in_index")

    def test_interface_data_word_is_not_a_pointer_edge(self):
        parent = object_at(0x2000, 0x9020, "pkg.Parent", [
            field("any", "interface", {"status": "concrete_type_validated",
                                         "data_va": 0xCAFE, "value_location": loc(0x2010)})])
        graph = build_reference_graph([parent])
        self.assertEqual(graph["edges"], [])

    def test_only_validated_frame_slots_become_roots(self):
        obj = object_at(0x2000, 0x9020, "pkg.Value")
        slots = [{"status": "guess", "frame_id": "g1:f0", "slot_va": 0x1000,
                  "pointer_va": 0x2000},
                 {"status": "validated_pointer_slot", "frame_id": "g1:f1",
                  "slot_va": 0x1010, "pointer_va": 0x2000,
                  "locations": [loc(0x1010)]}]
        graph = build_reference_graph([obj], frame_slots=slots)
        self.assertEqual(len(graph["pending_frame_slots"]), 1)
        self.assertEqual(paths_to_roots(graph, "object:2000:9020")["paths"][0]["nodes"][0],
                         "frame_root:g1:f1:1010")

    def test_cycle_and_limits(self):
        obj = object_at(0x2000, 0x9020, "pkg.Cycle")
        obj["fields"].append(field("self", "ptr", {"status": "decoded",
                            "pointer_va": 0x2000, "pointee": obj,
                            "value_location": loc(0x2008)}))
        graph = build_reference_graph([obj], max_nodes=1, max_edges=1)
        self.assertEqual(graph["counts"]["typed_objects"], 1)
        self.assertEqual(len(graph["edges"]), 1)
        self.assertEqual(paths_to_roots(graph, "object:2000:9020")["paths"], [])


class ResourceArtifactTests(unittest.TestCase):
    def test_os_file_field_chain_keeps_fd_unclassified(self):
        poll = object_at(0x3100, 0x9310, "internal/poll.FD", [
            field("Sysfd", "int", {"status": "decoded", "integer": 7,
                                    "value_location": loc(0x3108)})])
        inner = object_at(0x3000, 0x9300, "os.file", [
            field("pfd", "struct", {"status": "decoded", "pointee": poll}),
            field("name", "string", {"status": "decoded", "length": 8,
                                      "value_location": loc(0x3020),
                                      "backing": {"utf8_preview": "/tmp/log",
                                                  "location": loc(0x5000)}})])
        outer = object_at(0x2000, 0x9200, "os.File", [
            field("file", "ptr", {"status": "decoded", "pointer_va": 0x3000,
                                   "pointee": inner})])
        row = extract_resources([outer])["resources"][0]
        self.assertEqual((row["name"], row["fd_in_process"]), ("/tmp/log", 7))
        self.assertEqual(row["kernel_correlation"], "pending_lime")
        self.assertEqual(row["status"], "decoded_reference")

    def test_command_object_and_static_call_are_not_joined(self):
        process = object_at(0x3000, 0x9300, "os.Process", [
            field("Pid", "int", {"status": "decoded", "integer": 12,
                                  "value_location": loc(0x3010)})])
        command = object_at(0x2000, 0x9200, "exec.Cmd", [
            field("Path", "string", {"status": "decoded", "length": 7,
                                      "value_location": loc(0x2010),
                                      "backing": {"utf8_preview": "/bin/sh",
                                                  "location": loc(0x5000)}}),
            field("Args", "slice", {"status": "decoded", "length": 2,
                                     "backing": {"location": loc(0x5100),
                                                 "strings": [
                                                     {"value": {"utf8_preview": "/bin/sh"}},
                                                     {"value": {"utf8_preview": "-c"}}]}}),
            field("Process", "ptr", {"status": "decoded", "pointer_va": 0x3000,
                                       "pointee": process})])
        report = {"objects": [command], "root": {"slot_va": 0x1000,
                  "pointer_value": 0x2000, "pointer_status": "stored_target"}}
        graph = build_reference_graph(report)
        result = build_artifact_candidates(report, reference_graph=graph,
                     static_calls=[{"kind": "direct_call", "site_pc": 0x8000,
                                    "target_name": "os/exec.(*Cmd).Run",
                                    "caller_name": "pkg.Runner", "evidence": loc(0x8000)}])
        command_row = next(a for a in result["artifacts"]
                           if a["kind"] == "command_configuration")
        self.assertEqual(command_row["pid_in_target_namespace"], 12)
        self.assertEqual(command_row["root_paths"]["status"], "paths_found")
        self.assertEqual(result["counts"]["static_exec_calls"], 1)
        self.assertEqual(len(result["edges"]), 1)
        self.assertEqual(result["edges"][0]["relation"],
                         "typed_object_fields_define_configuration")

    def test_legacy_direct_call_row_uses_call_pc(self):
        result = build_artifact_candidates([], static_calls=[
            {"call_pc": 0x8100, "caller_name": "pkg.Runner",
             "target_name": "os/exec.(*Cmd).Start", "evidence": loc(0x8100)}])
        self.assertEqual(result["counts"]["static_exec_calls"], 1)
        self.assertEqual(result["artifacts"][0]["site_pc"], 0x8100)

    def test_typed_cmd_without_decoded_command_fields_is_not_artifact(self):
        # A wrong analyst-supplied root type can still make arbitrary stored
        # bytes look like a structurally decodable exec.Cmd.  Do not report a
        # command unless at least one command-specific field survived.
        obj = object_at(0x2000, 0x9200, "exec.Cmd", [
            field("Path", "string", {"status": "evidence_missing"}),
            field("Args", "slice", {"status": "invalid"}),
            field("Process", "ptr", {"status": "decoded", "pointer_va": 0})])
        result = build_artifact_candidates([obj])
        self.assertEqual(result["counts"]["command_configurations"], 0)
        self.assertEqual(len(result["rejected_command_candidates"]), 1)


# test_analysis_graph
class AnalysisGraphTests(unittest.TestCase):
    def test_frame_pointer_to_object_to_resource(self):
        root_id = "frame_root:pcsp:7:0:2000"
        graph = {"status": "bounded_complete", "nodes": [
            {"id": root_id, "kind": "frame_root"},
            {"id": "object:3000:4000", "kind": "typed_object"}],
                 "edges": [{"from": root_id, "to": "object:3000:4000",
                            "relation": "frame_pointer_slot"}]}
        artifacts = {"status": "bounded_complete", "artifacts": [
            {"id": "resource_reference:netfd:3000", "kind": "netfd_reference"}],
                     "edges": [{"from": "object:3000:4000",
                                "to": "resource_reference:netfd:3000",
                                "relation": "typed_object_contains_resource_reference"}]}
        goroutines = {"goroutines": [{"goid": 7, "g_va": 0x1000,
                                      "status": "waiting", "locations": {}}]}
        slot = {"status": "validated_pointer_slot", "goid": 7,
                "frame_id": "pcsp:7:0", "slot_va": 0x2000, "locations": []}
        result = join_analysis_graph(graph, artifacts, goroutines, [slot])
        self.assertEqual(result["status"], "bounded_complete")
        self.assertTrue(any(e["from"] == "goroutine:7" and e["to"] == root_id
                            for e in result["edges"]))
        self.assertTrue(any(e["to"] == "resource_reference:netfd:3000"
                            for e in result["edges"]))

    def test_unvalidated_slot_cannot_create_goroutine_link(self):
        result = join_analysis_graph(
            {"status": "bounded_complete", "nodes": [], "edges": []},
            {"status": "bounded_complete", "artifacts": [], "edges": []},
            {"goroutines": [{"goid": 7}]},
            [{"status": "unvalidated", "goid": 7,
              "frame_id": "pcsp:7:0", "slot_va": 0x2000}])
        self.assertEqual(result["nodes"], [])


# test_manual_frame_root
class _Core:
    def is_stored(self, address, length=1):
        return 0x2000 <= address and address + length <= 0x2100


def _slot():
    return {"status": "pointer_bytes_observed", "goid": 7,
            "frame_depth": 2, "function": "pkg.handle",
            "slot_va": 0x1010, "pointer_va": 0x2000,
            "locations": [{"va": 0x1010, "file_offset": 0x500,
                           "length": 8, "kind": "Go127_frame_pointer_slot"}]}


class ManualFrameRootTests(unittest.TestCase):
    def test_frame_root_keeps_frame_provenance_through_both_graphs(self):
        original = _slot()
        selected = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="frame",
            global_roots=None,
            frame_storage={"status": "bounded_complete", "pointer_slots": [original]})
        self.assertEqual(selected["source"], "gc_frame_pointer_slot")
        self.assertEqual(selected["frame_id"], "pcsp:7:2")
        self.assertEqual(selected["pointer_status"], "stored_target")
        partial = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="frame", global_roots=None,
            frame_storage={"status": "partial", "pointer_slots": [original]})
        self.assertEqual(partial["frame_id"], "pcsp:7:2")

        obj = {"status": "decoded_bytes", "object_va": 0x2000,
               "type_va": 0x3000, "type": "pkg.State", "fields": []}
        report = {"root": selected, "root_source": selected["source"],
                  "objects": [obj], "type_hypothesis_origin":
                  "analyst_cli_argument_not_automatic_inference"}
        frame_slots = [{**original, "status": "validated_pointer_slot",
                        "frame_id": selected["frame_id"]}]
        graph = build_reference_graph(report, frame_slots=frame_slots)
        root_id = "frame_root:pcsp:7:2:1010"
        self.assertFalse(any(n["kind"] == "global_root" for n in graph["nodes"]))
        self.assertTrue(next(n for n in graph["nodes"]
                             if n["id"] == root_id)["analyst_selected"])
        self.assertTrue(any(e["from"] == root_id and
                            e["to"] == "object:2000:3000" and
                            e["relation"] == "frame_pointer_slot"
                            for e in graph["edges"]))
        linked = join_analysis_graph(
            graph, {"status": "bounded_complete", "artifacts": [], "edges": []},
            {"goroutines": [{"goid": 7, "g_va": 0x7000,
                             "status": "waiting", "locations": {}}]}, frame_slots)
        self.assertTrue(any(e["from"] == "goroutine:7" and e["to"] == root_id
                            for e in linked["edges"]))

    def test_unmapped_or_unreadable_frame_words_fail_closed(self):
        core = _Core()
        valid = {"status": "bounded_complete", "pointer_slots": [_slot()]}
        for bad_slot in (0x1018, 0x2000):
            with self.subTest(slot=bad_slot), self.assertRaisesRegex(
                    ValueError, "not a unique captured GC frame pointer slot"):
                _select_manual_root(core, root_slot=bad_slot,
                                    root_source="frame", global_roots=None,
                                    frame_storage=valid)
        stale = {"status": "bounded_complete", "pointer_slots": [
            {**_slot(), "status": "slot_bytes_missing"}]}
        with self.assertRaises(ValueError):
            _select_manual_root(core, root_slot=0x1010,
                                root_source="frame", global_roots=None,
                                frame_storage=stale)
        with self.assertRaisesRegex(ValueError, "map unavailable"):
            _select_manual_root(core, root_slot=0x1010,
                                root_source="frame", global_roots=None,
                                frame_storage={"status": "layout_unsupported",
                                               "pointer_slots": [_slot()]})

    def test_nil_frame_root_and_original_global_root(self):
        nil = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="frame", global_roots=None,
            frame_storage={"status": "bounded_complete", "pointer_slots": [
                {**_slot(), "status": "nil_pointer", "pointer_va": 0}]})
        self.assertEqual(nil["pointer_status"], "nil")
        global_root = _select_manual_root(
            _Core(), root_slot=0x1010, root_source="global",
            global_roots={"slots": [{"slot_va": 0x1010, "pointer_value": 0x2000,
                                     "pointer_status": "stored_target"}]},
            frame_storage={})
        self.assertEqual(global_root["source"], "gc_global_pointer_slot")

    def test_rejected_type_hypothesis_never_claims_decoded_bytes(self):
        with patch("go127_pipeline.core_flow.pipeline.decode_struct",
                   side_effect=ObjectDecodeError("target struct bytes missing")):
            obj, status = _decode_manual_pointer(_Core(), {}, 0x3000, 0x2000, 2)
        self.assertEqual(status, "typed_object_unresolved")
        self.assertEqual(obj["status"], "unresolved")
        self.assertIn("target struct bytes missing", obj["reason"])


if __name__ == "__main__":
    unittest.main()
