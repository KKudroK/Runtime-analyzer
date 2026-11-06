"""Check PID namespace level matching and its explicit uncertainty state."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from go127_pipeline.core_flow.capture import index_process_links  # noqa: E402


class _FakeCore:
    def __init__(self, path):
        leader = 100 if Path(path).name == "parent.core" else 101
        self.threads = [{"tid": leader, "ppid": 1 if leader == 100 else 100,
                         "pid_ppid_evidence": {"kind": "synthetic_test_note"}}]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass


class ProcessLinkTests(unittest.TestCase):
    def _run(self, child_nspid):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for filename in ("parent.core", "child.core"):
                (folder / filename).write_bytes(b"fixture")
            records = []
            for filename, pid, pids in (
                    ("parent.core", 100, [100, 10]),
                    ("child.core", 101, child_nspid)):
                records.append({"file": filename, "status": "complete",
                                "identity": {"pid": pid, "host_pid": pid,
                                             "nspid": pids, "starttime": pid},
                                "details": {"all_threads_stopped_ns": 10,
                                            "capture_complete_ns": 20}})
            manifest = folder / "manifest.json"
            manifest.write_text(json.dumps({"processes": records}), encoding="utf-8")
            with patch("go127_pipeline.core_flow.capture.CoreImage", _FakeCore):
                return index_process_links(manifest, parent_core="parent.core",
                                           cmd_child_pid=11)

    def test_parent_namespace_level_not_last_child_level(self):
        report = self._run([101, 11, 1])
        self.assertEqual(report["exec_cmd_child_match"]["status"],
                         "namespace_pid_and_parent_matched")
        self.assertEqual(report["exec_cmd_child_match"]["nspid_namespace_level"], 1)
        self.assertTrue(report["parent_edges"][0]["capture_intervals_overlap"])

    def test_missing_nspid_does_not_guess_host_mapping(self):
        report = self._run(None)
        self.assertEqual(report["exec_cmd_child_match"]["status"],
                         "unconfirmed_namespace_mapping")


if __name__ == "__main__":
    unittest.main()
