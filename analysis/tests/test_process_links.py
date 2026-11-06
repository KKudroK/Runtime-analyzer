"""PodDump Core의 NT_PRSTATUS 부모·자식 관계와 수집 시각을 확인한다."""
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
    def _run(self, child_interval: tuple[int, int]) -> dict:
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            for filename in ("parent.core", "child.core"):
                (folder / filename).write_bytes(b"fixture")
            records = []
            for filename, pid, interval in (
                    ("parent.core", 100, (10, 20)),
                    ("child.core", 101, child_interval)):
                records.append({"file": filename, "status": "complete",
                                "identity": {"pid": pid, "starttime": pid},
                                "details": {"all_threads_stopped_ns": interval[0],
                                            "capture_complete_ns": interval[1]}})
            manifest = folder / "manifest.json"
            manifest.write_text(json.dumps({"processes": records}), encoding="utf-8")
            with patch("go127_pipeline.core_flow.capture.CoreImage", _FakeCore):
                return index_process_links(manifest)

    def test_parent_child_relation_with_overlapping_intervals(self):
        report = self._run((15, 25))
        self.assertEqual(report["schema"], "kkudrok-go127-process-links/2")
        self.assertEqual(len(report["parent_edges"]), 1)
        edge = report["parent_edges"][0]
        self.assertEqual((edge["parent_host_pid"], edge["child_host_pid"]),
                         (100, 101))
        self.assertEqual(edge["status"],
                         "host_parent_relation_with_overlapping_capture_intervals")
        self.assertTrue(edge["capture_intervals_overlap"])
        self.assertEqual(edge["locations"][0]["kind"], "synthetic_test_note")
        self.assertNotIn("exec_cmd_child_match", report)

    def test_parent_child_relation_with_separate_intervals(self):
        report = self._run((30, 40))
        self.assertEqual(len(report["parent_edges"]), 1)
        edge = report["parent_edges"][0]
        self.assertEqual((edge["parent_host_pid"], edge["child_host_pid"]),
                         (100, 101))
        self.assertEqual(edge["status"], "host_parent_pid_match_nonatomic")
        self.assertFalse(edge["capture_intervals_overlap"])
        self.assertEqual(edge["parent_capture_interval_monotonic_ns"], [10, 20])
        self.assertEqual(edge["child_capture_interval_monotonic_ns"], [30, 40])


if __name__ == "__main__":
    unittest.main()
