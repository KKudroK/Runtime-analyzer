"""Validate the captured, actually running Go goroutine against Core bytes."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--core", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    core = args.core.read_bytes()
    execution = report["extended_core_analysis"]["execution_context"]
    assert execution["status"] == "bounded_complete"
    links = [row for row in execution["thread_links"]
             if row["status"] == "user_g_current"]
    assert len(links) == 1
    link = links[0]
    assert link["goid"] == 10
    assert link["curg_va"] == link["register_g_va"]
    assert link["fs_base"] == link["m_va"] + 136
    curg_location = next(row for row in link["locations"]
                         if row["kind"] == "Go127_m_curg")
    offset = curg_location["file_offset"]
    assert int.from_bytes(core[offset:offset + 8], "little") == link["register_g_va"]
    assert curg_location["va"] == link["m_va"] + 184
    trace = next(row for row in execution["goroutine_traces"]
                 if row["goid"] == 10)
    assert trace["source"] == "NT_PRSTATUS_RSP_RIP"
    assert trace["status"] == "top_frame_flag"
    assert [frame["function"] for frame in trace["frames"]] == [
        "main.spinner", "main.main.gowrap6", "runtime.goexit"]
    assert all(frame["source_location"]["status"] == "mapped" and
               frame["cfg_block"]["status"] == "static_block_location"
               for frame in trace["frames"])
    assert report["extended_core_analysis"]["frame_storage"]["summary"][
        "frames_examined"] == execution["summary"]["frames"]
    print(json.dumps({"status": "pass", "core_tid": link["core_tid"],
                      "goid": link["goid"], "m_curg_core_offset": offset,
                      "frames": [frame["function"] for frame in trace["frames"]],
                      "total_frames": execution["summary"]["frames"]},
                     indent=2))


if __name__ == "__main__":
    main()
