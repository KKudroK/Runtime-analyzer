"""PodDump 수집물 결합: 한 Core와 manifest 항목, 그리고 같은 수집 안의 프로세스 관계.

이전의 inputs.py와 process_links.py를 합쳤다.

1. open_capture: Core 파일명과 manifest의 단일 프로세스 항목을 1:1로 묶는다.
   Core에 없는 페이지를 0으로 메워 읽거나, Pod 전체를 한 시점으로 보지 않는다.
2. index_process_links: 같은 manifest의 모든 Core에서 NT_PRSTATUS PID/PPID를
   읽어 부모 자식 관계를 만든다. exec.Cmd의 PID는 대상 PID 네임스페이스 값이라
   수집기가 NSpid를 기록했을 때만 host PID로 결합한다. 시각은 프로세스별이다.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from kkudrok_runtime_reader.core import CoreImage


@dataclass(frozen=True)
class CaptureContext:
    core_path: Path
    manifest_path: Path
    manifest: dict
    process: dict
    manifest_sha256: str
    core_sha256: str
    core_file_bytes: int

    @property
    def identity(self) -> dict:
        """PID만으로는 재사용을 구분할 수 없으므로 시작 tick도 함께 넘긴다."""
        return self.process["identity"]

    @property
    def interval_ns(self) -> list[int]:
        """시간은 프로세스별 정지 완료~수집 완료의 *구간*으로 저장한다."""
        details = self.process["details"]
        return [details["all_threads_stopped_ns"],
                details["capture_complete_ns"]]

    def coverage(self) -> dict:
        return self.process["details"].get("coverage", {})


def open_capture(core_path: Path, manifest_path: Path) -> CaptureContext:
    """파일명과 manifest의 단일 프로세스 항목을 1:1로 대응시킨다.

    PodDump는 같은 Pod의 프로세스를 각각 정지한다. 따라서 다른 Core의
    manifest 항목이나 타 프로세스 시각을 조용히 끌어오면 안 된다.
    """
    core_path = core_path.resolve()
    manifest_path = manifest_path.resolve()
    if not core_path.is_file():
        raise ValueError(f"Core does not exist: {core_path}")
    raw = manifest_path.read_bytes()
    manifest = json.loads(raw.decode("utf-8"))
    matches = [row for row in manifest.get("processes", [])
               if row.get("file") == core_path.name]
    if len(matches) != 1:
        raise ValueError("manifest must contain exactly one entry for this Core")
    process = matches[0]
    if process.get("status") != "complete":
        raise ValueError("matching process capture is incomplete")
    details = process.get("details", {})
    t0, t1 = details.get("all_threads_stopped_ns"), details.get("capture_complete_ns")
    if not isinstance(t0, int) or not isinstance(t1, int) or t0 > t1:
        raise ValueError("matching process has no valid capture interval")
    # manifest에는 이 Core의 해시가 기록되지 않을 수 있다. 읽는 파일 자체의
    # SHA-256을 남겨 분석 결과와 원본 수집물을 나중에 다시 묶을 수 있게 한다.
    digest = hashlib.sha256()
    with core_path.open("rb") as stream:
        for block in iter(lambda: stream.read(4 << 20), b""):
            digest.update(block)
    return CaptureContext(core_path, manifest_path, manifest, process,
                          hashlib.sha256(raw).hexdigest(), digest.hexdigest(),
                          core_path.stat().st_size)


def _host_pid(identity: dict) -> int | None:
    value = identity.get("host_pid", identity.get("pid"))
    return value if isinstance(value, int) and value > 0 else None


def _nspid(identity: dict) -> list[int] | None:
    value = identity.get("nspid")
    if (isinstance(value, list) and value and
            all(isinstance(pid, int) and pid > 0 for pid in value)):
        return value
    return None


def _process_note(core: CoreImage, host_pid: int) -> dict:
    """Use the leader's note; conflicting thread parent IDs fail closed."""
    threads = [row for row in core.threads if isinstance(row.get("tid"), int)]
    leader = next((row for row in threads if row["tid"] == host_pid), None)
    if leader is None:
        return {"status": "evidence_missing",
                "reason": "leader NT_PRSTATUS not present in stored Core"}
    ppid = leader.get("ppid")
    if not isinstance(ppid, int) or ppid < 0:
        return {"status": "evidence_missing",
                "reason": "leader NT_PRSTATUS has no valid parent PID"}
    conflicting = sorted({row.get("ppid") for row in threads
                          if isinstance(row.get("ppid"), int) and
                          row.get("ppid") != ppid})
    if conflicting:
        return {"status": "inconsistent", "reason":
                f"thread notes disagree about PPID: {conflicting}"}
    return {"status": "validated_note", "pid": host_pid, "ppid": ppid,
            "evidence": leader.get("pid_ppid_evidence") or leader.get("evidence")}


def index_process_links(manifest_path: Path, *, parent_core: str | None = None,
                        cmd_child_pid: int | None = None) -> dict:
    """Read complete Core files named in *one* manifest and return cautious edges.

    `cmd_child_pid` is a separately decoded exec.Cmd.Process.Pid and is not
    used to infer a host PID unless NSpid supplies the namespace mapping.
    Snapshot intervals belong to individual processes; an edge is a relation
    observed across those intervals, not an atomic Pod-wide event.
    """
    manifest_path = manifest_path.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    records = []
    seen_host_pids = set()
    for process in manifest.get("processes", []):
        if process.get("status") != "complete":
            continue
        filename = process.get("file")
        if not isinstance(filename, str) or Path(filename).name != filename:
            continue
        core_path = manifest_path.parent / filename
        identity = process.get("identity", {})
        host_pid = _host_pid(identity)
        if host_pid is None or host_pid in seen_host_pids:
            continue
        seen_host_pids.add(host_pid)
        details = process.get("details", {})
        interval = [details.get("all_threads_stopped_ns"),
                    details.get("capture_complete_ns")]
        if not core_path.is_file():
            note = {"status": "evidence_missing", "reason": "Core file absent"}
        else:
            with CoreImage(core_path) as core:
                note = _process_note(core, host_pid)
        records.append({"core": str(core_path), "file": filename,
                        "host_pid": host_pid,
                        "starttime_ticks": identity.get("starttime"),
                        "container_id": identity.get("container_id"),
                        "nspid": _nspid(identity),
                        "nspid_unavailable_reason": identity.get("nspid_unavailable_reason"),
                        "capture_interval_monotonic_ns": interval,
                        "nt_prstatus": note})
    by_pid = {row["host_pid"]: row for row in records}
    edges = []
    for child in records:
        note = child["nt_prstatus"]
        if note.get("status") != "validated_note":
            continue
        parent = by_pid.get(note["ppid"])
        if parent is None or parent["nt_prstatus"].get("status") != "validated_note":
            continue
        parent_interval = parent["capture_interval_monotonic_ns"]
        child_interval = child["capture_interval_monotonic_ns"]
        overlap = (all(isinstance(value, int) for value in
                       [*parent_interval, *child_interval]) and
                   max(parent_interval[0], child_interval[0]) <=
                   min(parent_interval[1], child_interval[1]))
        edges.append({
            "parent_host_pid": parent["host_pid"],
            "child_host_pid": child["host_pid"],
            "relation": "NT_PRSTATUS_parent_pid_matches_captured_leader",
            "status": ("host_parent_relation_with_overlapping_capture_intervals"
                       if overlap else "host_parent_pid_match_nonatomic"),
            "capture_intervals_overlap": overlap,
            "locations": [note["evidence"],
                          parent["nt_prstatus"].get("evidence")],
            "parent_capture_interval_monotonic_ns":
                parent["capture_interval_monotonic_ns"],
            "child_capture_interval_monotonic_ns":
                child["capture_interval_monotonic_ns"],
        })
    cmd_match = {"status": "not_requested"}
    if parent_core is not None and cmd_child_pid is not None:
        parent_name = Path(parent_core).name
        parent = next((row for row in records if row["file"] == parent_name), None)
        if parent is None:
            cmd_match = {"status": "evidence_missing",
                         "reason": "parent Core not found in manifest"}
        else:
            children = [row for row in records
                        if any(edge["parent_host_pid"] == parent["host_pid"] and
                               edge["child_host_pid"] == row["host_pid"]
                               for edge in edges)]
            # exec.Cmd.Process.Pid is seen from the *parent* namespace.
            # A child can enter a further descendant namespace, so taking
            # the last NSpid number would be wrong in that case.
            parent_nspid = parent["nspid"]
            level = len(parent_nspid) - 1 if parent_nspid else None
            mapping_valid = (level is not None and
                             parent_nspid[0] == parent["host_pid"])
            matches = [row for row in children
                       if mapping_valid and row["nspid"] and
                       len(row["nspid"]) > level and
                       row["nspid"][0] == row["host_pid"] and
                       row["nspid"][level] == cmd_child_pid]
            if len(matches) == 1:
                cmd_match = {"status": "namespace_pid_and_parent_matched",
                             "cmd_pid_in_target_namespace": cmd_child_pid,
                             "nspid_namespace_level": level,
                             "child_host_pid": matches[0]["host_pid"],
                             "child_core": matches[0]["core"]}
            elif len(matches) > 1:
                cmd_match = {"status": "ambiguous_namespace_pid",
                             "candidate_host_pids": [row["host_pid"] for row in matches]}
            else:
                cmd_match = {"status": "unconfirmed_namespace_mapping",
                             "cmd_pid_in_target_namespace": cmd_child_pid,
                             "host_child_candidates": [row["host_pid"] for row in children],
                             "reason": "no unique child Core with matching NSpid and parent edge"}
    return {"schema": "kkudrok-go127-process-links/1", "manifest": str(manifest_path),
            "atomicity": manifest.get("atomicity"), "processes": records,
            "parent_edges": edges, "exec_cmd_child_match": cmd_match,
            "limits": ["Parent edge comes from stored NT_PRSTATUS, not execution history.",
                       "Per-process Core capture intervals may differ.",
                       "exec.Cmd PID is not equated to host PID without NSpid."]}
