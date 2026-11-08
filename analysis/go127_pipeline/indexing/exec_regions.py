"""Classify executable Core mappings without assuming malicious origin.

Go's function table covers Go text, not every mapped executable byte.  A
region outside that table may be a shared library, loader, trampoline, JIT or
injected code.  This index reports the gap and its available Core/NT_FILE
provenance; confirming VMA flags, backing object and Pod ownership requires
kernel evidence from LiME.
"""
from __future__ import annotations


def _overlaps(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(a < end and start < b for a, b in spans)


def index_executable_origins(core, recovery: dict, *, max_regions: int = 10000) -> dict:
    """Partition executable PT_LOADs at known Go text/NT_FILE boundaries.

    Preserve both `memsz` and `filesz`: an executable mapping whose bytes were
    omitted from a Core is not a clean mapping or a negative code finding.
    """
    if max_regions <= 0:
        raise ValueError("max_regions must be positive")
    text = sorted((int(m["minpc"]), int(m["maxpc"]))
                  for m in recovery.get("modules", [])
                  if int(m["minpc"]) < int(m["maxpc"]))
    envelopes = sorted((int(m["text"]), int(m["etext"]))
                       for m in recovery.get("modules", [])
                       if int(m["text"]) < int(m["etext"]))
    vdso = {row["value"] for row in core.auxv if row["key"] == 33}
    rows = []
    stopped = None
    for segment in core.loads:
        if not segment["flags"] & 1 or not segment["memsz"]:
            continue
        start, end = segment["va"], segment["va"] + segment["memsz"]
        boundaries = {start, end}
        for a, b in [*text, *envelopes]:
            if a < end and start < b:
                boundaries.update((max(start, a), min(end, b)))
        for mapping in core.mappings:
            a, b = mapping["start"], mapping["end"]
            if a < end and start < b:
                boundaries.update((max(start, a), min(end, b)))
        points = sorted(boundaries)
        for a, b in zip(points, points[1:]):
            if len(rows) >= max_regions:
                stopped = "region_limit_reached"
                break
            matching = [m for m in core.mappings
                        if m["start"] <= a and b <= m["end"]]
            paths = sorted({m["path"] for m in matching})
            # At a boundary, multiple path names are ambiguous.  Never pick
            # the first matching NT_FILE record as a confirmed source.
            path_state = ("ambiguous" if len(paths) > 1 else
                          "nt_file_path" if paths else
                          "not_in_nt_file" if core.mappings else
                          "nt_file_unavailable")
            memfd = any("memfd:" in path.lower() or "/memfd/" in path.lower()
                        for path in paths)
            stored_end = min(b, segment["va"] + segment["filesz"])
            stored_bytes = max(0, stored_end - a)
            go_text = _overlaps(a, b, text)
            go_envelope = _overlaps(a, b, envelopes)
            vdso_auxv = any(a <= base < b for base in vdso)
            if go_text:
                classification = "go_indexed_text"
            elif go_envelope:
                classification = "go_text_envelope_outside_ftab"
            elif vdso_auxv:
                classification = "vdso_from_auxv"
            elif paths:
                classification = "nt_file_mapped_executable_outside_go_text"
            else:
                classification = "unattributed_executable_candidate"
            rows.append({
                "start_va": a, "end_va": b, "size": b - a,
                "go_function_table_text": go_text,
                "go_text_envelope": go_envelope,
                "vdso_auxv_match": vdso_auxv,
                "writable_executable": bool(segment["flags"] & 2),
                "stored_bytes": stored_bytes,
                "stored_fraction": stored_bytes / (b - a),
                "path_status": path_state,
                "nt_file_paths": paths,
                "memfd_path_candidate": memfd,
                "classification": classification,
                "locations": ([core.loc(va=a, length=stored_bytes,
                                         kind="executable_Core_bytes")]
                              if stored_bytes else []) +
                             [m["evidence"] for m in matching],
                "limits": [
                    "PT_LOAD flags are process-Core metadata, not kernel VMA corroboration",
                    "NT_FILE path is a recorded mapping name, not proof of backing-file integrity",
                    "Unindexed executable bytes are not necessarily injected code",
                ],
            })
        if stopped:
            break
    return {"status": "partial" if stopped else "complete",
            "stop_reason": stopped, "rows": rows,
            "counts": {
                "executable_regions": len(rows),
                "unindexed_executable_regions": sum(not r["go_function_table_text"] for r in rows),
                "unattributed_executable_candidates": sum(
                    r["classification"] == "unattributed_executable_candidate" for r in rows),
                "writable_executable_regions": sum(r["writable_executable"] for r in rows),
                "memfd_path_candidates": sum(r["memfd_path_candidate"] for r in rows),
                "regions_without_stored_bytes": sum(r["stored_bytes"] == 0 for r in rows),
            },
            "kernel_correlation": {"status": "input_not_provided",
                                   "requires": ["LiME VMA flags/backing object", "process namespace and capture-time match"]}}
