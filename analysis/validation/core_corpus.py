"""Run the analyzer against every distinct ELF Core under a workspace.

This is a regression runner, not an attack-specific fixture.  It chooses an
actual sibling PodDump manifest, groups byte-identical copies by SHA-256, and
retains an explicit result for samples that cannot enter the Core+manifest
pipeline.  The full per-Core JSON remains available for evidence inspection;
the small index is rewritten after each sample so interrupted runs are useful.

Example (PowerShell, from the repository root)::

    py -3.10 analysis/validation/core_corpus.py \
      --root C:/path/to/cores \
      --out C:/path/to/results
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def inventory(root: Path) -> list[dict]:
    """Hash all *.core files, grouping copies without relying on names."""
    groups: dict[str, list[Path]] = defaultdict(list)
    for core in sorted(root.rglob("*.core")):
        if core.is_file():
            groups[file_sha256(core)].append(core.resolve())
    records = []
    for digest, copies in groups.items():
        with_manifest = [path for path in copies
                         if (path.parent / "manifest.json").is_file()]
        chosen = with_manifest[0] if with_manifest else copies[0]
        manifest = (chosen.parent / "manifest.json") if with_manifest else None
        records.append({"sha256": digest, "bytes": chosen.stat().st_size,
                        "core": str(chosen),
                        "manifest": str(manifest) if manifest else None,
                        "copies": [str(path) for path in copies]})
    return sorted(records, key=lambda row: row["core"])


def summarize_report(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as handle:
        report = json.load(handle)
    extended = report.get("extended_core_analysis") or {}
    return {"status": report.get("status"),
            "reason": report.get("reason"),
            "elapsed_ms": report.get("elapsed_ms"),
            "timing_scope": report.get("timing_scope"),
            "profile": report.get("profile", {}).get("key"),
            "summary": report.get("summary"),
            "stages": report.get("stages"),
            "extended_status": extended.get("status"),
            "cfg": (extended.get("cfg") or {}).get("counts"),
            "line_mapped": (extended.get("line_table") or {}).get("mapped"),
            "line_queried": (extended.get("line_table") or {}).get("queried"),
            "execution": (extended.get("execution_context") or {}).get("summary"),
            "frame_storage": (extended.get("frame_storage") or {}).get("summary"),
            "waits": (extended.get("wait_objects") or {}).get("summary"),
            "origin": (report.get("executable_origin_index") or {}).get("counts")}


def run_one(row: dict, out: Path, cli: Path, timeout: int) -> dict:
    if row["manifest"] is None:
        return {**row, "status": "not_run_missing_sibling_manifest"}
    report_path = out / "reports" / f"{row['sha256'][:16]}.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, str(cli), "run", "--core", row["core"],
               "--manifest", row["manifest"], "--out", str(report_path)]
    started = time.perf_counter()
    try:
        process = subprocess.run(command, capture_output=True, text=True,
                                 timeout=timeout, check=False,
                                 env=os.environ.copy())
    except subprocess.TimeoutExpired:
        return {**row, "status": "runner_timeout", "timeout_seconds": timeout,
                "wall_ms": round((time.perf_counter() - started) * 1000, 3)}
    result = {**row, "exit_code": process.returncode,
              "wall_ms": round((time.perf_counter() - started) * 1000, 3),
              "report": str(report_path) if report_path.is_file() else None}
    if report_path.is_file():
        try:
            result.update(summarize_report(report_path))
        except (OSError, ValueError, TypeError) as exc:
            result["status"] = "invalid_report"
            result["reason"] = str(exc)
    else:
        result["status"] = "runner_failure"
    if process.returncode and result["status"] not in (
            "runtime_unconfirmed", "layout_unsupported"):
        result["stderr_tail"] = process.stderr[-2000:]
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--timeout-seconds", type=int, default=240)
    args = parser.parse_args()
    if args.timeout_seconds <= 0:
        parser.error("timeout must be positive")
    root, out = args.root.resolve(), args.out.resolve()
    if not root.is_dir():
        parser.error("root must exist")
    cli = (Path(__file__).resolve().parents[1] / "go127_pipeline" /
           "core_flow" / "kkudrok_go.py")
    out.mkdir(parents=True, exist_ok=True)
    rows = inventory(root)
    index_path = out / "corpus_index.json"
    results: list[dict] = []
    for number, row in enumerate(rows, 1):
        result = run_one(row, out, cli, args.timeout_seconds)
        results.append(result)
        index_path.write_text(json.dumps({"schema": "kkudrok-go127-corpus/1",
                                          "root": str(root),
                                          "total_unique_cores": len(rows),
                                          "processed": len(results),
                                          "results": results},
                                         indent=2, ensure_ascii=False),
                              encoding="utf-8")
        print(f"[{number}/{len(rows)}] {result['status']} "
              f"{Path(row['core']).name} {result.get('wall_ms', 0):.0f} ms",
              flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
