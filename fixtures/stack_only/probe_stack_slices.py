"""Find slice-shaped triples in validated parked Go goroutine stacks.

Reads only the PodDump Core and the independent allgs/frame index. It does
not know fixture source, the expected canary, logs, or the original binary.
These are *candidates* because a 24-byte shape alone cannot prove the static
Go type, slot liveness, or a function argument association.
"""

from __future__ import annotations

import json
from pathlib import Path
import struct
import sys


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
sys.path.insert(0, str(PROJECT / "src"))

from kdfs_runtime_reader.core import CoreImage  # noqa: E402


def main() -> None:
    run = HERE / "captures" / "run02"
    report = json.loads((run / "goroutines.json").read_text(encoding="utf-8"))
    if report["status"] != "validated_go127_allgs":
        raise ValueError("goroutine index did not validate")
    core_path = run / "capture" / "2601_118722.core"
    candidates = []

    with CoreImage(core_path) as core:
        for g in report["goroutines"]:
            # For parked goroutines, sched.sp is the saved active stack start.
            lo = max(g["stack"]["lo"], g["sched"]["sp"])
            hi = g["stack"]["hi"]
            if hi <= lo or not core.is_stored(lo, hi - lo):
                continue
            stack = core.va(lo, hi - lo)
            aligned = (lo + 7) & ~7
            for va in range(aligned, hi - 23, 8):
                at = va - lo
                data_va, length, capacity = struct.unpack_from("<QQQ", stack, at)
                if not (8 <= length <= capacity <= 1 << 20):
                    continue
                if not core.is_stored(data_va, length):
                    continue
                # The first 64 bytes are enough for a ranked inspection view;
                # the full value remains available at the recorded VA/length.
                sample = core.va(data_va, min(length, 64))
                printable = sum(32 <= byte < 127 for byte in sample)
                candidates.append({
                    "goid": g["goid"],
                    "status": g["status"],
                    "wait_reason": g["wait_reason"],
                    "frame_functions": [f["function"] for f in g["frames"]],
                    "stack_slot_va": va,
                    "stack_slot_core_offset": core.loc(va=va, length=24)["file_offset"],
                    "data_va": data_va,
                    "data_core_offset": core.loc(va=data_va, length=min(length, 64))["file_offset"],
                    "length": length,
                    "capacity": capacity,
                    "sample_hex": sample.hex(),
                    "sample_ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in sample),
                    "sample_printable_ratio": round(printable / len(sample), 3),
                    "status_label": "slice_shaped_candidate_untyped",
                })

    # A sort makes human review easier; it does not change evidence status.
    candidates.sort(key=lambda x: (-x["sample_printable_ratio"], x["goid"], x["stack_slot_va"]))
    result = {
        "schema": "kdfs-go127-stack-slice-candidates/1",
        "input": "PodDump Core + independently validated goroutine index",
        "candidate_count": len(candidates),
        "candidates": candidates,
        "limits": [
            "Shape and stored bytes do not prove a live Go []byte or static type.",
            "No argument/variable names or exact frame-slot map were recovered.",
            "No past execution, allocation status or full reachability is inferred.",
        ],
    }
    out = run / "stack_slice_candidates.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"candidate_count": len(candidates), "out": str(out)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
