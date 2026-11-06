"""Posthoc ground-truth check for the stack-only Go fixture.

This script is *not* an analyzer: it uses the known canary from ground_truth.json
to verify that the independently indexed parked goroutine stack contains a
pointer to those Core bytes. The original executable and source are never used
to locate the goroutine or memory address.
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
    core_path = run / "capture" / "2601_118722.core"
    goroutine_report = json.loads((run / "goroutines.json").read_text(encoding="utf-8"))
    truth = json.loads((HERE / "ground_truth.json").read_text(encoding="utf-8"))
    # Ground truth is consulted only here, after the standalone index was run.
    canary = truth["expected_payload_utf8"].encode("ascii")

    if goroutine_report["status"] != "validated_go127_allgs":
        raise ValueError("independent goroutine index did not validate")

    matches = []
    stack_refs = []
    with CoreImage(core_path) as core:
        for segment in core.loads:
            if not segment["filesz"]:
                continue
            raw = core.read_offset(segment["offset"], segment["filesz"])
            at = raw.find(canary)
            while at >= 0:
                va = segment["va"] + at
                matches.append({
                    "va": va,
                    "core_offset": segment["offset"] + at,
                    "segment_index": segment["index"],
                    "segment_flags": segment["flags"],
                })
                at = raw.find(canary, at + 1)

        for g in goroutine_report["goroutines"]:
            lo, hi = g["stack"]["lo"], g["stack"]["hi"]
            if not core.is_stored(lo, hi - lo):
                continue
            raw = core.va(lo, hi - lo)
            for match in matches:
                needle = struct.pack("<Q", match["va"])
                at = raw.find(needle)
                while at >= 0:
                    ref_va = lo + at
                    next_words = []
                    for delta in (8, 16):
                        if at + delta + 8 <= len(raw):
                            next_words.append(struct.unpack_from("<Q", raw, at + delta)[0])
                    stack_refs.append({
                        "goid": g["goid"],
                        "status": g["status"],
                        "wait_reason": g["wait_reason"],
                        "frame_functions": [f["function"] for f in g["frames"]],
                        "reference_va": ref_va,
                        "reference_core_offset": core.loc(va=ref_va, length=8)["file_offset"],
                        "target_va": match["va"],
                        "following_words": next_words,
                        "expected_length": len(canary),
                    })
                    at = raw.find(needle, at + 1)

    result = {
        "method": "posthoc canary byte and goroutine-stack pointer check",
        "independent_goroutine_index_status": goroutine_report["status"],
        "indexed_goroutines": goroutine_report["count"],
        "canary_matches_in_core": matches,
        "stack_references": stack_refs,
        "pass": len(matches) == 1 and any(
            "main.holdPayload" in r["frame_functions"]
            and r["wait_reason"] == "chan receive"
            for r in stack_refs
        ),
        "limits": [
            "This check knows the canary and therefore validates rather than discovers it.",
            "A stack pointer and parked frame prove an extant reference at dump time, not past execution or semantic maliciousness.",
            "Go allocator state and full reachability were not reconstructed.",
        ],
    }
    out = run / "stack_reference_verification.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"pass": result["pass"], "matches": len(matches),
                      "stack_refs": len(stack_refs), "out": str(out)}, ensure_ascii=False))
    if not result["pass"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
