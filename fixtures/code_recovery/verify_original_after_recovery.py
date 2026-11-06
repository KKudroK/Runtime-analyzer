"""Post-recovery answer-key check; never used by recover_code.py.

Compare the already extracted app-function bytes to the original ELF text.
The original executable is opened only in this verification step.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct


def elf_loads(data):
    if data[:6] != b"\x7fELF\x02\x01":
        raise ValueError("Expected little-endian ELF64 executable")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    rows = []
    for index in range(phnum):
        off = phoff + index * phentsize
        kind, flags, file_offset, va, _, file_size, _ = struct.unpack_from(
            "<IIQQQQQ", data, off)
        if kind == 1:
            rows.append({"flags": flags, "file_offset": file_offset,
                         "va": va, "file_size": file_size})
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--original-executable", required=True, type=Path)
    ap.add_argument("--recovery", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    args = ap.parse_args()
    recovery = json.loads(args.recovery.read_text(encoding="utf-8"))
    if recovery.get("status") != "ok":
        raise ValueError("Recovery was not successful")
    original = args.original_executable.read_bytes()
    loads = elf_loads(original)
    rows = []
    for function in recovery["functions"]:
        if function["category"] != "application" or "extracted_binary" not in function:
            continue
        va, length = function["entry"], function["upper_bound_bytes"]
        containing = [segment for segment in loads if segment["flags"] & 1 and
                      segment["va"] <= va and
                      va + length <= segment["va"] + segment["file_size"]]
        if len(containing) != 1:
            raise ValueError(f"No unique executable PT_LOAD for {function['name']}")
        segment = containing[0]
        offset = segment["file_offset"] + va - segment["va"]
        binary = Path(function["extracted_binary"]).read_bytes()
        answer = original[offset:offset + length]
        rows.append({
            "name": function["name"], "entry": va, "length": length,
            "original_file_offset": offset,
            "bytes_equal": binary == answer,
            "recovered_sha256": hashlib.sha256(binary).hexdigest(),
            "original_sha256": hashlib.sha256(answer).hexdigest(),
        })
    result = {
        "schema": "go127-post-recovery-original-check/1",
        "purpose": "answer-key validation only",
        "original_executable_sha256": hashlib.sha256(original).hexdigest(),
        "function_count": len(rows),
        "matching_functions": sum(row["bytes_equal"] for row in rows),
        "matching_bytes": sum(row["length"] for row in rows if row["bytes_equal"]),
        "total_bytes": sum(row["length"] for row in rows),
        "functions": rows,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: result[k] for k in
                      ("function_count", "matching_functions", "matching_bytes", "total_bytes")}))
    if result["function_count"] == 0 or result["matching_functions"] != result["function_count"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
