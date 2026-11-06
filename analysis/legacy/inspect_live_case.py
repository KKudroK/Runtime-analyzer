"""Inspect this fixture's retained Go heap object using Core bytes only.

The root and field offsets were inferred from the recovered machine code.
This is an experiment-specific layout decoder, not a generic Go heap walker.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from kdfs_runtime_reader.core import CoreImage

MASK64 = (1 << 64) - 1


def u64(core, address):
    return struct.unpack("<Q", core.va(address, 8))[0]


def evidence(core, address, length, kind):
    raw = core.va(address, length)
    return core.loc(va=address, length=length, raw=raw, kind=kind)


def go_string(core, address, kind):
    pointer, length = struct.unpack("<QQ", core.va(address, 16))
    if length > 4096:
        raise ValueError(f"Implausible {kind} string length")
    raw = core.va(pointer, length)
    return {"text": raw.decode("utf-8", "replace"), "bytes": length,
            "header_evidence": evidence(core, address, 16, f"{kind}_header"),
            "data_evidence": evidence(core, pointer, length, f"{kind}_bytes")}


def go_slice(core, address, limit, kind):
    pointer, length, capacity = struct.unpack("<QQQ", core.va(address, 24))
    if length > capacity or length > limit:
        raise ValueError(f"Implausible {kind} slice length/capacity")
    return pointer, length, {
        "length": length, "capacity": capacity,
        "header_evidence": evidence(core, address, 24, f"{kind}_header"),
    }


def transformed(data, salt):
    result = bytearray()
    for index, item in enumerate(data):
        value = item ^ ((salt + 17 * index) & 0xff)
        result.append(((value << 3) | (value >> 5)) & 0xff)
    return bytes(result)


def digest(data):
    state = 0xcbf29ce484222325
    for index, item in enumerate(data):
        state ^= item + (index & 7)
        state = state * 0x100000001b3 & MASK64
        state ^= state >> 29
    return state


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--core", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--root-va", default="0x580680")
    args = ap.parse_args()
    root_va = int(args.root_va, 0)
    with CoreImage(args.core) as core:
        object_va = u64(core, root_va)
        if not object_va or not core.is_stored(object_va, 0x61):
            raise ValueError("Retained object is not stored in Core")
        label = go_string(core, object_va, "label")
        payload = go_string(core, object_va + 0x10, "input")
        salt = core.va(object_va + 0x20, 1)[0]
        encoded_va, encoded_len, encoded = go_slice(
            core, object_va + 0x28, 4096, "encoded")
        encoded_raw = core.va(encoded_va, encoded_len)
        encoded["data_evidence"] = evidence(
            core, encoded_va, encoded_len, "encoded_bytes")
        block_array_va, block_count, blocks = go_slice(
            core, object_va + 0x40, 256, "blocks")
        pieces = []
        for index in range(block_count):
            pointer, length, entry = go_slice(
                core, block_array_va + index * 24, 4096, f"block_{index}")
            raw = core.va(pointer, length)
            entry["data_evidence"] = evidence(
                core, pointer, length, f"block_{index}_bytes")
            pieces.append((raw, entry))
        blocks["items"] = [item for _, item in pieces]
        stored_digest = u64(core, object_va + 0x58)
        verified = core.va(object_va + 0x60, 1)[0]
        result = {
            "schema": "go127-fixture-live-object/1",
            "method": "global root and field offsets inferred from recovered Core machine code",
            "limitations": "Fixture-specific offsets; does not decode arbitrary Go structs",
            "target_inputs_opened": [str(args.core.resolve())],
            "uses_source": False, "uses_original_executable": False,
            "root": {"slot_va": root_va, "object_va": object_va,
                     "slot_evidence": evidence(core, root_va, 8, "retained_global_pointer"),
                     "object_evidence": evidence(core, object_va, 0x61, "retained_object")},
            "label": label, "input": payload,
            "salt": {"value": salt,
                     "evidence": evidence(core, object_va + 0x20, 1, "salt_byte")},
            "encoded": encoded,
            "blocks": blocks,
            "digest": {"value": stored_digest,
                       "evidence": evidence(core, object_va + 0x58, 8, "digest_u64")},
            "verified": {"value": verified,
                         "evidence": evidence(core, object_va + 0x60, 1, "verified_byte")},
            "checks": {
                "transform_matches_encoded": transformed(
                    payload["text"].encode("utf-8"), salt) == encoded_raw,
                "checksum_matches_stored": digest(encoded_raw) == stored_digest,
                "joined_blocks_match_encoded": b"".join(raw for raw, _ in pieces) == encoded_raw,
            },
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({
        "object_va": object_va, "label": label["text"],
        "input": payload["text"], "salt": salt,
        "encoded_bytes": encoded_len, "blocks": block_count,
        "digest": f"0x{stored_digest:016x}", "verified": verified,
        "checks": result["checks"],
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
