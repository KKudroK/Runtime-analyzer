"""Find Go string-header candidates in the bytes actually stored in an ELF Core.

A Go string value is two machine words: a pointer to bytes and a byte count.
The first two words of a Go ``[]byte`` slice have the same shape, however.
This reader checks both words, the target mapping and the target bytes.  It
does *not* infer the type or liveness of the enclosing heap slot.  The output
therefore says ``header_candidate`` rather than ``live_string_object``.

The scan covers readable, non-executable PT_LOADs.  It never fills a missing
Core range with zeros or reads the target filesystem.  String literals passed
using an instruction's immediate length may have no materialized header and
are outside this scan; a negative result is not proof of absence.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
import hashlib
import struct


def _section(address: int, modules: list[dict]) -> str:
    """Name only moduledata ranges whose boundaries have already been checked."""
    for module in modules:
        layout = module["layout"]
        for key, label in (("data_range", "go_data"), ("bss_range", "go_bss"),
                           ("type_descriptor_range", "go_type_descriptors"),
                           ("all_type_data_range", "go_type_data")):
            begin, end = layout[key]
            if begin <= address < end:
                return label
    return "unclassified"


def _valid_text(raw: bytes) -> str | None:
    """Apply an explicit display filter; binary Go strings are out of scope."""
    try:
        value = raw.decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None
    if not value or not any(not ch.isspace() for ch in value):
        return None
    printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in value)
    if printable * 10 < len(value) * 9:
        return None
    return value


def index_go_string_headers(core, modules: list[dict], *,
                            scan_budget_bytes: int = 512 << 20,
                            max_string_bytes: int = 4096,
                            max_results: int = 100000,
                            min_string_bytes: int = 4,
                            value_preview_chars: int = 512) -> dict:
    """Scan aligned (data-pointer, byte-count) pairs and retain validated text.

    All limits are part of the result.  Reaching a budget or result limit makes
    status ``partial``; it is never silently called a complete absence.  An
    apparent string is represented by two Core locations: the 16-byte header
    and the referenced bytes.  The latter can be in another PT_LOAD segment.
    """
    if core.bits != 64 or core.endian != "<" or core.machine != 62:
        raise ValueError("Go string-header scan requires Linux/amd64 LP64 Core")
    if not (0 < min_string_bytes <= max_string_bytes and scan_budget_bytes > 0
            and max_results > 0 and value_preview_chars > 0):
        raise ValueError("invalid Go string scan limits")

    # A cheap segment lookup precedes every Core read.  Most 16-byte windows
    # are not Go headers; checking the pointer interval first avoids millions
    # of random I/O calls.  PT_LOAD's filesz, not memsz, defines stored bytes.
    stored = sorted((s for s in core.loads if s["filesz"]), key=lambda s: s["va"])
    starts = [s["va"] for s in stored]

    def at(address: int) -> dict | None:
        index = bisect_right(starts, address) - 1
        if index < 0:
            return None
        segment = stored[index]
        return segment if address < segment["va"] + segment["filesz"] else None

    results: list[dict] = []
    scanned = 0
    aligned_windows = 0
    pointer_length_candidates = 0
    stopped_reason = None
    for segment in core.loads:
        # R=4, W=2, X=1 in ELF p_flags.  Excluding X avoids treating instruction
        # words as string headers, but does not imply every remaining word is a
        # Go object.  PT_LOAD with flags=0 is not assumed readable.
        if not segment["filesz"] or not segment["flags"] & 4 or segment["flags"] & 1:
            continue
        cursor = (-segment["va"]) & 7
        while cursor + 16 <= segment["filesz"]:
            if scanned >= scan_budget_bytes:
                stopped_reason = "scan_budget_reached"
                break
            # One extra 8-byte word lets a header start in the final word of
            # this chunk.  Advance by exactly the base chunk size afterward,
            # so a header is never counted twice.
            base_take = min(4 << 20, segment["filesz"] - cursor,
                            scan_budget_bytes - scanned)
            if base_take < 8:
                stopped_reason = "scan_budget_reached"
                break
            read_take = min(base_take + 8, segment["filesz"] - cursor)
            raw = core.read_offset(segment["offset"] + cursor, read_take)
            scanned += base_take
            base_limit = min(base_take, len(raw) - 15)
            for local in range(0, base_limit, 8):
                header_va = segment["va"] + cursor + local
                data_va, length = struct.unpack_from("<QQ", raw, local)
                aligned_windows += 1
                if not min_string_bytes <= length <= max_string_bytes:
                    continue
                data_segment = at(data_va)
                if data_segment is None:
                    continue
                if data_va + length > data_segment["va"] + data_segment["filesz"]:
                    # Reads across adjacent stored segments are legal, but
                    # missing pages cannot be bridged implicitly.
                    if not core.is_stored(data_va, length):
                        continue
                pointer_length_candidates += 1
                value_bytes = core.va(data_va, length)
                value = _valid_text(value_bytes)
                if value is None:
                    continue
                evidence = [
                    core.loc(va=header_va, length=16,
                             raw=raw[local:local + 16],
                             kind="Go_string_header_candidate"),
                    core.loc(va=data_va, length=length, raw=value_bytes,
                             kind="Go_string_backing_bytes"),
                ]
                results.append({
                    "header_va": header_va,
                    "data_va": data_va,
                    "byte_length": length,
                    "value_preview": value[:value_preview_chars],
                    "preview_truncated": len(value) > value_preview_chars,
                    "value_sha256": hashlib.sha256(value_bytes).hexdigest(),
                    "header_region": _section(header_va, modules),
                    "header_mapping_flags": segment["flags"],
                    "backing_region": _section(data_va, modules),
                    "backing_mapping_flags": data_segment["flags"],
                    "backing_writable": bool(data_segment["flags"] & 2),
                    "evidence": evidence,
                    "meaning": "validated printable pointer-length header candidate; "
                               "could also be the prefix of a []byte slice; "
                               "object type, allocation and execution unknown",
                })
                if len(results) >= max_results:
                    stopped_reason = "result_limit_reached"
                    break
            if stopped_reason:
                break
            cursor += base_take
            cursor = (cursor + 7) & ~7
        if stopped_reason:
            break

    counts = Counter("writable_backing" if row["backing_writable"]
                     else "read_only_backing" for row in results)
    return {
        "status": "partial" if stopped_reason else "complete",
        "stop_reason": stopped_reason,
        "counts": {
            "header_candidates": len(results),
            "writable_backing": counts["writable_backing"],
            "read_only_backing": counts["read_only_backing"],
            "pointer_length_candidates_before_text_filter": pointer_length_candidates,
            "aligned_windows_scanned": aligned_windows,
            "bytes_scanned": scanned,
        },
        "limits": {
            "scan_budget_bytes": scan_budget_bytes,
            "min_string_bytes": min_string_bytes,
            "max_string_bytes": max_string_bytes,
            "max_results": max_results,
            "value_preview_chars": value_preview_chars,
        },
        "rows": results,
        "interpretation_limits": [
            "A printable pointer-length pair may be a Go string or the prefix of a []byte slice; typed object and liveness are unknown.",
            "Writable backing is compatible with runtime construction but does not prove it.",
            "Instruction-embedded string literal pointers/lengths can have no stored header.",
            "Non-printable and longer Go strings are outside the display filter.",
        ],
    }
