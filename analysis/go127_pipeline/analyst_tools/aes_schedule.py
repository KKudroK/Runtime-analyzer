"""Cross-check an AES-256 key against captured raw and expanded-key bytes.

This is a narrow validation aid, not an automatic key finder.  The analyst
supplies a known 32-byte key obtained from a typed object; the Core is scanned
for identical raw bytes and for the complete FIPS-197 encryption key schedule.
The Go 1.27 amd64 AES blockExpanded layout starts with an 8-byte `rounds`
integer followed by `enc [60]uint32`.  A match to all 240 expanded bytes and
rounds==14 supports an AES-256 schedule interpretation.  It does not prove
which invocation created the block or whether it remains reachable.
"""
from __future__ import annotations

import hashlib
import struct


def _gf_mul(a: int, b: int) -> int:
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        high = a & 0x80
        a = (a << 1) & 0xff
        if high:
            a ^= 0x1b
        b >>= 1
    return result


def _sbox(value: int) -> int:
    # Multiplicative inverse in GF(2^8), then the AES affine transform.
    inverse = 0
    if value:
        inverse = 1
        for _ in range(254):
            inverse = _gf_mul(inverse, value)
    out = inverse
    for shift in (1, 2, 3, 4):
        out ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xff
    return out ^ 0x63


def expand_aes256_key(key: bytes) -> bytes:
    """Return the 60 big-endian words of the standard AES-256 enc schedule."""
    if len(key) != 32:
        raise ValueError("AES-256 key must contain exactly 32 bytes")
    words = [bytearray(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for index in range(8, 60):
        previous = bytearray(words[index - 1])
        if index % 8 == 0:
            previous = previous[1:] + previous[:1]
            previous = bytearray(_sbox(byte) for byte in previous)
            previous[0] ^= rcon
            rcon = _gf_mul(rcon, 2)
        elif index % 8 == 4:
            previous = bytearray(_sbox(byte) for byte in previous)
        words.append(bytearray(a ^ b for a, b in zip(words[index - 8], previous)))
    return b"".join(words)


def check_aes256_key_copies(core, key: bytes, *, scan_budget: int = 512 << 20,
                            max_matches: int = 128) -> dict:
    """Report raw-key occurrences and confirmed enc schedules in stored Core.

    A 32-byte hit alone stays `unclassified_raw_match`.  We only label a hit
    `aes256_enc_schedule_match` if the previous qword is 14 and all 240
    schedule bytes equal the independently computed AES expansion.
    """
    if len(key) != 32 or scan_budget <= 0 or max_matches <= 0:
        raise ValueError("expected 32-byte key and positive scan limits")
    schedule = expand_aes256_key(key)
    rows, seen = [], set()
    for _offset, base_va, chunk in core.scan_chunks(
            budget=scan_budget, overlap=256, chunk_size=1 << 20):
        at = chunk.find(key)
        while at >= 0:
            va = base_va + at
            if va not in seen:
                seen.add(va)
                matched = False
                if (va >= 8 and core.is_stored(va - 8, 8) and
                        core.is_stored(va, len(schedule))):
                    rounds = struct.unpack("<Q", core.va(va - 8, 8))[0]
                    matched = rounds == 14 and core.va(va, len(schedule)) == schedule
                rows.append({
                    "va": va,
                    "status": ("aes256_enc_schedule_match" if matched
                               else "unclassified_raw_match"),
                    "locations": ([core.loc(va=va - 8, length=8,
                                             kind="Go127_AES_round_count"),
                                   core.loc(va=va, length=len(schedule),
                                            kind="Go127_AES256_expanded_enc")]
                                  if matched else
                                  [core.loc(va=va, length=32, raw=key,
                                            kind="Go127_raw_key_byte_match")]),
                })
                if len(rows) >= max_matches:
                    return {"status": "match_limit_reached",
                            "key_sha256": hashlib.sha256(key).hexdigest(),
                            "matches": rows}
            at = chunk.find(key, at + 1)
    return {"status": "scan_complete_within_budget",
            "key_sha256": hashlib.sha256(key).hexdigest(),
            "matches": rows,
            "limits": ["Raw 32-byte equality alone does not identify object type.",
                       "A schedule match does not establish reachability or past execution.",
                       "Only stored bytes in the configured scan budget were inspected."]}
