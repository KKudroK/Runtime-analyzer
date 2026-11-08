"""Bounded format carving from bytes *actually stored* in a process Core.

Matches are location-bearing byte candidates, not typed Go values, network
connections or evidence that the process used a found address.  The scanner
does not read the original executable or infer bytes omitted by PodDump.
Its overlap covers tokens up to MAX_TOKEN_BYTES across chunk boundaries.
"""
from __future__ import annotations

import base64
from collections import Counter
import ipaddress
import re
from urllib.parse import urlsplit


MAX_TOKEN_BYTES = 64 << 10
CHUNK_BYTES = 1 << 20
OVERLAP_BYTES = MAX_TOKEN_BYTES + 128
URL = re.compile(rb"(?<![A-Za-z0-9+.-])(?:https?|wss?|ftp)://[A-Za-z0-9._~%!$&'()*+,;=:@\[\]-]{1,2048}(?:/[A-Za-z0-9._~%!$&'()*+,;=:@/?#\[\]-]{0,2048})?", re.I)
IP_PORT = re.compile(rb"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{1,5}(?![0-9])")
DOMAIN = re.compile(rb"(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9_.-])")
PEM_BEGIN = re.compile(rb"-----BEGIN ([A-Z0-9 ][A-Z0-9 ]{0,62})-----")
BASE64_BODY = re.compile(rb"[A-Za-z0-9+/=\r\n]+\Z")


def _clean_url(raw: bytes) -> str | None:
    try:
        value = raw.decode("ascii")
        parts = urlsplit(value)
        if not parts.hostname or not parts.scheme or any(ord(c) < 33 for c in value):
            return None
        # urlsplit accepts malformed ports until the property is accessed.
        if parts.port is not None and not 1 <= parts.port <= 65535:
            return None
        return value
    except (UnicodeDecodeError, ValueError):
        return None


def _clean_ip_port(raw: bytes) -> str | None:
    try:
        host, port_text = raw.decode("ascii").rsplit(":", 1)
        host = str(ipaddress.IPv4Address(host))
        port = int(port_text)
        return f"{host}:{port}" if 1 <= port <= 65535 else None
    except (UnicodeDecodeError, ValueError):
        return None


def _clean_domain(raw: bytes) -> str | None:
    try:
        value = raw.decode("ascii").lower()
    except UnicodeDecodeError:
        return None
    return value if len(value) <= 253 and not value.endswith("-") else None


def _pem_matches(raw: bytes):
    """Yield complete, syntactically valid PEM envelopes only."""
    for begin in PEM_BEGIN.finditer(raw):
        label = begin.group(1)
        trailer = b"-----END " + label + b"-----"
        end_start = raw.find(trailer, begin.end(), begin.start() + MAX_TOKEN_BYTES)
        if end_start < 0:
            continue
        body = raw[begin.end():end_start].strip()
        compact = re.sub(rb"\s+", b"", body)
        if not compact or not BASE64_BODY.fullmatch(body) or len(compact) % 4:
            continue
        try:
            base64.b64decode(compact, validate=True)
        except (ValueError, base64.binascii.Error):
            continue
        yield begin.start(), end_start + len(trailer), label.decode("ascii")


def index_carved_formats(core, *, scan_budget_bytes: int = 128 << 20,
                         max_results: int = 4000,
                         max_per_kind: dict[str, int] | None = None,
                         chunk_bytes: int = CHUNK_BYTES) -> dict:
    """Scan readable stored PT_LOAD bytes, preserving limits and source VAs.

    The result is partial whenever the byte or result budget stops the scan.
    Deduplication is by (kind, VA), never by value, because two copies have
    distinct evidentiary locations.  A missing region is never treated as a
    negative match.  PEMs exceeding 64 KiB are outside this bounded path.
    """
    if scan_budget_bytes <= 0 or max_results <= 0 or chunk_bytes <= OVERLAP_BYTES:
        raise ValueError("invalid format-carving limits")
    quotas = (max_per_kind or {"url": max(1, max_results // 4),
                               "ip_port": max(1, max_results // 4),
                               "domain": max(1, max_results // 8),
                               "pem": max(1, max_results // 8)})
    if set(quotas) != {"url", "ip_port", "domain", "pem"} or any(
            not isinstance(value, int) or value <= 0 for value in quotas.values()):
        raise ValueError("max_per_kind must give positive caps for all formats")
    rows: list[dict] = []
    seen: set[tuple[str, int]] = set()
    counts: Counter[str] = Counter()
    truncated_kinds: set[str] = set()
    scanned = 0  # eligible token-start bytes, excluding overlap re-reads
    bytes_read = 0
    stopped = None
    for segment in core.loads:
        if not segment["flags"] & 4 or not segment["filesz"]:
            continue
        if scanned >= scan_budget_bytes:
            stopped = "scan_budget_reached"
            break
        cursor = 0
        while cursor < segment["filesz"]:
            if scanned >= scan_budget_bytes:
                stopped = "scan_budget_reached"
                break
            base = min(chunk_bytes - OVERLAP_BYTES,
                       segment["filesz"] - cursor,
                       scan_budget_bytes - scanned)
            if base <= 0:
                stopped = "scan_budget_reached"
                break
            take = min(base + OVERLAP_BYTES, segment["filesz"] - cursor)
            raw = core.read_offset(segment["offset"] + cursor, take)
            scanned += base
            bytes_read += len(raw)
            candidates = []
            for kind, pattern, parser in (
                    ("url", URL, _clean_url),
                    ("ip_port", IP_PORT, _clean_ip_port),
                    ("domain", DOMAIN, _clean_domain)):
                for match in pattern.finditer(raw):
                    if match.start() < base:
                        value = parser(match.group())
                        if value is not None:
                            candidates.append((match.start(), match.end(), kind, value))
            for begin, end, label in _pem_matches(raw):
                if begin < base:
                    candidates.append((begin, end, "pem", label))
            for start, end, kind, value in sorted(candidates):
                va = segment["va"] + cursor + start
                key = (kind, va)
                if key in seen:
                    continue
                if counts[kind] >= quotas[kind]:
                    # A noisy category must not prevent later URL/IP/PEM
                    # candidates from other Core regions being considered.
                    truncated_kinds.add(kind)
                    continue
                seen.add(key)
                match_bytes = raw[start:end]
                rows.append({
                    "kind": kind, "va": va, "length": len(match_bytes),
                    "value_preview": value[:256],
                    "value_truncated": len(value) > 256,
                    "mapping_flags": segment["flags"],
                    "evidence": core.loc(va=va, length=len(match_bytes),
                                         raw=match_bytes,
                                         kind=f"carved_{kind}_bytes"),
                    "meaning": "byte-format candidate only; type, liveness and use unconfirmed",
                })
                counts[kind] += 1
                if len(rows) >= max_results:
                    stopped = "result_limit_reached"
                    break
            if stopped:
                break
            cursor += base
        if stopped:
            break
    return {"status": "partial" if stopped or truncated_kinds else "complete",
            "stop_reason": stopped or ("per_kind_result_limit" if truncated_kinds else None),
            "rows": rows, "counts": dict(counts),
            "truncated_kinds": sorted(truncated_kinds),
            "eligible_start_bytes_scanned": scanned,
            "bytes_read_including_overlap": bytes_read,
            "bytes_scanned": scanned,
            "limits": {"scan_budget_bytes": scan_budget_bytes,
                       "max_results": max_results,
                       "max_per_kind": quotas,
                       "max_token_bytes": MAX_TOKEN_BYTES,
                       "budget_meaning": "eligible candidate start bytes; overlap reads are reported separately"},
            "interpretation_limits": [
                "Byte-format matches do not establish Go type, use or network activity.",
                "Omitted Core ranges and PEM envelopes longer than 64 KiB are not scanned.",
                "A partial scan or category cap cannot support an absence claim.",
            ]}
