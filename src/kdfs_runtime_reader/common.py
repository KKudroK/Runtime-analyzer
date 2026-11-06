"""Shared, runtime-independent observations and bounded format carving (U7).

Carved input is never evaluated, deserialized, imported, or executed. Format
matches are observations, not proof of malicious behavior or runtime identity.
"""
from collections import Counter
import ipaddress
import json
import pickletools
import re
import struct
from urllib.parse import urlsplit

VERSION = "common-observations/1"
ASCII = re.compile(rb"[\x20-\x7e]{6,512}")
URL = re.compile(rb"https?://[^\x00-\x20<>\"']{3,512}")
IP_PORT = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}:\d{1,5}(?!\d)")
KV = re.compile(rb"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{1,63})\s*[:=]\s*(?P<value>[^\x00\r\n]{1,256})")
HTTP = re.compile(rb"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^\r\n]{1,2048} HTTP/1\.[01]\r\n|HTTP/1\.[01] [1-5]\d\d[^\r\n]*\r\n")
MAGIC = re.compile(rb"\x80[\x02-\x05]|\xca\xfe\xba\xbe|\x1bLua|\x7fELF")


def _class_extent(raw):
    """Walk a Java class container without loading classes or interpreting code."""
    if len(raw) < 10:
        raise ValueError("truncated class header")
    minor, major, count = struct.unpack_from(">HHH", raw, 4)
    if not 45 <= major <= 100 or not 1 <= count <= 20000:
        raise ValueError("implausible class header")
    at, index = 10, 1

    def take(length):
        nonlocal at
        if length < 0 or at + length > len(raw):
            raise ValueError("truncated class field")
        start = at
        at += length
        return raw[start:at]

    def number():
        return int.from_bytes(take(2), "big")

    while index < count:
        tag = take(1)[0]
        if tag == 1:
            take(number())
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            take(4)
        elif tag in (5, 6):
            take(8)
            index += 1
        elif tag in (7, 8, 16, 19, 20):
            take(2)
        elif tag == 15:
            take(3)
        else:
            raise ValueError("invalid constant-pool tag")
        index += 1
    take(6)  # access_flags, this_class, super_class
    take(2 * number())

    def attributes():
        for _ in range(number()):
            take(2)
            take(int.from_bytes(take(4), "big"))

    for _ in range(2):  # fields and methods
        entries = number()
        for _ in range(entries):
            take(6)
            attributes()
    attributes()
    return at, {"major": major, "minor": minor, "constant_pool_entries": count}


def _elf_extent(raw):
    if len(raw) < 16 or raw[4] not in (1, 2) or raw[5] not in (1, 2):
        raise ValueError("invalid ELF identification")
    endian = "<" if raw[5] == 1 else ">"
    bits = 32 if raw[4] == 1 else 64
    fmt = endian + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    size = 16 + struct.calcsize(fmt)
    if len(raw) < size:
        raise ValueError("truncated ELF header")
    typ, machine, version, _, phoff, shoff, _, ehsize, phent, phnum, shent, shnum, _ = struct.unpack_from(fmt, raw, 16)
    if typ not in (1, 2, 3, 4) or version != 1 or ehsize < size or phnum > 1024 or shnum > 8192 or (shoff and not shnum):
        raise ValueError("invalid or extended ELF header")
    end = max(ehsize, phoff + phent * phnum, shoff + shent * shnum)
    phfmt = endian + ("IIIIIIII" if bits == 32 else "IIQQQQQQ")
    if phnum and phent < struct.calcsize(phfmt):
        raise ValueError("invalid ELF program-header size")
    for i in range(phnum):
        values = struct.unpack_from(phfmt, raw, phoff + i * phent)
        offset, filesz = (values[1], values[4]) if bits == 32 else (values[2], values[5])
        end = max(end, offset + filesz)
    shfmt = endian + ("IIIIIIIIII" if bits == 32 else "IIQQQQIIQQ")
    if shnum and shent < struct.calcsize(shfmt):
        raise ValueError("invalid ELF section-header size")
    for i in range(shnum):
        values = struct.unpack_from(shfmt, raw, shoff + i * shent)
        if values[1] != 8:  # SHT_NOBITS has no file payload
            end = max(end, values[4] + values[5])
    if end > len(raw):
        raise ValueError("truncated ELF file extent")
    return end, {"bits": bits, "machine": machine, "type": typ}


def _format(raw, kind):
    try:
        if kind == "pickle":
            count = 0
            for operation, _, position in pickletools.genops(raw):
                count += 1
                if count > 8192:
                    return None, "partial", {"reason": "opcode_budget"}
                if operation.name == "STOP":
                    return position + 1, "complete", {"protocol": raw[1], "opcodes": count,
                                                       "semantics": "syntactic stream, never deserialized"}
            return None, "partial", {"reason": "stop_not_found"}
        if kind == "java_class":
            extent, info = _class_extent(raw)
            return extent, "complete", info
        if kind == "elf":
            extent, info = _elf_extent(raw)
            return extent, "complete", dict(info, semantics="bounded file extent, not a runnable-image guarantee")
        if kind == "lua_bytecode":
            if len(raw) < 5 or raw[4] not in (0x50, 0x51, 0x52, 0x53, 0x54):
                return None, "partial", {"reason": "unrecognized_lua_header"}
            return None, "partial", {"version_byte": raw[4], "reason": "header_only_no_function_parser"}
    except (ValueError, OverflowError, IndexError, struct.error, UnicodeError, RecursionError) as exc:
        return None, "partial", {"reason": str(exc)[:200]}
    return None, "partial", {"reason": "unsupported_format"}


def _stored_prefix(core, address, limit):
    """Read only the current contiguous capture run, never across an unstored gap."""
    available = 0
    cursor = address
    for segment in sorted(core.loads, key=lambda row: row["va"]):
        start, stop = segment["va"], segment["va"] + segment["filesz"]
        if start <= cursor < stop:
            take = min(stop - cursor, limit - available)
            available += take
            cursor += take
        elif available and start > cursor:
            break
        if available >= limit:
            break
    return core.va(address, available) if available else b""


def collect_common(core, modules, options):
    maximum = options.common_max_scan_bytes
    counts, suppressed = Counter(), Counter()
    observations, seen = [], set()
    scanned, limited, candidates, decoder = 0, False, 0, json.JSONDecoder()
    carve_read_bytes, carve_budget = 0, min(maximum, 64 << 20)
    resident_headers = {m["base"] for m in modules if m.get("residency", {}).get("header_stored")}

    def payload_at(address, limit):
        nonlocal carve_read_bytes, limited
        if carve_read_bytes >= carve_budget:
            limited = True
            return b""
        payload = _stored_prefix(core, address, min(limit, carve_budget - carve_read_bytes))
        carve_read_bytes += len(payload)
        return payload

    def add(kind, address, raw, value=None, **details):
        key = (kind, address)
        if key in seen:
            return
        if len(observations) >= options.common_max_observations or counts[kind] >= options.common_max_per_kind:
            suppressed[kind] += 1
            return
        seen.add(key)
        evidence = core.loc(va=address, length=len(raw), raw=raw, kind="common_" + kind)
        module = next((m for m in modules if any(
            m.get("bias", m["base"]) + ph["va"] <= address < m.get("bias", m["base"]) + ph["va"] + ph["memsz"]
            for ph in m.get("phdrs", []) if ph["type"] == 1)), None)
        record = {"kind": kind, "module_base": module["base"] if module else None,
                  "value": value, "details": details, "evidence": evidence,
                  "interpretation": "observation_not_behavior_verdict"}
        observations.append(record)
        counts[kind] += 1

    for segment in core.loads:
        if not segment["filesz"]:
            continue
        at, carry = 0, b""
        while at < segment["filesz"]:
            take = min(1 << 20, segment["filesz"] - at, maximum - scanned)
            if take <= 0:
                limited = True
                break
            raw = core.va(segment["va"] + at, take)
            start = segment["va"] + at - len(carry)
            window = carry + raw
            scanned += take
            for match in ASCII.finditer(window):
                add("string", start + match.start(), match.group(), match.group().decode("ascii"))
            for match in URL.finditer(window):
                text = match.group().decode("ascii", "replace")
                try:
                    parsed = urlsplit(text)
                    if parsed.hostname:
                        add("endpoint", start + match.start(), match.group(), text,
                            host=parsed.hostname, port=parsed.port, protocol=parsed.scheme)
                except ValueError:
                    continue
            for match in IP_PORT.finditer(window):
                host, port = match.group().decode("ascii").rsplit(":", 1)
                try:
                    ipaddress.IPv4Address(host)
                    if 0 < int(port) <= 65535:
                        add("endpoint", start + match.start(), match.group(), match.group().decode("ascii"), host=host, port=int(port))
                except ValueError:
                    continue
            for match in KV.finditer(window):
                add("key_value", start + match.start(), match.group(),
                    {"key": match["key"].decode("ascii"), "value": match["value"].decode("ascii", "replace")})
            for match in HTTP.finditer(window):
                if candidates >= 256:
                    limited = True
                    break
                if counts["http"] >= options.common_max_per_kind or len(observations) >= options.common_max_observations:
                    suppressed["http"] += 1
                    continue
                candidates += 1
                address = start + match.start()
                payload = payload_at(address, options.common_max_carve_bytes)
                if not payload:
                    continue
                end = payload.find(b"\r\n\r\n")
                extent = end + 4 if end >= 0 else min(len(payload), 4096)
                add("http", address, payload[:extent], payload[:512].decode("ascii", "replace"),
                    completeness="complete_header" if end >= 0 else "partial", body_parsed=False)
            for match in MAGIC.finditer(window):
                if candidates >= 256:
                    limited = True
                    break
                address = start + match.start()
                if match.group() == b"\x7fELF" and address in resident_headers:
                    continue
                candidates += 1
                kind = {b"\xca\xfe\xba\xbe": "java_class", b"\x1bLua": "lua_bytecode", b"\x7fELF": "elf"}.get(match.group(), "pickle")
                payload = payload_at(address, options.common_max_carve_bytes)
                if not payload:
                    continue
                extent, completeness, detail = _format(payload, kind)
                add("carving_" + kind, address, payload[:extent or min(len(payload), 64)], None,
                    completeness=completeness, inspected_bytes=len(payload), **detail)
            # Bounded JSON candidates. A parse result is data only; no custom hooks.
            for match in re.finditer(rb"[\{\[]", window):
                if candidates >= 256:
                    break
                address = start + match.start()
                if ("json_candidate", address) in seen:
                    continue
                seen.add(("json_candidate", address))
                candidates += 1
                payload = payload_at(address, min(options.common_max_carve_bytes, 64 << 10))
                if not payload:
                    continue
                try:
                    text = payload.decode("utf-8", "surrogateescape")
                    obj, end = decoder.raw_decode(text)
                    if isinstance(obj, (dict, list)):
                        piece = text[:end].encode("utf-8", "surrogateescape")
                        piece.decode("utf-8")  # only the parsed prefix must be valid UTF-8
                        add("carving_json", address, piece, None, completeness="complete", container=type(obj).__name__)
                except (UnicodeError, ValueError, RecursionError):
                    pass
            carry = window[-512:]
            at += take
        if scanned >= maximum:
            limited = True
            break
    return {"version": VERSION, "observations": observations,
            "coverage": {"scanned_bytes": scanned, "available_stored_bytes": sum(s["filesz"] for s in core.loads),
                         "scan_limit_bytes": maximum, "limited": limited or bool(suppressed),
                         "counts": dict(counts), "suppressed": dict(suppressed), "format_candidates": candidates,
                         "additional_carve_read_bytes": carve_read_bytes, "additional_carve_budget_bytes": carve_budget},
            "payload_execution": False, "deserialization": False,
            "depth": "carving" if any(k.startswith("carving_") for k in counts) else "common"}
