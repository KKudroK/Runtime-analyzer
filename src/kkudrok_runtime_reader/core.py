"""Read captured ELF Core bytes without consulting the original process or files.

The memory size of a PT_LOAD is not its captured size.  ``va()`` only traverses
stored ranges; omitted pages are never materialised as zero-filled memory.
"""
from __future__ import annotations

from bisect import bisect_right
import hashlib
from pathlib import Path
import struct
from typing import Iterator


class CoreFormatError(ValueError):
    """The input cannot be interpreted safely as the supported ELF Core format."""


class MissingMemoryError(ValueError):
    """A requested virtual range was not captured in this Core."""

    def __init__(self, address: int, length: int):
        self.address, self.length = address, length
        super().__init__(f"captured bytes missing at 0x{address:x} ({length} byte(s))")


_X64_REGISTERS = (
    "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi "
    "orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs"
).split()
_A64_REGISTERS = [f"x{i}" for i in range(31)] + ["sp", "pc", "pstate"]


def _text(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def iter_notes(raw: bytes, endian: str) -> Iterator[tuple[bytes, int, bytes, int]]:
    """Yield owner, type, descriptor, descriptor offset; reject truncated notes."""
    cursor = 0
    while cursor + 12 <= len(raw):
        name_size, descriptor_size, note_type = struct.unpack_from(endian + "III", raw, cursor)
        name_at = cursor + 12
        descriptor_at = name_at + ((name_size + 3) & ~3)
        end = descriptor_at + ((descriptor_size + 3) & ~3)
        if end > len(raw):
            raise CoreFormatError("truncated ELF note")
        yield raw[name_at:name_at + name_size].rstrip(b"\0"), note_type, raw[descriptor_at:descriptor_at + descriptor_size], descriptor_at
        cursor = end
    if any(raw[cursor:]):
        raise CoreFormatError("incomplete trailing ELF note")


class CoreImage:
    """A bounded, read-only ELF32/64 Core with indexed stored virtual ranges.

    Endianness is ``'<'`` or ``'>'`` for compatibility with ``struct``.  Linux
    NT_FILE is supported in both word sizes.  Register and process-name notes
    currently cover Linux amd64 and arm64 LP64 only; other ABIs remain explicit.
    A file truncated inside a data segment remains readable where bytes exist;
    truncated mandatory ELF headers/program headers raise ``CoreFormatError``.
    """

    def __init__(self, path: str | Path, max_note_bytes: int = 64 << 20,
                 max_program_headers: int = 65534, max_file_mappings: int = 262144):
        if max_note_bytes < 0 or max_program_headers < 0 or max_file_mappings < 0:
            raise ValueError("reader limits must be nonnegative")
        self.path = Path(path).resolve()
        self.file = self.path.open("rb")
        self.size = self.path.stat().st_size
        self.bytes_read = self.calls = 0
        self.warnings: list[str] = []
        self.mappings: list[dict] = []
        self.psinfo: list[dict] = []
        self.threads: list[dict] = []
        self.auxv: list[dict] = []
        self.notes: list[dict] = []
        self.modules = None
        self.max_file_mappings = max_file_mappings
        try:
            self._parse_headers(max_program_headers)
            self._index_ranges()
            self._parse_notes(max_note_bytes)
        except BaseException:
            self.file.close()
            raise

    def __enter__(self) -> "CoreImage":
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def close(self) -> None:
        self.file.close()

    def _parse_headers(self, maximum: int) -> None:
        ident = self.read_offset(0, 16)
        if ident[:4] != b"\x7fELF" or ident[4] not in (1, 2) or ident[5] not in (1, 2):
            raise CoreFormatError("ELF32/64 with a supported byte order is required")
        self.bits = 32 if ident[4] == 1 else 64
        self.endian = "<" if ident[5] == 1 else ">"
        self.word = self.bits // 8
        self.wfmt = self.endian + ("I" if self.bits == 32 else "Q")
        header_format = self.endian + ("HHIIIIIHHHHHH" if self.bits == 32 else "HHIQQQIHHHHHH")
        header = struct.unpack(header_format, self.read_offset(16, struct.calcsize(header_format)))
        kind, self.machine, version, _, phoff, _, _, header_size, entry_size, count, _, _, _ = header
        expected_header = 52 if self.bits == 32 else 64
        if kind != 4 or version != 1 or header_size < expected_header:
            raise CoreFormatError("ET_CORE version 1 and a complete ELF header are required")
        if count == 65535 or count > maximum:
            raise CoreFormatError("extended or excessive program-header count is unsupported")
        ph_format = self.endian + ("IIIIIIII" if self.bits == 32 else "IIQQQQQQ")
        if entry_size < struct.calcsize(ph_format):
            raise CoreFormatError("program-header entry is too small")
        if count and (phoff < expected_header or entry_size * count > 64 << 20):
            raise CoreFormatError("invalid or excessive program-header table")
        raw = self.read_offset(phoff, entry_size * count)
        self.segments: list[dict] = []
        for index in range(count):
            values = struct.unpack_from(ph_format, raw, entry_size * index)
            if self.bits == 32:
                typ, offset, address, _, file_size, memory_size, flags, alignment = values
            else:
                typ, flags, offset, address, _, file_size, memory_size, alignment = values
            if typ == 1 and file_size > memory_size:
                raise CoreFormatError("PT_LOAD file size exceeds memory size")
            if typ == 1 and address + memory_size > 1 << self.bits:
                raise CoreFormatError("PT_LOAD virtual range overflows its address width")
            stored_size = min(file_size, max(0, self.size - offset))
            if stored_size != file_size:
                self.warnings.append(f"segment {index} truncated: declared {file_size}, stored {stored_size}")
            self.segments.append(dict(index=index, type=typ, offset=offset, va=address,
                                      filesz=stored_size, declared_filesz=file_size,
                                      memsz=memory_size, flags=flags, align=alignment))
        self.loads = [segment for segment in self.segments if segment["type"] == 1]

    def _index_ranges(self) -> None:
        self._stored_ranges = sorted((s for s in self.loads if s["filesz"]), key=lambda s: s["va"])
        if any(a["va"] + a["filesz"] > b["va"] for a, b in zip(self._stored_ranges, self._stored_ranges[1:])):
            raise CoreFormatError("overlapping stored PT_LOAD ranges are ambiguous")
        self._range_starts = [s["va"] for s in self._stored_ranges]

    def _stored_segment(self, address: int) -> dict | None:
        index = bisect_right(self._range_starts, address) - 1
        if index >= 0:
            segment = self._stored_ranges[index]
            if address < segment["va"] + segment["filesz"]:
                return segment
        return None

    def is_stored(self, address: int | None, length: int = 1) -> bool:
        if address is None or address < 0 or length < 0:
            return False
        cursor, remaining = address, length
        while remaining:
            segment = self._stored_segment(cursor)
            if segment is None:
                return False
            take = min(remaining, segment["va"] + segment["filesz"] - cursor)
            cursor += take
            remaining -= take
        return True

    def stored_intersections(self, start: int, end: int) -> list[tuple[int, int]]:
        """Return disjoint captured intersections; does not read content."""
        return [(max(start, s["va"]), min(end, s["va"] + s["filesz"]))
                for s in self._stored_ranges
                if max(start, s["va"]) < min(end, s["va"] + s["filesz"])]

    def read_offset(self, offset: int, length: int) -> bytes:
        if offset < 0 or length < 0 or offset + length > self.size:
            raise CoreFormatError("read outside the stored Core file")
        self.file.seek(offset)
        raw = self.file.read(length)
        if len(raw) != length:
            raise CoreFormatError("short Core file read")
        self.bytes_read += length
        self.calls += 1
        return raw

    read = read_offset

    def va(self, address: int, length: int) -> bytes:
        if address < 0 or length < 0:
            raise ValueError("negative virtual read")
        chunks, cursor, remaining = [], address, length
        while remaining:
            segment = self._stored_segment(cursor)
            if segment is None:
                raise MissingMemoryError(cursor, remaining)
            take = min(remaining, segment["va"] + segment["filesz"] - cursor)
            chunks.append(self.read_offset(segment["offset"] + cursor - segment["va"], take))
            cursor += take
            remaining -= take
        return b"".join(chunks)

    read_va = va

    def read_cstring(self, address: int, limit: int = 4096) -> bytes:
        if limit <= 0:
            raise ValueError("C-string limit must be positive")
        result = bytearray()
        while len(result) < limit:
            segment = self._stored_segment(address + len(result))
            if segment is None:
                raise MissingMemoryError(address + len(result), 1)
            take = min(limit - len(result), segment["va"] + segment["filesz"] - address - len(result), 256)
            raw = self.va(address + len(result), take)
            end = raw.find(b"\0")
            if end >= 0:
                result.extend(raw[:end])
                return bytes(result)
            result.extend(raw)
        raise CoreFormatError("C string exceeds its read budget")

    def loc(self, off: int | None = None, length: int = 0, va: int | None = None,
            kind: str = "stored_core_bytes", raw: bytes | None = None,
            *, offset: int | None = None) -> dict:
        if off is not None and offset is not None and off != offset:
            raise ValueError("conflicting file offsets")
        off = offset if offset is not None else off
        if length < 0:
            raise ValueError("negative provenance length")
        if va is not None and off is None:
            segment = self._stored_segment(va)
            if segment is not None and va + length <= segment["va"] + segment["filesz"]:
                off = segment["offset"] + va - segment["va"]
        result = dict(source=str(self.path), file_offset=off, length=length, kind=kind)
        if va is not None:
            result["va"] = va
            if off is None:
                result["note"] = "cross_segment_or_uncaptured; use virtual address"
        if raw is not None:
            result["sha256"] = hashlib.sha256(raw).hexdigest()
        return result

    def mapping(self, address: int) -> list[dict]:
        return [m for m in self.mappings if m["start"] <= address < m["end"]]

    def resident_modules(self) -> list[dict]:
        """Return modules populated by U1; no target files are opened lazily."""
        return self.modules or []

    def scan_chunks(self, budget: int, executable_only: bool = False,
                    overlap: int = 256, chunk_size: int = 1 << 20):
        """Yield file offset, VA, captured bytes under a total read budget."""
        if min(budget, overlap) < 0 or chunk_size <= overlap:
            raise ValueError("invalid scan budget or chunk size")
        used = 0
        for segment in self.loads:
            if executable_only and not segment["flags"] & 1:
                continue
            cursor = 0
            while cursor < segment["filesz"] and used < budget:
                take = min(chunk_size, segment["filesz"] - cursor, budget - used)
                if not take:
                    break
                raw = self.read_offset(segment["offset"] + cursor, take)
                used += take
                yield segment["offset"] + cursor, segment["va"] + cursor, raw
                cursor += take - overlap if take > overlap and cursor + take < segment["filesz"] else take

    def _parse_notes(self, budget: int) -> None:
        used = 0
        for segment in self.segments:
            if segment["type"] != 4:
                continue
            if used + segment["filesz"] > budget:
                self.warnings.append("PT_NOTE omitted by note-byte budget")
                continue
            raw = self.read_offset(segment["offset"], segment["filesz"])
            used += len(raw)
            try:
                for owner, note_type, descriptor, local_offset in iter_notes(raw, self.endian):
                    at = segment["offset"] + local_offset
                    self.notes.append(dict(owner=owner.decode("ascii", "replace"), type=note_type,
                                           size=len(descriptor), evidence=self.loc(at, len(descriptor), kind="ELF_Core_note")))
                    if owner != b"CORE":
                        continue
                    try:
                        self._parse_linux_note(note_type, descriptor, at)
                    except (CoreFormatError, struct.error) as exc:
                        self.warnings.append("note rejected: " + str(exc))
            except CoreFormatError as exc:
                self.warnings.append(str(exc))

    def _parse_linux_note(self, note_type: int, raw: bytes, offset: int) -> None:
        if note_type == 0x46494C45:
            self._nt_file(raw, offset)
        elif note_type == 3 and self.bits == 64 and self.machine in (62, 183) and len(raw) >= 136:
            self.psinfo.append(dict(name=_text(raw[40:56]), arguments=_text(raw[56:136]),
                                    evidence=self.loc(offset + 40, 96, raw=raw[40:136], kind="NT_PRPSINFO_name_arguments")))
        elif note_type == 6:
            step = self.word * 2
            fmt = self.endian + ("II" if self.bits == 32 else "QQ")
            for at in range(0, len(raw) - step + 1, step):
                key, value = struct.unpack_from(fmt, raw, at)
                if not key:
                    break
                self.auxv.append(dict(key=key, value=value, evidence=self.loc(offset + at, step, kind="NT_AUXV")))
        elif note_type == 1 and self.bits == 64:
            names = _X64_REGISTERS if self.machine == 62 else _A64_REGISTERS if self.machine == 183 else []
            if names and len(raw) >= 112 + len(names) * 8:
                registers = dict(zip(names, struct.unpack_from(self.endian + "Q" * len(names), raw, 112)))
                # Linux elf_prstatus stores pr_pid and pr_ppid consecutively.
                # These are IDs in the Core writer's PID namespace; they do
                # not by themselves map an exec.Cmd's container PID to the
                # host PID recorded by a PodDump manifest.
                self.threads.append(dict(tid=struct.unpack_from(self.endian + "i", raw, 32)[0],
                                         ppid=struct.unpack_from(self.endian + "i", raw, 36)[0],
                                         registers=registers,
                                         pid_ppid_evidence=self.loc(
                                             offset + 32, 8, raw=raw[32:40],
                                             kind="NT_PRSTATUS_pid_ppid"),
                                         evidence=self.loc(offset + 112, len(names) * 8, raw=raw[112:112 + len(names) * 8], kind="NT_PRSTATUS_registers")))

    def _nt_file(self, raw: bytes, offset: int) -> None:
        if len(raw) < self.word * 2:
            raise CoreFormatError("short NT_FILE header")
        count, page_size = struct.unpack_from(self.endian + ("II" if self.bits == 32 else "QQ"), raw)
        names_at = self.word * (2 + 3 * count)
        if count > self.max_file_mappings or not page_size or names_at > len(raw):
            raise CoreFormatError("NT_FILE count/page-size/bounds invalid")
        fmt = self.endian + ("III" if self.bits == 32 else "QQQ")
        for index in range(count):
            record_at = self.word * (2 + 3 * index)
            start, end, file_page = struct.unpack_from(fmt, raw, record_at)
            name_end = raw.find(b"\0", names_at)
            if name_end < 0 or start >= end:
                raise CoreFormatError("NT_FILE mapping/path invalid")
            self.mappings.append(dict(start=start, end=end, file_offset=file_page * page_size,
                                      path=_text(raw[names_at:name_end]),
                                      evidence=self.loc(offset + names_at, name_end - names_at, raw=raw[names_at:name_end], kind="NT_FILE_path")))
            names_at = name_end + 1
