"""Go 1.27 Core PC -> source position, including *available* inline frames.

This reads the Go pclntab and gofunc bytes already present in the ELF Core.
It never opens the source tree or an executable on disk.  The encoding and
field positions follow Go 1.27 runtime/runtime2.go, runtime/symtab.go,
runtime/symtabinl.go and internal/abi/symtab.go.  Every lookup is bounded and
malformed/missing metadata stays unavailable rather than becoming a line 0.

An ftab end is an *upper bound*, potentially including padding.  A line at a
PC does not imply that the instruction executed.  Inline frames describe
compiler source attribution; they do not recover inline local variables.
"""
from __future__ import annotations

from bisect import bisect_right
from itertools import islice
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from ..profile import (FUNC_FIXED_BYTES, FUNC_OFFSETS, FUNCDATA_INDEX,
                       INLINE_RECORD_BYTES, PCDATA_INDEX)


MAX_TABLE_STEPS = 65_536
MAX_INLINE_DEPTH = 128
MAX_FUNC_BYTES = 1 << 20


class LineMapError(ValueError):
    """A required byte or a checked Go metadata relationship is unavailable."""


class _TableReader:
    """Read varints in small cached chunks without crossing the pctab bound."""

    def __init__(self, core, start: int, end: int):
        if not start < end:
            raise LineMapError("pcdata offset outside pctab")
        self.core, self.pos, self.end = core, start, end
        self.chunk_start, self.chunk = -1, b""

    def byte(self) -> int:
        if self.pos >= self.end:
            raise LineMapError("pcdata table ran beyond pctab")
        if not self.chunk_start <= self.pos < self.chunk_start + len(self.chunk):
            size = min(4096, self.end - self.pos)
            # A partially stored page must not be silently zero filled.
            while size and not self.core.is_stored(self.pos, size):
                size //= 2
            if not size:
                raise LineMapError("pcdata bytes missing from Core")
            self.chunk_start = self.pos
            self.chunk = self.core.va(self.pos, size)
        value = self.chunk[self.pos - self.chunk_start]
        self.pos += 1
        return value

    def varint(self) -> int:
        value = 0
        for n in range(5):
            byte = self.byte()
            value |= (byte & 0x7f) << (7 * n)
            if byte < 0x80:
                if value > 0xffffffff:
                    raise LineMapError("pcdata varint exceeds uint32")
                return value
        raise LineMapError("overlong pcdata varint")


def _pc_intervals(core, header: dict, offset: int, entry: int, end: int) -> list[tuple[int, int, int]]:
    """Decode Go's (signed value delta, PC delta) stream once per function."""
    if offset == 0:
        return []
    base, limit = header["pctab_base"], header["pcln_base"]
    reader = _TableReader(core, base + offset, limit)
    quantum = header["quantum"]
    if quantum not in (1, 2, 4):
        raise LineMapError("invalid PC quantum")
    pc, value, intervals = entry, -1, []
    for step in range(MAX_TABLE_STEPS):
        delta = reader.varint()
        if delta == 0 and step:
            break
        value += -(delta & 1) ^ (delta >> 1)
        pc_delta = reader.varint()
        if pc_delta == 0:
            raise LineMapError("non-advancing pcdata interval")
        next_pc = pc + pc_delta * quantum
        if next_pc <= pc or next_pc > end + MAX_FUNC_BYTES:
            raise LineMapError("pcdata PC leaves plausible function range")
        intervals.append((pc, min(next_pc, end), value))
        pc = next_pc
        if pc >= end:
            break
    else:
        raise LineMapError("pcdata step budget exhausted")
    return intervals


def _interval_value(intervals: list[tuple[int, int, int]], pc: int) -> int | None:
    # The interval list is start-sorted.  Compare tuples directly so a batch
    # of instruction lookups does not rebuild a start list for every PC.
    at = bisect_right(intervals, (pc, (1 << 64) - 1, (1 << 64) - 1)) - 1
    if at < 0 or not intervals[at][0] <= pc < intervals[at][1]:
        return None
    return intervals[at][2]


class GoLineMapper:
    """Cache each function's pcfile/pcln/inline tables for repeated PC queries."""

    def __init__(self, core, recovery: dict):
        self.core = core
        self.functions = sorted(recovery["functions"], key=lambda f: f["entry"])
        self.starts = [f["entry"] for f in self.functions]
        self.modules = {m["address"]: m for m in recovery["modules"]}
        self.cache: dict[int, dict] = {}

    def _name(self, header: dict, offset: int) -> str:
        begin, end = header["funcname_base"], header["cu_base"]
        address = begin + offset
        if offset < 0 or not begin <= address < end:
            raise LineMapError("inline function name outside funcnametab")
        raw = self.core.read_cstring(address, min(16 << 10, end - address))
        if not raw:
            raise LineMapError("empty inline function name")
        return raw.decode("utf-8", "strict")

    def _file(self, header: dict, cu_offset: int, index: int) -> str:
        if index < 0 or index >= header["nfiles"] or cu_offset == 0xffffffff:
            raise LineMapError("source file index unavailable")
        cu_base, file_base, pctab_base = (
            header["cu_base"], header["file_base"], header["pctab_base"])
        at = cu_base + (cu_offset + index) * 4
        if not (cu_base <= at and at + 4 <= file_base):
            raise LineMapError("source file index outside cutab")
        if not self.core.is_stored(at, 4):
            raise LineMapError("source file index bytes missing")
        offset = struct.unpack("<I", self.core.va(at, 4))[0]
        file_va = file_base + offset
        if offset == 0xffffffff or not file_base <= file_va < pctab_base:
            raise LineMapError("source filename outside filetab")
        return self.core.read_cstring(file_va, min(16 << 10, pctab_base - file_va)).decode(
            "utf-8", "replace")

    def _function_tables(self, function: dict) -> dict:
        entry = function["entry"]
        if entry in self.cache:
            return self.cache[entry]
        module = self.modules.get(function["module_va"])
        if module is None:
            raise LineMapError("function moduledata unavailable")
        header = module["pc_header"]
        desc_va = function["descriptor_va"]
        if not self.core.is_stored(desc_va, FUNC_FIXED_BYTES):
            raise LineMapError("_func descriptor missing")
        raw = self.core.va(desc_va, FUNC_FIXED_BYTES)
        pcfile, pcln, npcdata, cuoff = struct.unpack_from(
            "<IIII", raw, FUNC_OFFSETS["pcfile"])
        nfuncdata = raw[FUNC_OFFSETS["nfuncdata"]]
        # Individual tables may be missing.  Keep the other source fields.
        tables = {"module": module, "header": header,
                  "cuoff": cuoff, "npcdata": npcdata,
                  "nfuncdata": nfuncdata, "descriptor_va": desc_va,
                  "pcfile_offset": pcfile, "pcln_offset": pcln}
        for key, offset in (("files", pcfile), ("lines", pcln)):
            try:
                tables[key] = _pc_intervals(self.core, header, offset, entry,
                                            function["end"])
            except (ValueError, OSError) as exc:
                tables[key] = []
                tables[key + "_error"] = str(exc)
        if npcdata > PCDATA_INDEX["inline_tree"]:
            pcdata_at = (desc_va + FUNC_OFFSETS["variable_tables"] +
                         PCDATA_INDEX["inline_tree"] * 4)
            try:
                if not self.core.is_stored(pcdata_at, 4):
                    raise LineMapError("inline pcdata offset missing")
                inline_offset = struct.unpack("<I", self.core.va(pcdata_at, 4))[0]
                tables["inline_index"] = _pc_intervals(
                    self.core, header, inline_offset, entry, function["end"])
            except (ValueError, OSError) as exc:
                tables["inline_index"] = []
                tables["inline_error"] = str(exc)
        else:
            tables["inline_index"] = []
        self.cache[entry] = tables
        return tables

    def _inline_record(self, function: dict, tables: dict, index: int) -> dict:
        if not 0 <= index < (1 << 20):
            raise LineMapError("inline index outside safety bound")
        if tables["nfuncdata"] <= FUNCDATA_INDEX["inline_tree"]:
            raise LineMapError("inline funcdata absent")
        desc_va = tables["descriptor_va"]
        offset_va = (desc_va + FUNC_OFFSETS["variable_tables"] +
                     tables["npcdata"] * 4 + FUNCDATA_INDEX["inline_tree"] * 4)
        if not self.core.is_stored(offset_va, 4):
            raise LineMapError("inline funcdata offset missing")
        offset = struct.unpack("<I", self.core.va(offset_va, 4))[0]
        if offset == 0xffffffff:
            raise LineMapError("inline funcdata marked absent")
        base = tables["module"].get("layout", {}).get("gofunc")
        if base is None:
            raise LineMapError("module gofunc base unavailable")
        address = base + offset + index * INLINE_RECORD_BYTES
        if not self.core.is_stored(address, INLINE_RECORD_BYTES):
            raise LineMapError("inline tree record missing from Core")
        raw = self.core.va(address, INLINE_RECORD_BYTES)
        func_id, name_off, parent_pc, start_line = struct.unpack_from("<B3xiii", raw)
        if not 0 <= parent_pc < function["end"] - function["entry"]:
            raise LineMapError("inline parent PC outside physical function")
        return {"index": index, "name": self._name(tables["header"], name_off),
                "func_id": func_id, "parent_pc": function["entry"] + parent_pc,
                "start_line": start_line,
                "evidence": self.core.loc(va=address, length=INLINE_RECORD_BYTES, raw=raw,
                                          kind="Go127_inline_tree_record")}

    def locate(self, pc: int, *, return_pc: bool = False) -> dict:
        """Return physical and logical inline source positions for one PC.

        ``return_pc`` applies the Go traceback call-site correction (pc-1).
        An arbitrary live RIP must be passed without that correction.
        """
        query = pc - 1 if return_pc and pc else pc
        at = bisect_right(self.starts, query) - 1
        if at < 0 or query >= self.functions[at]["end"]:
            return {"status": "outside_go_function", "pc": pc,
                    "lookup_pc": query, "frames": []}
        function = self.functions[at]
        result = {"pc": pc, "lookup_pc": query, "return_pc_adjusted": return_pc,
                  "function_entry": function["entry"],
                  "function_name": function["name"], "frames": []}
        try:
            tables = self._function_tables(function)
            header = tables["header"]
            if tables.get("files_error") or tables.get("lines_error"):
                raise LineMapError(tables.get("files_error") or tables.get("lines_error"))
            def position(at_pc: int) -> tuple[str, int]:
                file_idx = _interval_value(tables["files"], at_pc)
                line = _interval_value(tables["lines"], at_pc)
                if file_idx is None or line is None or line < 0:
                    raise LineMapError("PC outside decoded source intervals")
                return self._file(header, tables["cuoff"], file_idx), line
            if tables.get("inline_error"):
                # File and line may still be readable, but a missing inline
                # index prevents attributing the instruction to a physical
                # function versus one of its inlined callees.  Keep the
                # position while withholding a misleading logical frame.
                file, line = position(query)
                result.update(status="source_partial",
                              source_position={"file": file, "line": line},
                              inline_status="unavailable",
                              reason=tables["inline_error"])
                return result
            current_pc = query
            seen: set[tuple[int, int]] = set()
            for _ in range(MAX_INLINE_DEPTH):
                file, line = position(current_pc)
                idx = _interval_value(tables["inline_index"], current_pc)
                if idx is None or idx < 0:
                    result["frames"].append({"name": function["name"],
                                             "file": file, "line": line,
                                             "kind": "physical"})
                    break
                if (current_pc, idx) in seen:
                    raise LineMapError("inline tree cycle")
                seen.add((current_pc, idx))
                record = self._inline_record(function, tables, idx)
                result["frames"].append({"name": record["name"],
                                         "file": file, "line": line,
                                         "kind": "inlined", "inline_index": idx,
                                         "tree_evidence": record["evidence"]})
                current_pc = record["parent_pc"]
            else:
                raise LineMapError("inline depth budget exhausted")
            result["status"] = "mapped"
            result["metadata"] = {"descriptor_va": function["descriptor_va"],
                                  "pcfile_table_va": header["pctab_base"] + tables["pcfile_offset"],
                                  "pcln_table_va": header["pctab_base"] + tables["pcln_offset"]}
            if tables.get("inline_error"):
                result["inline_status"] = "unavailable: " + tables["inline_error"]
        except (ValueError, OSError, UnicodeError) as exc:
            result.update(status="source_unavailable", reason=str(exc))
        return result


def lookup_pc(core, recovery: dict, pc: int, *, return_pc: bool = False) -> dict:
    """Simple one-off lookup; reuse ``GoLineMapper`` for many PCs."""
    return GoLineMapper(core, recovery).locate(pc, return_pc=return_pc)


def index_line_table(core, recovery: dict, profile: dict | None = None, *,
                     pcs=None, byte_budget: int = 8 << 20,
                     max_instructions: int = 100_000) -> dict:
    """Create a bounded instruction-to-source index from Core-only bytes.

    If ``pcs`` is supplied, only those addresses are resolved.  Otherwise
    functions are considered with application code first, but the budget is
    explicit and other packages are eligible.  A partially decoded function
    is reported as such.  The optional profile is retained for API symmetry;
    recovery's validated moduledata supplies the relevant pclntab fields.
    """
    mapper = GoLineMapper(core, recovery)
    if pcs is not None:
        bounded = list(islice(pcs, max_instructions + 1))
        truncated = len(bounded) > max_instructions
        locations = [mapper.locate(int(pc)) for pc in bounded[:max_instructions]]
        mapped = sum(row["status"] == "mapped" for row in locations)
        return {"status": "complete" if mapped == len(locations) and not truncated else "partial",
                "scope": "provided_pcs",
                "locations": locations, "queried": len(locations),
                "mapped": mapped,
                "unavailable": len(locations) - mapped,
                "instruction_budget": max_instructions,
                "input_truncated": truncated}
    engine = Cs(CS_ARCH_X86, CS_MODE_64)
    ranked = sorted(mapper.functions, key=lambda f: (
        0 if f.get("category") == "application" else 1, f["entry"]))
    rows, skipped, used, scanned = [], [], 0, 0
    for function in ranked:
        size = function["end"] - function["entry"]
        if len(rows) >= max_instructions:
            skipped.append({"function_entry": function["entry"],
                            "reason": "instruction_budget"})
            continue
        if not 0 < size <= MAX_FUNC_BYTES:
            skipped.append({"function_entry": function["entry"],
                            "reason": "invalid_interval"})
            continue
        if used + size > byte_budget:
            skipped.append({"function_entry": function["entry"],
                            "reason": "byte_budget"})
            continue
        if not function.get("code_range_stored") or not function.get("code_range_executable"):
            skipped.append({"function_entry": function["entry"],
                            "reason": "code_bytes_missing_or_not_executable"})
            continue
        raw = core.va(function["entry"], size)
        used += size
        scanned += 1
        decoded_until = function["entry"]
        for insn in engine.disasm(raw, function["entry"]):
            if len(rows) >= max_instructions:
                break
            row = mapper.locate(insn.address)
            row["opcode"] = core.loc(va=insn.address, length=insn.size,
                                     raw=bytes(insn.bytes), kind="Go127_instruction")
            rows.append(row)
            decoded_until = insn.address + insn.size
        if decoded_until < function["end"]:
            skipped.append({"function_entry": function["entry"],
                            "reason": "decoder_stopped_or_instruction_budget",
                            "decoded_until": decoded_until})
    return {"status": "complete" if not skipped else "partial",
            "scope": "stored_executable_functions_with_explicit_budget",
            "locations": rows, "functions_scanned": scanned,
            "code_bytes_scanned": used, "byte_budget": byte_budget,
            "instruction_budget": max_instructions, "skipped": skipped,
            "mapped": sum(row["status"] == "mapped" for row in rows),
            "limits": ["Source positions and inline names are metadata attribution, not execution history.",
                       "Inline metadata does not recover the inlinee's local variables.",
                       "The next ftab entry is an upper bound and can contain padding."]}
