"""Read Go metadata from captured Core bytes, without an executable or DWARF.

This is a deliberately bounded experiment, not a general Go heap debugger.
pcHeader/functab: Go 1.20-format, little-endian LP64.
Runtime descriptor decoding: Go 1.22.x Linux/amd64, explicitly gated by the
resident inline build-info version. The metadata format is an input schema;
DWARF-free does NOT mean schema-free. Application field offsets below are read
from captured StructField descriptors, never supplied by the fixture source.

Schema references (public tool-development inputs, not target evidence):
https://github.com/golang/go/blob/go1.22.2/src/runtime/symtab.go
https://github.com/golang/go/blob/go1.22.2/src/runtime/runtime2.go
https://github.com/golang/go/blob/go1.22.2/src/internal/abi/type.go
https://github.com/golang/go/blob/go1.22.2/src/debug/gosym/pclntab.go
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys
import time

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))
from kdfs_runtime_reader.core import CoreImage, CoreFormatError, MissingMemoryError


class RejectedMetadata(ValueError):
    """A candidate did not satisfy the implemented metadata constraints."""


KINDS = ("invalid bool int int8 int16 int32 int64 uint uint8 uint16 uint32 uint64 "
         "uintptr float32 float64 complex64 complex128 array chan func interface "
         "map pointer slice string struct unsafe_pointer").split()
BUILD_MAGIC = b"\xff Go buildinf:"
PC_MAGIC = b"\xf1\xff\xff\xff\x00\x00"
MAX_NAME = 16 << 10
SCHEMA = {
    "runtime_descriptor_profile": "Go 1.22.x Linux amd64 release ABI",
    "gate": "resident inline buildinfo version matches go1.22.x; LP64 little endian amd64",
    "pcHeader_profile": "Go 1.20 pcHeader magic 0xfffffff1, 72-byte LP64 header",
    "abi_Type_size": 48,
    "abi_Type_fields": {"size": 0, "pointer_prefix_bytes": 8, "hash": 16,
                        "tflag": 20, "align": 21, "field_align": 22,
                        "kind": 23, "equal": 24, "gcdata": 32,
                        "name_off": 40, "pointer_type_off": 44},
    "moduledata_prefix": {"pcHeader": 0, "funcnametab": 8, "cutab": 32,
                          "filetab": 56, "pctab": 80, "pclntable": 104,
                          "ftab": 128, "minpc": 160, "maxpc": 168,
                          "text": 176, "etext": 184, "types": 296,
                          "etypes": 304, "typelinks": 352},
    "StructType": {"pkg_path_name_pointer": 48, "fields_slice": 56,
                   "StructField_stride": 24,
                   "StructField": {"name_pointer": 0, "type_pointer": 8,
                                   "application_field_offset_value": 16}},
    "sources": [
        "https://github.com/golang/go/blob/go1.22.2/src/runtime/symtab.go",
        "https://github.com/golang/go/blob/go1.22.2/src/runtime/runtime2.go",
        "https://github.com/golang/go/blob/go1.22.2/src/internal/abi/type.go",
        "https://github.com/golang/go/blob/go1.22.2/src/debug/gosym/pclntab.go"],
}


def require(condition, reason):
    if not condition:
        raise RejectedMetadata(reason)


class Probe:
    def __init__(self, core, max_functions=200000, max_types=100000,
                 scan_budget=512 << 20):
        self.core = core
        self.max_functions, self.max_types = max_functions, max_types
        self.scan_budget = scan_budget
        self.rejected = []
        self._types = {}
        self._expanded_types = set()

    def raw(self, address, length):
        return self.core.va(address, length)

    def u32(self, address):
        return struct.unpack("<I", self.raw(address, 4))[0]

    def i32(self, address):
        return struct.unpack("<i", self.raw(address, 4))[0]

    def u64(self, address):
        return struct.unpack("<Q", self.raw(address, 8))[0]

    def evidence(self, address, length, kind):
        raw = self.raw(address, length)
        return self.core.loc(va=address, length=length, raw=raw, kind=kind)

    def executable(self, address, length=1):
        return self.core.is_stored(address, length) and any(
            s["flags"] & 1 and s["va"] <= address and
            address + length <= s["va"] + s["filesz"] for s in self.core.loads)

    def varint(self, address, end=None, max_value=(1 << 64) - 1):
        value = 0
        for index in range(10):
            require(end is None or address + index < end, "varint exceeds declared metadata table")
            byte = self.raw(address + index, 1)[0]
            value |= (byte & 127) << (index * 7)
            if byte < 128:
                require(value <= max_value, "varint exceeds declared integer width")
                return value, index + 1
        raise RejectedMetadata("overlong varint")

    def name(self, address, bounds=None):
        """abi.Name: flags, uvarint byte length, UTF-8 name; optional tag."""
        end_bound = bounds[1] if bounds else None
        if bounds:
            require(bounds[0] <= address < bounds[1], "abi.Name outside types")
        flag = self.raw(address, 1)[0]
        require(not flag & 0xf0, "unknown abi.Name flag")
        length, width = self.varint(address + 1, end_bound)
        require(0 < length <= MAX_NAME, "implausible abi.Name length")
        require(end_bound is None or address + 1 + width + length <= end_bound,
                "abi.Name bytes exceed types")
        raw = self.raw(address + 1 + width, length)
        name = raw.decode("utf-8", "strict")
        require(not any(ord(c) < 32 for c in name), "control character in name")
        row = {"name": name, "exported": bool(flag & 1),
               "embedded": bool(flag & 8),
               "evidence": self.evidence(address, 1 + width + length, "Go_abi_Name")}
        end = address + 1 + width + length
        if flag & 2:
            tag_length, tag_width = self.varint(end, end_bound)
            require(tag_length <= MAX_NAME, "oversized struct tag")
            require(end_bound is None or end + tag_width + tag_length <= end_bound,
                    "struct tag exceeds types")
            row["tag"] = self.raw(end + tag_width, tag_length).decode("utf-8", "replace")
            row["tag_evidence"] = self.evidence(end, tag_width + tag_length, "Go_struct_tag")
            end += tag_width + tag_length
        if flag & 4:
            require(end_bound is None or end + 4 <= end_bound, "package NameOff exceeds types")
            row["package_name_offset"] = self.i32(end)
        return row

    def resident_elfs(self):
        """Read only ELF program headers already resident in the Core."""
        result, visited = [], set()
        for mapping in self.core.mappings:
            address = mapping["start"]
            if mapping["file_offset"] or address in visited:
                continue
            visited.add(address)
            try:
                raw = self.raw(address, 64)
                require(raw[:6] == b"\x7fELF\x02\x01", "not resident ELF64 little endian")
                values = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
                kind, machine, version, entry, phoff, shoff, flags, ehsize, stride, count, _, _, _ = values
                require(kind in (2, 3) and machine == 62 and version == 1 and
                        56 <= stride <= 256 and 0 < count < 1024, "unsupported resident ELF headers")
                headers = self.raw(address + phoff, stride * count)
                loads = []
                for index in range(count):
                    typ, pflags, offset, va, _, filesz, memsz, align = struct.unpack_from("<IIQQQQQQ", headers, index * stride)
                    if typ == 1:
                        loads.append({"offset": offset, "va": va, "memsz": memsz})
                initial = [load for load in loads if load["offset"] == 0]
                require(len(initial) == 1, "ambiguous ELF load bias")
                bias = address - initial[0]["va"]
                result.append({"header_address": address, "load_bias": bias,
                    "ranges": [[bias + load["va"], bias + load["va"] + load["memsz"]] for load in loads],
                    "evidence": [self.evidence(address, 64, "resident_ELF_header"),
                                 self.evidence(address + phoff, stride * count, "resident_ELF_program_headers")]})
            except (ValueError, UnicodeError):
                continue
        return result

    @staticmethod
    def inside_elf(elf, address, length=1):
        return any(start <= address and address + length <= end for start, end in elf["ranges"])

    def scan(self, needles, writable_only=False):
        """Return matching VAs only in stored bytes; no absent-range zero fill."""
        found = {needle: set() for needle in needles}
        budget, overlap, unique_bytes = self.scan_budget, max(map(len, needles)) - 1, 0
        for segment in self.core.loads:
            if writable_only and not segment["flags"] & 2:
                continue
            cursor = 0
            while cursor < segment["filesz"] and budget:
                take = min(1 << 20, segment["filesz"] - cursor, budget)
                raw = self.core.read_offset(segment["offset"] + cursor, take)
                for needle in needles:
                    at = raw.find(needle)
                    while at >= 0:
                        found[needle].add(segment["va"] + cursor + at)
                        at = raw.find(needle, at + 1)
                advance = take if cursor + take >= segment["filesz"] else max(1, take - overlap)
                cursor += advance
                unique_bytes += advance
                budget -= take
        return found, {"bytes_examined_at_most": unique_bytes,
                       "budget_exhausted": budget == 0,
                       "writable_only": writable_only}

    def buildinfo(self, address):
        header = self.raw(address, 32)
        require(header.startswith(BUILD_MAGIC), "buildinfo magic mismatch")
        require(header[14] == 8 and header[15] & 2 and not header[15] & 1,
                "only little endian LP64 inline buildinfo supported")
        length, width = self.varint(address + 32)
        require(1 <= length <= 128, "bad Go version length")
        version = self.raw(address + 32 + width, length).decode("ascii")
        require(re.fullmatch(r"go1\.\d+(?:\.\d+)?(?:[a-zA-Z0-9.+-]*)", version),
                "unrecognised Go version string")
        return {"address": address, "version": version,
                "evidence": self.evidence(address, 32 + width + length, "Go_inline_buildinfo_version")}

    def header(self, address):
        raw = self.raw(address, 72)
        require(raw[:6] == PC_MAGIC and raw[6] in (1, 2, 4) and raw[7] == 8,
                "unsupported pclntab header")
        values = struct.unpack_from("<8Q", raw, 8)
        nfunc, nfiles, text, names, cu, files, pctab, pcln = values
        require(0 < nfunc <= self.max_functions and 0 < nfiles <= 1000000,
                "function/file count exceeds safety budget")
        require(72 <= names <= cu <= files <= pctab <= pcln < 1 << 30,
                "pclntab offsets invalid")
        require(self.executable(text), "textStart is not captured executable memory")
        require(self.core.is_stored(address + pcln, nfunc * 8 + 4), "functab incomplete")
        return {"address": address, "magic": "0xfffffff1", "quantum": raw[6],
                "nfunc": nfunc, "nfiles": nfiles, "text_start": text,
                "funcname_base": address + names, "cu_base": address + cu,
                "file_base": address + files, "pctab_base": address + pctab,
                "pcln_base": address + pcln,
                "evidence": self.evidence(address, 72, "Go_pcHeader")}

    def pcvalue(self, header, offset, entry, target):
        require(offset != 0, "absent pc-value table")
        address, pc, value = header["pctab_base"] + offset, entry, -1
        require(header["pctab_base"] <= address < header["pcln_base"], "pc-value table outside pctab")
        first = True
        for _ in range(65536):
            delta, used = self.varint(address, header["pcln_base"], (1 << 32) - 1)
            address += used
            if delta == 0 and not first:
                break
            value += ~(delta >> 1) if delta & 1 else delta >> 1
            pc_delta, used = self.varint(address, header["pcln_base"], (1 << 32) - 1)
            address += used
            pc += pc_delta * header["quantum"]
            if target < pc:
                return value
            first = False
        raise RejectedMetadata("pc-value mapping absent or over budget")

    def functions(self, header):
        table = self.raw(header["pcln_base"], header["nfunc"] * 8 + 4)
        rows = []
        for index in range(header["nfunc"]):
            entry, offset = struct.unpack_from("<II", table, index * 8)
            end = struct.unpack_from("<I", table, (index + 1) * 8)[0]
            require(entry < end and offset >= header["nfunc"] * 8,
                    "function table ordering/offset mismatch")
            address = header["pcln_base"] + offset
            raw = self.raw(address, 44)
            entry_again, nameoff = struct.unpack_from("<Ii", raw)
            require(entry_again == entry and 0 <= nameoff < header["cu_base"] - header["funcname_base"],
                    "function descriptor does not match table")
            name_address = header["funcname_base"] + nameoff
            name = self.core.read_cstring(name_address, min(MAX_NAME, header["cu_base"] - name_address)).decode("utf-8", "strict")
            require(name and not any(ord(c) < 32 for c in name), "invalid function name")
            pc, pc_end = header["text_start"] + entry, header["text_start"] + end
            require(self.executable(pc), "function entry is not captured executable memory")
            pcsp, pcfile, pcln, npcdata, cuoff, startline = struct.unpack_from("<IIIIIi", raw, 16)
            row = {"index": index, "name": name, "entry": pc, "end": pc_end,
                   "code_bytes_stored": self.core.is_stored(pc, pc_end - pc),
                   "descriptor_address": address, "start_line": startline,
                   "pcsp_offset": pcsp,
                   "evidence": [self.evidence(header["pcln_base"] + index * 8, 8, "Go_functab_entry"),
                                self.evidence(address, 44, "Go_func_descriptor"),
                                self.evidence(name_address, len(name.encode("utf-8")) + 1, "Go_function_name")]}
            try:
                line = self.pcvalue(header, pcln, pc, pc)
                file_index = self.pcvalue(header, pcfile, pc, pc)
                require(cuoff != 0xffffffff and file_index >= 0, "no compilation unit")
                file_offset_address = header["cu_base"] + (cuoff + file_index) * 4
                require(header["cu_base"] <= file_offset_address and file_offset_address + 4 <= header["file_base"],
                        "compilation unit file index outside cutab")
                file_offset = self.u32(file_offset_address)
                require(file_offset != 0xffffffff and header["file_base"] + file_offset < header["pctab_base"],
                        "bad file offset")
                file_address = header["file_base"] + file_offset
                file_raw = self.core.read_cstring(file_address, min(MAX_NAME, header["pctab_base"] - file_address))
                filename = file_raw.decode("utf-8", "replace")
                row.update(file=filename, line_at_entry=line,
                           file_evidence=[self.evidence(file_offset_address, 4, "Go_compilation_unit_file_offset"),
                                          self.evidence(file_address, len(file_raw) + 1, "Go_source_file_name")])
            except (ValueError, UnicodeError) as exc:
                row["file_line_status"] = f"unavailable: {exc}"
            rows.append(row)
        return rows

    def moduledata(self, address, header):
        raw = self.raw(address, 376)
        word = lambda off: struct.unpack_from("<Q", raw, off)[0]
        require(word(0) == header["address"], "module pcHeader pointer mismatch")
        for field, offset in (("funcname_base", 8), ("cu_base", 32), ("file_base", 56),
                              ("pctab_base", 80), ("pcln_base", 104)):
            pointer, length, capacity = struct.unpack_from("<QQQ", raw, offset)
            require(pointer == header[field] and 0 < length <= capacity < 1 << 30,
                    f"module {field} slice mismatch")
            width = 4 if offset == 32 else 1
            require(self.core.is_stored(pointer, length * width), f"uncaptured module {field} bytes")
        require(word(128) == header["pcln_base"] and word(136) == header["nfunc"] + 1,
                "module ftab slice mismatch")
        require(word(176) == header["text_start"] and word(160) >= word(176) and word(168) <= word(184),
                "module text/minpc/maxpc mismatch")
        types, etypes = word(296), word(304)
        pointer, count, capacity = struct.unpack_from("<QQQ", raw, 352)
        require(0 < types < etypes and self.core.is_stored(types, etypes - types),
                "type metadata range not fully captured")
        require(0 < count <= capacity <= self.max_types and self.core.is_stored(pointer, count * 4),
                "typelinks slice invalid/uncaptured")
        offsets = struct.unpack("<" + "i" * count, self.raw(pointer, count * 4))
        require(all(0 <= offset < etypes - types for offset in offsets), "typelink points outside types")
        return {"address": address, "pc_header_address": header["address"],
                "types_base": types, "types_end": etypes, "typelinks_address": pointer,
                "typelinks_count": count,
                "validation": "pcHeader + five slices + ftab + executable range + every typelink bound",
                "evidence": [self.evidence(address, 376, "Go122_moduledata_prefix"),
                             self.evidence(pointer, count * 4, "Go122_typelinks")],
                "_offsets": offsets}

    def type_descriptor(self, address, module, nested=True):
        key = (module["types_base"], address)
        if key in self._types and (not nested or key in self._expanded_types):
            return self._types[key]
        require(module["types_base"] <= address <= module["types_end"] - 48,
                "type pointer outside module type range")
        raw = self.raw(address, 48)
        size, ptrbytes, hash_value, tflag, align, fieldalign, kindflag, equal, gcdata, nameoff, ptroff = struct.unpack("<QQIBBBBQQii", raw)
        kind = kindflag & 31
        require(0 < kind < len(KINDS) and ptrbytes <= size < 1 << 40,
                "type kind/size/pointer-prefix invalid")
        require(align in (1, 2, 4, 8) and fieldalign in (1, 2, 4, 8), "unexpected alignment")
        name_address = module["types_base"] + nameoff
        require(module["types_base"] <= name_address < module["types_end"], "name offset out of bounds")
        bounds = (module["types_base"], module["types_end"])
        name = self.name(name_address, bounds)
        text = name["name"]
        if tflag & 2:
            require(text.startswith("*"), "extra-star flag without star")
            text = text[1:]
        result = {"address": address, "name": text, "kind": KINDS[kind], "size": size,
                  "pointer_prefix_bytes": ptrbytes, "alignment": align, "tflag": tflag,
                  "kind_flags": kindflag,
                  "interface_storage": "direct" if kindflag & 32 else "indirect",
                  "type_hash": hash_value, "name_metadata": name,
                  "evidence": self.evidence(address, 48, "Go122_abi_Type")}
        self._types[key] = result
        if nested and kind in (17, 18, 22, 23):
            require(address + (72 if kind == 17 else 56) <= module["types_end"],
                    "element descriptor tail exceeds types")
            elem = self.u64(address + 48)
            result["element_type_address"] = elem
            try:
                element = self.type_descriptor(elem, module, nested=False)
                result["element_type_name"] = element["name"]
                result["element_kind"] = element["kind"]
            except (ValueError, UnicodeError) as exc:
                result["element_status"] = str(exc)
            if kind == 17:
                result["array_length"] = self.u64(address + 64)
        if nested and kind == 21:
            require(address + 64 <= module["types_end"], "map descriptor tail exceeds types")
            key_type, element_type = struct.unpack("<QQ", self.raw(address + 48, 16))
            result["key_type_address"] = key_type
            result["element_type_address"] = element_type
            result["map_type_evidence"] = self.evidence(address + 48, 16, "Go122_abi_MapType_key_element")
        if nested and kind == 25:
            require(address + 80 <= module["types_end"], "struct descriptor tail exceeds types")
            fields, count, capacity = struct.unpack("<QQQ", self.raw(address + 56, 24))
            require(count <= capacity <= 100000, "struct field count invalid")
            require(count == 0 or module["types_base"] <= fields and fields + count * 24 <= module["types_end"],
                    "static StructField array outside types")
            result["fields"] = []
            result["struct_type_evidence"] = self.evidence(address + 48, 32, "Go122_abi_StructType_tail")
            for index in range(count):
                field_address = fields + index * 24
                field_raw = self.raw(field_address, 24)
                field_name_ptr, field_type_ptr, offset = struct.unpack("<QQQ", field_raw)
                field_name = self.name(field_name_ptr, bounds)
                field_type = self.type_descriptor(field_type_ptr, module, nested=False)
                require(offset <= size and field_type["size"] <= size - offset,
                        "struct field lies outside containing type")
                result["fields"].append({"name": field_name["name"],
                    "type_name": field_type["name"], "type_kind": field_type["kind"],
                    "type_address": field_type_ptr, "offset": offset,
                    "size": field_type["size"], "name_metadata": field_name,
                    "evidence": self.evidence(field_address, 24, "Go122_abi_StructField")})
        if nested:
            self._expanded_types.add(key)
        return result

    def run(self):
        require((self.core.bits, self.core.machine, self.core.endian) == (64, 62, "<"),
                "experiment currently supports Linux amd64 LP64 little endian")
        started = time.perf_counter_ns()
        matches, coverage = self.scan([PC_MAGIC, BUILD_MAGIC])
        resident_elfs = self.resident_elfs()
        builds = []
        for address in sorted(matches[BUILD_MAGIC]):
            try:
                builds.append(self.buildinfo(address))
            except (ValueError, UnicodeError) as exc:
                self.rejected.append({"kind": "buildinfo", "address": address, "reason": str(exc)})
        headers, functions, modules, types = [], [], [], []
        header_functions = {}
        for address in sorted(matches[PC_MAGIC]):
            try:
                header = self.header(address)
                rows = self.functions(header)
                headers.append(header)
                header_functions[address] = rows
                functions.extend(rows)
            except (ValueError, UnicodeError) as exc:
                self.rejected.append({"kind": "pcHeader", "address": address, "reason": str(exc)})
        eligible_headers = {}
        for header in headers:
            for elf in resident_elfs:
                matching_builds = [build for build in builds
                    if re.fullmatch(r"go1\.22(?:\.\d+)?", build["version"]) and
                    self.inside_elf(elf, build["address"]) and
                    self.inside_elf(elf, header["address"], 72)]
                if matching_builds:
                    eligible_headers[header["address"]] = (elf, matching_builds)
                    header["version_binding"] = {"resident_elf_header": elf["header_address"],
                        "versions": sorted({build["version"] for build in matching_builds}),
                        "method": "both metadata addresses fall within same resident ELF PT_LOAD spans"}
        version_supported = bool(eligible_headers)
        module_coverage = None
        if version_supported and headers:
            needles = [struct.pack("<Q", h["address"]) for h in headers]
            references, module_coverage = self.scan(needles, writable_only=True)
            module_identities = set()
            for header in headers:
                if header["address"] not in eligible_headers:
                    continue
                elf, matching_builds = eligible_headers[header["address"]]
                for address in sorted(references[struct.pack("<Q", header["address"])]):
                    if address % 8:
                        continue
                    try:
                        require(self.inside_elf(elf, address, 376), "moduledata outside matched resident ELF")
                        module = self.moduledata(address, header)
                        identity = (module["pc_header_address"], module["types_base"],
                                    module["types_end"], module["typelinks_address"])
                        if identity in module_identities:
                            continue
                        module_identities.add(identity)
                        module["resident_elf_header"] = elf["header_address"]
                        module["version_binding"] = header["version_binding"]
                        modules.append(module)
                    except (ValueError, UnicodeError) as exc:
                        self.rejected.append({"kind": "moduledata", "address": address, "reason": str(exc)})
            visited, direct_types = set(), set()
            for module in modules:
                queue = [module["types_base"] + offset for offset in module.pop("_offsets")]
                direct_types.update(queue)
                cursor = 0
                while cursor < len(queue) and len(visited) < self.max_types:
                    address = queue[cursor]
                    cursor += 1
                    if address in visited:
                        continue
                    visited.add(address)
                    try:
                        row = self.type_descriptor(address, module)
                        row["discovery"] = "typelink" if address in direct_types else "metadata_type_reference"
                        types.append(row)
                        if "element_type_address" in row:
                            queue.append(row["element_type_address"])
                        if "key_type_address" in row:
                            queue.append(row["key_type_address"])
                        queue.extend(field["type_address"] for field in row.get("fields", []))
                    except (ValueError, UnicodeError) as exc:
                        self.rejected.append({"kind": "type_descriptor", "address": address, "reason": str(exc)})
        starts = [row["entry"] for row in functions]
        ordered = sorted(functions, key=lambda row: row["entry"])
        starts = [row["entry"] for row in ordered]
        thread_pcs = []
        for thread in self.core.threads:
            pc = thread.get("registers", {}).get("rip")
            if pc is None:
                continue
            index = bisect_right(starts, pc) - 1
            match = ordered[index] if index >= 0 and pc < ordered[index]["end"] else None
            thread_pcs.append({"tid": thread.get("tid"), "pc": pc,
                               "function": match["name"] if match else None,
                               "meaning": "captured OS-thread PC only; not goroutine stack unwinding"})
        return {"schema": SCHEMA, "core": str(self.core.path),
                "target_files_opened": [str(self.core.path)], "uses_dwarf": False,
                "resident_elf_headers": resident_elfs,
                "build_info": builds, "pc_headers": headers, "functions": functions,
                "modules": modules, "types": types, "thread_pc_symbols": thread_pcs,
                "summary": {"function_count": len(functions),
                            "file_line_count": sum("file" in row for row in functions),
                            "module_count": len(modules),
                            "typelink_entry_count": sum(row["typelinks_count"] for row in modules),
                            "typelink_type_count": sum(row["discovery"] == "typelink" for row in types),
                            "reachable_type_descriptor_count": len(types),
                            "struct_type_count": sum(row["kind"] == "struct" for row in types),
                            "struct_field_count": sum(len(row.get("fields", [])) for row in types),
                            "kind_counts": dict(Counter(row["kind"] for row in types)),
                            "runtime_profile_eligible": version_supported,
                            "runtime_profile_accepted": bool(modules)},
                "scan_coverage": coverage, "module_reference_scan": module_coverage,
                "rejected_candidates": self.rejected,
                "elapsed_ms": (time.perf_counter_ns() - started) / 1000000,
                "core_bytes_read": self.core.bytes_read,
                "limits": ["Go 1.22.x amd64 schema is embedded; not automatic schema inference",
                           "types/fields describe available types, not variable names or live instances",
                           "typelinks is not a census of every source-language type",
                           "function presence is not execution or maliciousness evidence",
                           "does not enumerate heap allocations, goroutines, local variables or object graphs",
                           "does not reconstruct source code or inline call chains",
                           "Go plugin/shared-library relocated text section maps not implemented",
                           "scan budget may omit metadata in a larger Core"]}


def probe(core_path, max_functions=200000, max_types=100000, scan_budget=512 << 20):
    with CoreImage(core_path) as core:
        return Probe(core, max_functions, max_types, scan_budget).run()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("core", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--max-functions", type=int, default=200000)
    parser.add_argument("--max-types", type=int, default=100000)
    parser.add_argument("--scan-mib", type=int, default=512)
    args = parser.parse_args()
    result = probe(args.core, args.max_functions, args.max_types, args.scan_mib << 20)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"summary": result["summary"], "elapsed_ms": result["elapsed_ms"],
                      "out": str(args.out)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
