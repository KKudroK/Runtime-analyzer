"""Go 1.27 메타데이터: buildinfo -> pcHeader -> moduledata -> 함수표 -> 프로파일.

대상 입력은 Core와 manifest뿐이다. 원본 실행파일, Go 소스, DWARF는 열지 않는다.
구조 정보는 버전별 Go 런타임 소스에서 가져온 도구 지식이며 증거가 아니다.

https://github.com/golang/go/blob/go1.27.3/src/runtime/symtab.go
https://github.com/golang/go/blob/go1.27.3/src/runtime/runtime2.go
https://github.com/golang/go/blob/go1.27.3/src/internal/abi/symtab.go

이 파일은 이전의 세 파일을 합친 것이다.
  * src/go_metadata_probe.py 의 공통 판독 메서드 (Probe)
  * analysis/recover_code.py 의 Go 1.27 판독기 (Go127CodeProbe)
  * analysis/go127_pipeline/profile.py 의 빌드 식별과 레이아웃 검증

Go 1.26+는 pcHeader.textStart를 0으로 둔다. 따라서 함수표 entry 오프셋은
검증된 moduledata.text를 기준으로 계산한다. 함수 구간의 끝은 다음 ftab
entry이므로 상한이며 패딩을 포함할 수 있다. 역어셈블은 존재하는 코드를
보여 줄 뿐 실행 이력이 아니다.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter
import re
import struct
import time

from .module_origin import bind_buildinfo_to_modules, classify_function, read_module_origin


class RejectedMetadata(ValueError):
    """A candidate did not satisfy the implemented metadata constraints."""


def require(condition, reason):
    if not condition:
        raise RejectedMetadata(reason)


BUILD_MAGIC = b"\xff Go buildinf:"
PC_MAGIC = b"\xf1\xff\xff\xff\x00\x00"
MAX_NAME = 16 << 10
MAX_BUILDINFO_MARKERS = 1024
MAX_MODINFO_TOTAL_BYTES = 8 << 20


class Probe:
    """Core 바이트를 읽는 공통 도구. 이전 실험판(go_metadata_probe.py)에서
    Go 1.27 경로가 실제로 쓰는 메서드만 옮겼다. 버전별 판독은 하위 클래스가 한다.
    """

    def __init__(self, core, max_functions=200000, scan_budget=512 << 20):
        self.core = core
        self.max_functions = max_functions
        self.scan_budget = scan_budget
        self.rejected = []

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


class UnsupportedProfile(ValueError):
    """The Core does not carry supported Go 1.27 build evidence."""


class Go127CodeProbe(Probe):
    def buildinfo(self, address):
        """Read exact patch and optional ``X:`` experiment suffix.

        ``Probe.buildinfo`` intentionally accepts a single Go version token.
        Go appends `` X:<GOEXPERIMENT>`` to runtime.buildVersion for nondefault
        experiments, so preserve the raw string and normalize only for the
        metadata-profile lookup.  The suffix remains part of build identity.
        """
        header = self.raw(address, 32)
        require(header.startswith(BUILD_MAGIC), "buildinfo magic mismatch")
        require(header[14] == 8 and header[15] & 2 and not header[15] & 1,
                "only little endian LP64 inline buildinfo supported")
        length, width = self.varint(address + 32)
        require(1 <= length <= 128, "bad Go version length")
        version = self.raw(address + 32 + width, length).decode("ascii")
        match = re.fullmatch(
            r"(go1\.\d+(?:\.\d+)?(?:[a-zA-Z0-9.+-]*))"
            r"(?: X:([A-Za-z0-9_,.+-]+))?", version)
        require(match is not None, "unrecognised Go version string")
        return {
            "address": address, "version": version,
            "version_base": match.group(1),
            "experiment_suffix": match.group(2),
            "evidence": self.evidence(address, 32 + width + length,
                                      "Go_inline_buildinfo_version"),
        }

    def mapped_executable(self, address, length=1):
        """Validate an executable VA even if its file-backed bytes were omitted."""
        return any(
            segment["flags"] & 1 and segment["va"] <= address
            and address + length <= segment["va"] + segment["memsz"]
            for segment in self.core.loads
        )

    def header(self, address):
        raw = self.raw(address, 72)
        require(raw[:6] == PC_MAGIC and raw[6] in (1, 2, 4) and raw[7] == 8,
                "unsupported pcHeader magic, quantum, or pointer size")
        nfunc, nfiles, unused_text, names, cu, files, pctab, pcln = struct.unpack_from(
            "<8Q", raw, 8)
        require(unused_text == 0, "Go 1.27 pcHeader unused text field is not zero")
        require(0 < nfunc <= self.max_functions and 0 < nfiles <= 1_000_000,
                "function or file count exceeds safety limit")
        require(72 <= names <= cu <= files <= pctab <= pcln < (1 << 30),
                "pcHeader table offsets are implausible")
        require(self.core.is_stored(address + pcln, nfunc * 8 + 4),
                "function table is not fully stored")
        return {
            "address": address, "magic": "0xfffffff1", "quantum": raw[6],
            "nfunc": nfunc, "nfiles": nfiles, "unused_text_field": unused_text,
            "funcname_base": address + names, "cu_base": address + cu,
            "file_base": address + files, "pctab_base": address + pctab,
            "pcln_base": address + pcln,
            "evidence": self.evidence(address, 72, "Go127_pcHeader"),
        }

    def moduledata(self, address, header):
        """Validate only the 1.27 prefix required for function recovery."""
        raw = self.raw(address, 200)
        word = lambda off: struct.unpack_from("<Q", raw, off)[0]
        require(word(0) == header["address"], "moduledata.pcHeader does not match")
        for field, offset, width in (
            ("funcname_base", 8, 1), ("cu_base", 32, 4),
            ("file_base", 56, 1), ("pctab_base", 80, 1),
            ("pcln_base", 104, 1),
        ):
            pointer, length, capacity = struct.unpack_from("<QQQ", raw, offset)
            require(pointer == header[field] and 0 < length <= capacity < (1 << 30),
                    f"moduledata {field} slice mismatch")
            require(self.core.is_stored(pointer, length * width),
                    f"moduledata {field} bytes are not stored")
        ftab_pointer, ftab_length, ftab_capacity = struct.unpack_from("<QQQ", raw, 128)
        require(ftab_pointer == header["pcln_base"] and
                ftab_length == header["nfunc"] + 1 and
                ftab_length <= ftab_capacity <= self.max_functions + 2,
                "moduledata ftab slice mismatch")
        minpc, maxpc, text, etext = (word(160), word(168), word(176), word(184))
        require(0 < text <= minpc < maxpc <= etext and
                self.mapped_executable(text),
                "moduledata executable range is invalid or not mapped")
        require(self.core.is_stored(ftab_pointer, ftab_length * 8),
                "moduledata ftab bytes are not stored")
        first_entry = self.u32(ftab_pointer)
        final_entry = self.u32(ftab_pointer + header["nfunc"] * 8)
        require(text + first_entry == minpc and text + final_entry == maxpc,
                "moduledata minpc/maxpc disagree with function table")
        return {
            "address": address, "pc_header_address": header["address"],
            "text": text, "etext": etext, "minpc": minpc, "maxpc": maxpc,
            "ftab_pointer": ftab_pointer, "ftab_length": ftab_length,
            "validation": "pcHeader pointer, five table slices, ftab, and executable text",
            "evidence": self.evidence(address, 200, "Go127_moduledata_prefix"),
        }

    def functions(self, header, module):
        table = self.raw(header["pcln_base"], header["nfunc"] * 8 + 4)
        rows, rejected = [], []
        for index in range(header["nfunc"]):
            try:
                entry, func_offset = struct.unpack_from("<II", table, index * 8)
                next_entry = struct.unpack_from("<I", table, (index + 1) * 8)[0]
                require(entry <= next_entry and
                        func_offset >= (header["nfunc"] + 1) * 8,
                        "ftab entry or function offset invalid")
                desc_va = header["pcln_base"] + func_offset
                desc = self.raw(desc_va, 44)
                entry_again, name_offset = struct.unpack_from("<Ii", desc)
                require(entry_again == entry and
                        0 <= name_offset < header["cu_base"] - header["funcname_base"],
                        "_func entry or name offset mismatch")
                name_va = header["funcname_base"] + name_offset
                name = self.core.read_cstring(
                    name_va, min(MAX_NAME, header["cu_base"] - name_va)
                ).decode("utf-8", "strict")
                require(bool(name) and not any(ord(ch) < 32 for ch in name),
                        "invalid function name")
                pc, end_pc = module["text"] + entry, module["text"] + next_entry
                require(module["minpc"] <= pc < module["maxpc"] and
                        end_pc <= module["etext"], "function PC outside module text")
                pcsp, pcfile, pcln, npcdata, cuoff, startline = struct.unpack_from(
                    "<IIIIIi", desc, 16)
                row = {
                    "index": index, "name": name, "entry": pc, "end": end_pc,
                    "module_va": module["address"],
                    "upper_bound_bytes": end_pc - pc,
                    "zero_sized_entry": end_pc == pc,
                    "descriptor_va": desc_va, "name_va": name_va,
                    "ftab_entry_va": header["pcln_base"] + index * 8,
                    "start_line": startline,
                    "code_range_stored": self.core.is_stored(pc, end_pc - pc),
                    "code_range_executable": self.executable(pc, end_pc - pc),
                }
                try:
                    line = self.pcvalue(header, pcln, pc, pc)
                    file_index = self.pcvalue(header, pcfile, pc, pc)
                    require(cuoff != 0xffffffff and file_index >= 0,
                            "file index unavailable")
                    file_off_va = header["cu_base"] + (cuoff + file_index) * 4
                    require(header["cu_base"] <= file_off_va and
                            file_off_va + 4 <= header["file_base"],
                            "file index outside cutab")
                    file_offset = self.u32(file_off_va)
                    require(file_offset != 0xffffffff and
                            header["file_base"] + file_offset < header["pctab_base"],
                            "file name offset invalid")
                    file_va = header["file_base"] + file_offset
                    raw_file = self.core.read_cstring(
                        file_va, min(MAX_NAME, header["pctab_base"] - file_va))
                    row.update(file=raw_file.decode("utf-8", "replace"),
                               line_at_entry=line, file_name_va=file_va,
                               file_name_evidence=self.evidence(
                                   file_va, len(raw_file) + 1,
                                   "Go127_source_file_name"))
                except (ValueError, UnicodeError) as exc:
                    row["file_line_status"] = f"unavailable: {exc}"
                row["metadata_evidence"] = [
                    self.evidence(row["ftab_entry_va"], 8,
                                  "Go127_function_table_entry"),
                    self.evidence(desc_va, 44, "Go127_function_descriptor"),
                    self.evidence(name_va, len(name.encode("utf-8")) + 1,
                                  "Go127_function_name"),
                ]
                rows.append(row)
            except (ValueError, UnicodeError) as exc:
                rejected.append({"index": index, "reason": str(exc)})
        return rows, rejected

    def run_code(self):
        require((self.core.bits, self.core.machine, self.core.endian) == (64, 62, "<"),
                "only Linux/amd64 ELF64 Core is supported")
        started = time.perf_counter_ns()
        matches, scan = self.scan([PC_MAGIC, BUILD_MAGIC])
        builds = []
        build_markers = sorted(matches[BUILD_MAGIC])
        if len(build_markers) > MAX_BUILDINFO_MARKERS:
            self.rejected.append({
                "kind": "buildinfo_budget", "reason": "candidate count limit",
                "candidate_count": len(build_markers),
                "processed": MAX_BUILDINFO_MARKERS})
        modinfo_bytes_remaining = MAX_MODINFO_TOTAL_BYTES
        for address in build_markers[:MAX_BUILDINFO_MARKERS]:
            try:
                build = self.buildinfo(address)
                if re.fullmatch(r"go1\.27(?:\.\d+)?", build["version_base"]):
                    build["module_info"] = read_module_origin(
                        self, build, max_modinfo_bytes=modinfo_bytes_remaining)
                    if build["module_info"].get("evidence") is not None:
                        modinfo_bytes_remaining -= build["module_info"]["location"]["length"]
                    build["settings"] = read_build_settings(self, build)
                builds.append(build)
            except (ValueError, UnicodeError) as exc:
                self.rejected.append(
                    {"kind": "buildinfo", "address": address, "reason": str(exc)})
        supported_builds = [
            row for row in builds if re.fullmatch(
                r"go1\.27(?:\.\d+)?", row["version_base"])]
        if not supported_builds:
            observed = sorted({row["version"] for row in builds})
            raise UnsupportedProfile(
                f"Go 1.27 buildinfo required in Core; observed={observed}")
        headers = []
        for address in sorted(matches[PC_MAGIC]):
            try:
                headers.append(self.header(address))
            except (ValueError, UnicodeError) as exc:
                self.rejected.append(
                    {"kind": "pcHeader", "address": address, "reason": str(exc)})
        if not headers:
            raise RejectedMetadata("no valid Go 1.27 pcHeader in stored Core bytes")
        resident_elfs = self.resident_elfs()
        references, ref_scan = self.scan(
            [struct.pack("<Q", row["address"]) for row in headers],
            writable_only=True)
        modules = []
        for header in headers:
            needle = struct.pack("<Q", header["address"])
            for address in sorted(references[needle]):
                if address % 8:
                    continue
                try:
                    module = self.moduledata(address, header)
                    # If an embedded ELF header is resident, use it to tighten
                    # the buildinfo-to-module association. Lack of that header
                    # does not conjure any absent code bytes into the Core.
                    matching_elfs = [
                        elf for elf in resident_elfs
                        if self.inside_elf(elf, header["address"], 72)
                        and self.inside_elf(elf, address, 200)
                        and self.inside_elf(elf, module["text"])
                        and any(self.inside_elf(elf, b["address"]) for b in supported_builds)
                    ]
                    containing_elfs = [
                        elf for elf in resident_elfs
                        if self.inside_elf(elf, header["address"], 72)
                    ]
                    if containing_elfs and not matching_elfs:
                        raise RejectedMetadata(
                            "resident ELF contains pcHeader but does not bind module, "
                            "text, and buildinfo")
                    module["pc_header"] = header
                    module["resident_elf_header"] = (
                        matching_elfs[0]["header_address"]
                        if len(matching_elfs) == 1 else None)
                    module["resident_elf_headers"] = [
                        elf["header_address"] for elf in matching_elfs]
                    modules.append(module)
                except (ValueError, UnicodeError) as exc:
                    self.rejected.append({
                        "kind": "moduledata", "address": address,
                        "pc_header": header["address"], "reason": str(exc)})
        unique = {(m["address"], m["pc_header_address"]): m for m in modules}
        modules = list(unique.values())
        if not modules:
            raise RejectedMetadata(
                "no validated Go 1.27 moduledata; code addresses cannot be computed")
        # A resident ELF binds buildinfo, moduledata, and code to one mapped
        # image.  Without that header, a single build and single module is a
        # bounded candidate; multiple candidates must not borrow builds[0].
        builds_by_address = {build["address"]: build for build in supported_builds}
        bind_buildinfo_to_modules(
            modules, supported_builds, resident_elfs, self.inside_elf)
        functions, bad_functions = [], []
        for module in modules:
            rows, rejected = self.functions(module["pc_header"], module)
            functions.extend(rows)
            bad_functions.extend(rejected)
        modules_by_address = {module["address"]: module for module in modules}
        for function in functions:
            binding = modules_by_address[function["module_va"]]["build_info_binding"]
            build = builds_by_address.get(binding["buildinfo_va"])
            function.update(classify_function(
                function, build["module_info"] if build else None, binding))
        functions.sort(key=lambda row: row["entry"])
        starts = [row["entry"] for row in functions]
        threads = []
        for thread in self.core.threads:
            pc = thread.get("registers", {}).get("rip")
            if pc is None:
                continue
            index = bisect_right(starts, pc) - 1
            match = functions[index] if index >= 0 and pc < functions[index]["end"] else None
            threads.append({
                "tid": thread.get("tid"), "rip": pc,
                "function": match["name"] if match else None,
                "note": "OS-thread RIP only; not a goroutine stack trace",
            })
        app = [row for row in functions if row["category"] == "application"]
        return {
            "schema": "go127-core-code-reconstruction/1",
            "target_inputs_opened": [str(self.core.path)],
            "uses_original_executable": False, "uses_source": False,
            "uses_dwarf": False,
            "build_info": builds, "pc_headers": headers,
            "modules": modules, "functions": functions,
            "rejected_functions": bad_functions,
            "thread_pc_symbols": threads,
            "scan_coverage": scan, "module_reference_scan": ref_scan,
            "rejected_candidates": self.rejected,
            "summary": {
                "go_version": sorted({b["version_base"] for b in supported_builds}),
                "buildinfo_markers_seen": len(build_markers),
                "buildinfo_markers_processed": min(len(build_markers), MAX_BUILDINFO_MARKERS),
                "modinfo_bytes_read": MAX_MODINFO_TOTAL_BYTES - modinfo_bytes_remaining,
                "modinfo_read_budget_bytes": MAX_MODINFO_TOTAL_BYTES,
                "function_count": len(functions),
                "rejected_function_count": len(bad_functions),
                "categories": dict(Counter(row["category"] for row in functions)),
                "application_function_count": len(app),
                "application_code_ranges_stored": sum(
                    row["code_range_stored"] and row["code_range_executable"]
                    for row in app),
                "os_thread_pc_count": len(threads),
                "note": "function count is linked-binary entries, not authored source functions",
            },
            "elapsed_ms": (time.perf_counter_ns() - started) / 1_000_000,
            "core_bytes_read": self.core.bytes_read,
            "limits": [
                "Native code is not original Go source text.",
                "Intervals from adjacent ftab entries are upper bounds and may include padding.",
                "Direct call edges are possible calls, not proof of execution.",
                "Inlined source functions may not have separate entries.",
                "Current goroutine frames, objects, and values are not decoded here.",
                "Missing executable mappings are not filled from target files.",
            ],
        }


PROFILE = {
    "id": "go1.27.0-1.27.3-metadata-linux-amd64-lp64-candidate",
    "candidate_versions": ("go1.27.0", "go1.27.1", "go1.27.2", "go1.27.3"),
    "core_tested_versions": ("go1.27.3",),
    "runtime_private_profile_id": "go1.27.3-linux-amd64-lp64",
    "tested_settings": {"GOOS": "linux", "GOARCH": "amd64",
                        "GOAMD64": "v1", "CGO_ENABLED": "0"},
    # pcHeader/moduledata declarations were checked in the four tagged
    # runtime/symtab.go sources.  This does not establish equal compiled
    # offsets for other build settings or equal private runtime structures.
    # 이 앞 0..199 바이트는 기존 Go127CodeProbe.moduledata가 검증한다.
    "tail_offsets": {
        "data": 208, "edata": 216, "bss": 224, "ebss": 232,
        "gcdata": 280, "gcbss": 288,
        "types": 296, "typedesclen": 304, "etypes": 312,
        "itaboffset": 320, "itabsize": 328,
        "rodata": 336, "gofunc": 344, "epclntab": 352,
    },
    "source": [
        "https://github.com/golang/go/blob/go1.27.0/src/runtime/symtab.go",
        "https://github.com/golang/go/blob/go1.27.1/src/runtime/symtab.go",
        "https://github.com/golang/go/blob/go1.27.2/src/runtime/symtab.go",
        "https://github.com/golang/go/blob/go1.27.3/src/runtime/symtab.go",
        "https://github.com/golang/go/blob/go1.27.3/src/cmd/link/internal/ld/data.go",
    ],
}


class ProfiledProbe(Go127CodeProbe):
    """기존 함수 판독기를 재사용하면서 Go 1.27 타입 구간까지 검증한다."""

    def moduledata(self, address: int, header: dict) -> dict:
        # 기존 구현이 pcHeader 포인터, 다섯 메타데이터 slice, ftab 길이,
        # text/minpc/maxpc를 확인한다. 검증이 실패하면 이 함수는 오지 않는다.
        module = super().moduledata(address, header)
        tail = self.raw(address + 200, 160)

        def word(offset: int) -> int:
            return struct.unpack_from("<Q", tail, offset - 200)[0]

        value = {name: word(offset) for name, offset in PROFILE["tail_offsets"].items()}
        types, desc_len, etypes = value["types"], value["typedesclen"], value["etypes"]
        itab_begin = types + value["itaboffset"]
        itab_end = itab_begin + value["itabsize"]

        # 타입 설명자와 itab이 차례로 놓이는 1.27 레이아웃을 검사한다.
        # 범위를 알아냈다는 사실은 타입 객체를 실제 해독했다는 뜻이 아니다.
        require(types % 8 == 0 and 0 < desc_len < (1 << 31),
                "type descriptor base/length is implausible")
        require(types + desc_len <= itab_begin <= itab_end <= etypes,
                "type and itab ranges contradict Go 1.27 layout")
        require(self.core.is_stored(types, 8), "first type descriptor missing")
        require(value["data"] <= value["edata"] and value["bss"] <= value["ebss"],
                "data/bss region is inverted")

        module["layout"] = {
            "type_descriptor_range": [types, types + desc_len],
            "itab_range": [itab_begin, itab_end],
            "all_type_data_range": [types, etypes],
            "data_range": [value["data"], value["edata"]],
            "bss_range": [value["bss"], value["ebss"]],
            "gcdata": value["gcdata"], "gcbss": value["gcbss"],
            "rodata": value["rodata"], "gofunc": value["gofunc"],
            "epclntab": value["epclntab"],
            "descriptor_bytes_fully_stored": self.core.is_stored(types, desc_len),
            "itab_bytes_fully_stored": self.core.is_stored(itab_begin, value["itabsize"]),
            "evidence": self.evidence(address + 200, 160,
                                      "Go127_moduledata_layout_tail"),
        }
        module["validation"] += ", type/itab/data/bss bounds"
        return module


def read_build_settings(probe: ProfiledProbe, build: dict) -> dict:
    """buildinfo의 두 번째 varint 문자열에서 빌드 설정을 읽는다.

    Go version 문자열만 추출하는 기존 Probe 위에 설정 문자열 파서를 얹는다.
    파싱 실패는 빈 설정을 만들어 확정 판정으로 바꾸지 않고 이유를 남긴다.
    """
    module_info = build.get("module_info")
    if module_info and module_info.get("status") == "unavailable":
        # The settings share the same framed string as the module rows.  A
        # damaged frame cannot safely assert either provenance or layout key.
        return {"values": {}, "status": "unavailable",
                "reason": module_info.get("reason") or "invalid Go modinfo framing"}
    try:
        address = build["address"] + 32
        length, width = probe.varint(address)
        address += width + length
        mod_len, width = probe.varint(address)
        require(mod_len <= (1 << 20), "buildinfo settings exceed 1 MiB")
        raw = probe.raw(address + width, mod_len)
        settings = {}
        for line in raw.decode("utf-8", "replace").splitlines():
            if line.startswith("build\t") and "=" in line:
                key, val = line[len("build\t"):].split("=", 1)
                settings[key] = val
        return {"values": settings,
                "evidence": probe.evidence(address, width + mod_len,
                                            "Go_inline_buildinfo_settings")}
    except (ValueError, UnicodeError) as exc:
        return {"values": {}, "status": "unavailable", "reason": str(exc)}


def check_profile(probe: ProfiledProbe, recovery: dict) -> dict:
    """Preserve exact build identity while validating a candidate layout.

    Matching moduledata proves the tested metadata fields for *this Core*.
    It does not validate every runtime-private structure or another patch's
    compiled object layout.  Multiple different Go patch markers are
    ambiguous, so they never silently select the first match.
    """
    builds = [b for b in recovery["build_info"]
              if b.get("version_base", b["version"].split(" X:", 1)[0])
              in PROFILE["candidate_versions"]]
    require(bool(builds), "supported Go 1.27.0-1.27.3 buildinfo absent")
    versions = {b.get("version_base", b["version"].split(" X:", 1)[0])
                for b in builds}
    require(len(versions) == 1,
            f"ambiguous Go patch versions in Core: {sorted(versions)}")
    version = next(iter(versions))
    build = builds[0]
    settings = build.get("settings") or read_build_settings(probe, build)
    values = settings["values"]
    settings_per_build = [row.get("settings") or read_build_settings(probe, row)
                          for row in builds]
    identity_keys = ("GOOS", "GOARCH", "GOAMD64", "CGO_ENABLED", "GOEXPERIMENT")
    settings_consistent = all(
        candidate["version"] == build["version"] and
        row.get("status") != "unavailable" and
        tuple(row["values"].get(key) for key in identity_keys) ==
        tuple(values.get(key) for key in identity_keys)
        for candidate, row in zip(builds, settings_per_build))
    for key, expected in (("GOOS", "linux"), ("GOARCH", "amd64")):
        if key in values:
            require(values[key] == expected, f"unsupported {key}={values[key]}")
    experiment_suffix = build.get("experiment_suffix")
    if experiment_suffix is None and " X:" in build["version"]:
        experiment_suffix = build["version"].split(" X:", 1)[1]
    recorded_experiment = values.get("GOEXPERIMENT")
    require(not (recorded_experiment and experiment_suffix and
                 recorded_experiment != experiment_suffix),
            "conflicting GOEXPERIMENT settings and buildVersion suffix")
    # GOEXPERIMENT may be recorded in runtime.buildVersion's X: suffix, not
    # as a separate BuildInfo Settings entry.  Keep both raw observations.
    experiment = recorded_experiment or experiment_suffix or "unrecorded"
    tested = (settings_consistent and version == "go1.27.3" and
              all(values.get(k) == v for k, v in
                  PROFILE["tested_settings"].items()) and
              experiment in ("unrecorded", "none"))
    return {
        "id": PROFILE["id"],
        "key": {"version": version,
                "build_version_raw": build["version"],
                **{key: values.get(key, "unrecorded") for key in
                   ("GOOS", "GOARCH", "GOAMD64", "CGO_ENABLED")},
                "GOEXPERIMENT": experiment},
        "layout_group": {
            "id": PROFILE["id"],
            "candidate_versions": list(PROFILE["candidate_versions"]),
            "core_tested_versions": list(PROFILE["core_tested_versions"]),
            "status": ("core_tested_baseline" if tested
                       else "candidate_build_core_structure_validated"),
            "scope": "pcHeader, moduledata prefix/tail, ftab and type/itab ranges",
        },
        "runtime_private_layout_status": (
            "eligible_tested_baseline" if tested else "unverified_build"),
        "runtime_private_profile_id": (
            PROFILE["runtime_private_profile_id"] if tested else None),
        "tested_build_settings_match": tested,
        "multiple_build_settings_consistent": settings_consistent,
        "buildinfo_candidate_count": len(builds),
        "settings": settings,
        "build_evidence": build["evidence"],
        "source_layout_refs": PROFILE["source"],
    }
