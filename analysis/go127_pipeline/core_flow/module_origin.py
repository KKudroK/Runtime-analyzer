"""Recover recorded Go module provenance and classify function ownership.

The result is a *build-origin hint*, not evidence that a function executed or
that its recorded module path identifies the true author.  Only bytes already
stored in the Core are read.  Unknown or ambiguous provenance stays unknown.
"""
from __future__ import annotations

import re
from urllib.parse import unquote_to_bytes


# cmd/go/internal/modload.ModInfoData in Go 1.27.  debug/buildinfo strips this
# 16-byte framing only when the trailing newline is in the expected position.
INFO_START = bytes.fromhex("3077af0c9274080241e1c107e6d618e6")
INFO_END = bytes.fromhex("f932433186182072008242104116d8f2")
MAX_MODINFO = 1 << 20


def _module(fields: list[str]) -> dict:
    """Parse one mod/dep/replace row in runtime/debug.BuildInfo.String()."""
    if len(fields) not in (2, 3) or not fields[0]:
        raise ValueError("invalid module row")
    return {"path": fields[0], "version": fields[1],
            "sum": fields[2] if len(fields) == 3 else "", "replace": None}


def _parse_lines(payload: bytes) -> dict:
    """Read module rows without inferring a main module from the path row."""
    text = payload.decode("utf-8", "strict")
    if text and not text.endswith("\n"):
        raise ValueError("modinfo has an incomplete final line")
    package_path = None
    main_module = None
    dependencies = []
    previous = None
    for line in text.splitlines():
        if line.startswith("path\t"):
            value = line[5:]
            if package_path is not None and package_path != value:
                raise ValueError("conflicting main package paths")
            package_path = value
            previous = None
        elif line.startswith(("mod\t", "dep\t")):
            kind, *fields = line.split("\t")
            item = _module(fields)
            if kind == "mod":
                if main_module is not None:
                    raise ValueError("multiple main module rows")
                main_module = item
            else:
                dependencies.append(item)
            previous = item
        elif line.startswith("=>\t"):
            if previous is None or previous["replace"] is not None:
                raise ValueError("replacement without preceding module")
            previous["replace"] = _module(line.split("\t")[1:])
            previous = None
        else:
            # Build settings (including Go-quoted values) are handled by the
            # existing profile parser. Unknown future rows cannot prove origin.
            previous = None
    return {"package_path": package_path, "main_module": main_module,
            "dependencies": dependencies}


def read_module_origin(probe, build: dict, *, max_modinfo_bytes: int = MAX_MODINFO) -> dict:
    """Read the second inline buildinfo string, preserving its Core location.

    A damaged or absent modinfo never becomes an asserted module path.  This
    parser follows the Go 1.18+ inline buildinfo layout used by this analyzer.
    """
    result = {"status": "unavailable", "package_path": None,
              "main_module": None, "dependencies": [], "evidence": None,
              "location": None, "reason": "module metadata not read"}
    try:
        at = build["address"] + 32
        version_len, width = probe.varint(at)
        at += width + version_len
        mod_len, width = probe.varint(at)
        at += width
        result["location"] = {"va": at, "length": mod_len}
        if mod_len > MAX_MODINFO:
            raise ValueError("modinfo exceeds 1 MiB")
        if mod_len > max_modinfo_bytes:
            raise ValueError("aggregate modinfo read budget exhausted")
        if not mod_len:
            raise ValueError("Go module information is empty")
        raw = probe.raw(at, mod_len)
        if len(raw) != mod_len:
            raise ValueError("modinfo bytes are incomplete")
        result["evidence"] = probe.evidence(at, mod_len, "Go_inline_modinfo")
        if (len(raw) < 33 or raw[-17] != 10 or
                not raw.startswith(INFO_START) or not raw.endswith(INFO_END)):
            raise ValueError("Go module information framing is absent or invalid")
        result.update(_parse_lines(raw[16:-16]))
        if result["main_module"] and result["main_module"]["path"] not in (
                "", "command-line-arguments"):
            result["status"] = "ok"
            result["reason"] = None
        else:
            result["status"] = "module_path_missing"
            result["reason"] = "framed buildinfo has no usable main module row"
    except (ValueError, UnicodeError, IndexError, KeyError) as exc:
        result["status"] = "unavailable"
        result["reason"] = str(exc)
    return result


def function_package(name: str) -> str | None:
    """Extract the package from a Go function name, as debug/gosym does.

    Generic type arguments may contain '/' and '.', so mask balanced brackets
    before finding the last slash and the first following dot.  Go escapes dots
    in the final package-path element as %2e; decode the prefix afterward.
    """
    if not name or name.startswith(("go:", "type:")):
        return None
    masked = list(name)
    depth = 0
    for i, char in enumerate(name):
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth < 0:
                return None
        elif depth:
            masked[i] = "_"
    if depth:
        return None
    masked_name = "".join(masked)
    after_slash = masked_name.rfind("/") + 1
    dot = masked_name.find(".", after_slash)
    if dot <= 0:
        return None
    prefix = name[:dot]
    if re.search(r"%(?![0-9a-fA-F]{2})", prefix):
        return None
    try:
        return unquote_to_bytes(prefix).decode("utf-8", "strict")
    except UnicodeError:
        return None


def _matches(package: str, module_path: str) -> bool:
    return package == module_path or package.startswith(module_path + "/")


def bind_buildinfo_to_modules(modules: list[dict], builds: list[dict],
                              resident_elfs: list[dict], inside_elf) -> None:
    """Bind each moduledata to one buildinfo or record why that is impossible.

    Mutates only the module's binding field. A resident ELF takes precedence;
    the single-candidate fallback is used only for one module and one build.
    """
    elfs_by_header = {elf["header_address"]: elf for elf in resident_elfs}
    for module in modules:
        elf_headers = module.get("resident_elf_headers", [])
        if len(elf_headers) == 1:
            elf = elfs_by_header[elf_headers[0]]
            candidates = [build for build in builds
                          if inside_elf(elf, build["address"])]
            status = "resident_elf_bound" if len(candidates) == 1 else "ambiguous"
            reason = None if len(candidates) == 1 else (
                "resident ELF contains multiple Go buildinfo candidates")
        elif not elf_headers and len(modules) == len(builds) == 1:
            candidates, status, reason = builds, "single_candidate", None
        else:
            candidates, status, reason = [], "ambiguous", (
                "moduledata cannot be uniquely associated with buildinfo")
        module["build_info_binding"] = {
            "status": status,
            "buildinfo_va": candidates[0]["address"] if status != "ambiguous" else None,
            "reason": reason,
        }


def classify_function(function: dict, origin: dict | None,
                      binding: dict | None) -> dict:
    """Classify recorded build origin; fail closed when association is weak."""
    name = function["name"]
    package = function_package(name)
    binding = binding or {"status": "unavailable", "reason": "no buildinfo binding"}
    basis = {"rule": None, "module_path": None,
             "buildinfo_va": binding.get("buildinfo_va"),
             "binding_status": binding["status"], "reason": None}

    if name.startswith("main."):
        basis["rule"] = "main_package_name"
        return {"category": "application", "package_path": "main",
                "category_basis": basis}
    if name.startswith(("runtime.", "internal/runtime.")):
        basis["rule"] = "runtime_package_name"
        return {"category": "runtime", "package_path": package,
                "category_basis": basis}

    if binding["status"] not in ("resident_elf_bound", "single_candidate"):
        basis.update(rule="unavailable", reason=binding.get("reason"))
    elif not origin or origin.get("status") != "ok":
        basis.update(rule="unavailable", reason=(origin or {}).get("reason") or
                     "main module metadata unavailable")
    elif package is None:
        basis.update(rule="unavailable", reason="function package name unavailable")
    else:
        main = origin["main_module"]["path"]
        candidates = []
        if _matches(package, main):
            candidates.append((len(main), "application", main))
        for dep in origin["dependencies"]:
            path = dep["path"]
            # Replacement location does not change the import path recorded
            # in function symbols.  The original dependency path is matched.
            if path and _matches(package, path):
                candidates.append((len(path), "dependency", path))
        if candidates:
            longest = max(length for length, _, _ in candidates)
            best = {(kind, path) for length, kind, path in candidates
                    if length == longest}
            if len(best) == 1:
                kind, path = best.pop()
                basis.update(rule="main_module_path" if kind == "application"
                             else "dependency_module_path", module_path=path)
                return {"category": kind, "package_path": package,
                        "category_basis": basis}
            basis.update(rule="ambiguous", reason="overlapping module paths")
        else:
            basis.update(rule="unmatched", reason="no main/dependency module path matches")
    return {"category": "other_or_unknown", "package_path": package,
            "category_basis": basis}
