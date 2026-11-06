"""Explicit U3/U4 opt-ins. Neither references nor Capstone are loaded by default.

Reference knowledge is supplied by the analyst, never scraped from an incident
or silently generated from the evaluation targets. Similarity is a candidate
only and does not authorize layout handoff.
"""
from collections import defaultdict, deque
import hashlib
import json
from pathlib import Path
import re


def _document(path, schema):
    raw = Path(path).read_bytes()
    value = json.loads(raw)
    if value.get("schema") != schema or not isinstance(value.get("references"), list):
        raise ValueError("unsupported optional reference schema")
    return value, hashlib.sha256(raw).hexdigest()


def _abi_matches(module, reference):
    return all(module.get(k) == reference.get(k) for k in ("bits", "endian", "machine"))


def exact_references(core, modules, path, bases=()):
    document, digest = _document(path, "kdfs.exact-references/1")
    records = []
    for module in modules:
        if bases and module["base"] not in bases:
            continue
        matches = []
        for reference in document["references"]:
            if not _abi_matches(module, reference) or not module.get("build_id") or module["build_id"] != reference.get("build_id"):
                continue
            intervals, evidence, passed = [], [], True
            checks = reference.get("code_checks", [])
            if not 3 <= len(checks) <= 32:
                continue
            for check in checks:
                relative, length = check.get("relative_va"), check.get("length")
                if not isinstance(relative, int) or not isinstance(length, int) or not 1 <= length <= 4096 or relative < 0:
                    passed = False
                    break
                address = module["bias"] + relative
                if any(address < end and start < address + length for start, end in intervals):
                    passed = False
                    break
                if not any(ph["type"] == 1 and ph["flags"] & 1 and module["bias"] + ph["va"] <= address
                           and address + length <= module["bias"] + ph["va"] + ph["memsz"] for ph in module.get("phdrs", [])):
                    passed = False
                    break
                intervals.append((address, address + length))
                try:
                    raw = core.va(address, length)
                    if hashlib.sha256(raw).hexdigest() != check.get("sha256"):
                        passed = False
                        break
                    evidence.append(core.loc(va=address, length=length, raw=raw, kind="exact_reference_spot_check"))
                except (ValueError, OSError):
                    passed = False
                    break
            if passed:
                matches.append({"family": reference["family"], "reference_id": reference["id"],
                                "kind": "exact_reference", "version_hint": reference.get("version"),
                                "version_role": "order_and_crosscheck", "evidence": evidence})
        records.append({"module_base": module["base"], "claims": matches,
                        "conflict": len({row["family"] for row in matches}) > 1})
    return {"status": "run", "reference_sha256": digest, "modules": records,
            "meaning": "sampled binary identity; no layout or initialization validation"}


_NUMBER = re.compile(r"(?<![a-zA-Z0-9_])(?:-?0x[0-9a-f]+|\b\d{5,}\b)")
_PC = re.compile(r"\b(rip|eip|pc)[+-](?:0x[0-9a-f]+|\d+)")


def instruction_windows(raw, address, machine, bits, endian):
    """Yield stable-format normalized 12-instruction hashes; optional dependency."""
    import capstone
    if machine in (3, 62) and endian == "<":
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64 if bits == 64 else capstone.CS_MODE_32)
    elif machine == 183 and bits == 64:
        md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_BIG_ENDIAN if endian == ">" else 0)
    else:
        raise ValueError("unsupported fingerprint ABI")
    md.skipdata = True
    window = deque(maxlen=12)
    previous_end = None
    for va, size, mnemonic, operands in md.disasm_lite(raw, address):
        if mnemonic in (".byte", "int3") or previous_end not in (None, va):
            window.clear()
        previous_end = va + size
        if mnemonic in (".byte", "int3", "nop"):
            continue
        operands = operands.lower().replace(" ", "")
        if mnemonic.startswith(("j", "b.", "cb", "tb")) or mnemonic in ("call", "callq", "bl", "b", "blr", "br"):
            operands = _NUMBER.sub("TARGET", operands)
        operands = _PC.sub(lambda m: m[1] + "+ADDR", operands)
        window.append((va, mnemonic, mnemonic + "|" + operands))
        if len(window) == 12 and len({x[1] for x in window}) >= 4:
            digest = hashlib.blake2b("\n".join(x[2] for x in window).encode("ascii", "replace"), digest_size=12).hexdigest()
            yield digest, window[0][0], va + size - window[0][0]


def code_fingerprints(core, modules, path, bases=()):
    document, digest = _document(path, "kdfs.qualified-fingerprints/1")
    audit = document.get("qualification", {})
    if not audit.get("common_fingerprints_removed") or not audit.get("negative_controls"):
        return {"status": "not_run", "reason": "reference_not_negative_qualified", "reference_sha256": digest, "modules": []}
    # Local provenance must name the independent negative cohort and its hash.
    if not audit.get("negative_cohort_sha256") or not audit.get("method"):
        return {"status": "not_run", "reason": "qualification_provenance_missing", "reference_sha256": digest, "modules": []}
    background = set(document.get("common_hashes", []))
    results, remaining = [], 12 << 20
    for module in modules:
        if bases and module["base"] not in bases:
            continue
        relevant = [r for r in document["references"] if _abi_matches(module, r)]
        if not relevant:
            continue
        index = defaultdict(list)
        for reference in relevant:
            for item in reference.get("fingerprints", []):
                if item["hash"] not in background:
                    index[item["hash"]].append((reference["id"], item["function"]))
        hits, used, locations = defaultdict(lambda: defaultdict(set)), 0, defaultdict(list)
        error = None
        try:
            for ph in module.get("phdrs", []):
                if ph["type"] != 1 or not ph["flags"] & 1:
                    continue
                lo, hi = module["bias"] + ph["va"], module["bias"] + ph["va"] + ph["memsz"]
                for segment in core.loads:
                    start, stop = max(lo, segment["va"]), min(hi, segment["va"] + segment["filesz"])
                    if start >= stop or used >= 2 << 20 or remaining <= 0:
                        continue
                    length = min(stop - start, (2 << 20) - used, remaining)
                    raw = core.va(start, length)
                    used += length
                    remaining -= length
                    for token, va, width in instruction_windows(raw, start, module["machine"], module["bits"], module["endian"]):
                        for refid, function in index.get(token, ()):
                            hits[refid][function].add(token)
                            if len(locations[refid]) < 32:
                                locations[refid].append(core.loc(va=va, length=width, raw=raw[va-start:va-start+width], kind="code_similarity"))
        except ImportError:
            error = "capstone_not_installed"
        except (OSError, ValueError) as exc:
            error = str(exc)
        candidates = []
        for reference in relevant:
            functions = hits[reference["id"]]
            matched = set().union(*functions.values()) if functions else set()
            reference_hashes = {x["hash"] for x in reference.get("fingerprints", [])} - background
            ratio = len(matched) / len(reference_hashes) if reference_hashes else 0
            minimum = max(0.1, float(reference.get("negative_max_ratio", 1)) + 0.05)
            support = sum(len(values) >= 2 for values in functions.values())
            if len(matched) >= 18 and support >= 6 and ratio >= minimum:
                candidates.append({"family": reference["family"], "reference_id": reference["id"],
                                   "kind": "code_similarity_candidate", "matched_hashes": len(matched),
                                   "retained_reference_hashes": len(reference_hashes), "ratio": ratio,
                                   "negative_max_ratio": reference["negative_max_ratio"], "required_ratio": minimum,
                                   "supporting_reference_functions": support, "evidence": locations[reference["id"]],
                                   "layout_authorized": False})
        results.append({"module_base": module["base"], "candidates": candidates, "bytes_scanned": used,
                        "status": "partial" if error else "run", "reason": error})
    return {"status": "run", "reference_sha256": digest, "modules": results,
            "meaning": "candidate only; never a version or structural-readiness assertion"}
