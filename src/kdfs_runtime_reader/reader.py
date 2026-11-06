"""U1 -> U2 -> opt-in U3/U4 -> U5 -> shared U7 -> one data-only handoff."""
from collections import Counter
import hashlib
import json
from time import perf_counter

from . import __version__
from .cache import common_with_cache
from .core import CoreImage
from .families import FAMILY_PLUGINS, identify_families
from .handoff import build_requests
from .inventory import collect_inventory
from .layouts import select_layout
from .optional import code_fingerprints, exact_references
from .options import ReaderOptions


class EvidenceBook:
    """Deduplicate provenance while retaining full fields in the module records."""
    def __init__(self):
        self.records = {}

    def add(self, records):
        ids = []
        for record in records:
            if not isinstance(record, dict):
                continue
            digest = hashlib.sha256(json.dumps(record, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:24]
            identity = "ev:" + digest
            self.records.setdefault(identity, dict(record, evidence_id=identity))
            ids.append(identity)
        return list(dict.fromkeys(ids))


def _next(module, state):
    if state == "connected":
        return ["specialized_analyzer_interface"]
    if state == "layout_unsupported":
        return ["layout_backlog", "common_results"]
    if state == "no_analyzer":
        return ["carving", "analyzer_backlog"]
    values = []
    if module.get("residency", {}).get("code_stored_bytes", 0):
        values.append("native_analysis")
    values.extend(["optional_fingerprint", "plugin_backlog"])
    return values


def _assessment(core, module, family, identity, options, book):
    plugin = next((x for x in FAMILY_PLUGINS if x["family"] == family), None)
    supporting = [c for c in identity["claims"] if c["family"] == family and c.get("accepted_as_implementation", True)]
    evidence = [e for c in supporting for e in c.get("evidence", [])]
    versions = [v for v in identity["version_observations"] if v.get("family") == family]
    assessment = {"family": family, "state": "no_analyzer", "reason": "analyzer_not_registered",
                  "layout": None, "initialized": None, "version_observations": versions,
                  "evidence": evidence, "evidence_ids": book.add(evidence),
                  "identity_precision": "api_family" if family == "quickjs" else "implementation_evidence",
                  "structure_validation_performed": False,
                  "safe_mode": {"status": "not_run", "reason": "object_recovery_outside_reader_scope"}}
    if identity.get("similarity_only"):
        assessment["reason"] = "similarity_candidate_only"
        assessment["identity_precision"] = "code_similarity_candidate"
    elif plugin and plugin["kind"] == "analyzer":
        assessment["state"] = "layout_unsupported"
        if identity["conflict"]:
            assessment["reason"] = "identity_conflict"
        elif not options.layout_checks:
            assessment["reason"] = "layout_check_disabled"
        else:
            ordering = versions + [{"family": family, "version": h["value"], "source": h["source"], "role": h["role"]}
                                   for h in identity["hints"] if h.get("value")]
            result = select_layout(core, module, family, ordering)
            assessment["layout_check"] = result
            assessment["structure_validation_performed"] = True
            assessment["initialized"] = result.get("initialized")
            assessment["reason"] = result.get("reason")
            assessment["evidence"].extend(result.get("evidence", []))
            assessment["evidence_ids"] = book.add(assessment["evidence"])
            if result.get("status") in ("exact", "range") and result.get("initialized"):
                layout = dict(result.get("layout") or {})
                layout["match"] = result["status"]
                if layout.get("id"):
                    assessment.update(state="connected", layout=layout, reason=None)
    assessment["next"] = _next(module, assessment["state"])
    assessment["depth"] = "exact" if assessment["state"] == "connected" else "common"
    return assessment


def analyze(core, manifest=None, options=None):
    """Read one capture, without opening target binaries or executing analyzers.

    Stage times cover Core construction through result assembly. Serialization
    and batch write belong to the CLI/benchmark boundary. Input hashing is only
    done by the optional common cache and is then included in U7 time.
    """
    settings = ReaderOptions.from_mapping(options)
    started, times = perf_counter(), {}
    with CoreImage(core) as image:
        initial_stat = image.path.stat()
        stage = perf_counter()
        inventory = collect_inventory(image, manifest, settings.inventory_limits)
        times["u1_ms"] = (perf_counter() - started) * 1000
        modules, book = inventory["modules"], EvidenceBook()
        stage = perf_counter()
        identities = {m["base"]: identify_families(image, m, settings.symbol_thresholds) for m in modules}
        times["u2_ms"] = (perf_counter() - stage) * 1000
        stage = perf_counter()
        exact = exact_references(image, modules, settings.exact_reference_path, settings.optional_module_bases) if settings.exact_reference_path else {"status": "off", "modules": []}
        times["u3_ms"] = (perf_counter() - stage) * 1000
        for match in exact["modules"]:
            identity = identities[match["module_base"]]
            identity["claims"].extend(match["claims"])
            identity["families"] = sorted(set(identity["families"]) | {c["family"] for c in match["claims"]})
            identity["conflict"] = identity["conflict"] or match["conflict"] or len(identity["families"]) > 1
            identity["hints"].extend({"value": c.get("version_hint"), "source": "exact_reference", "role": "order_and_crosscheck"} for c in match["claims"] if c.get("version_hint"))
        stage = perf_counter()
        fingerprint = code_fingerprints(image, modules, settings.fingerprint_reference_path, settings.optional_module_bases) if settings.fingerprint_reference_path else {"status": "off", "modules": []}
        times["u4_ms"] = (perf_counter() - stage) * 1000
        for match in fingerprint["modules"]:
            candidates = match.get("candidates", [])
            identity = identities[match["module_base"]]
            if len({c["family"] for c in candidates}) == 1 and not identity["families"]:
                identity["claims"].extend(candidates)
                identity["families"] = [candidates[0]["family"]]
                identity["similarity_only"] = True
            elif candidates:
                identity["similarity_candidates"] = candidates
        stage = perf_counter()
        records = []
        for module in modules:
            identity = identities[module["base"]]
            assessments = [_assessment(image, module, family, identity, settings, book) for family in identity["families"]]
            states = {a["state"] for a in assessments}
            state = "connected" if "connected" in states else "layout_unsupported" if "layout_unsupported" in states else "no_analyzer" if states else "unidentified"
            record = {k: value for k, value in module.items() if k != "symbols"}
            record.update(module_id="module:" + format(module["base"], "x"), family=identity["families"], state=state,
                          conflict=identity["conflict"], assessments=assessments, claims=identity["claims"],
                          checks={"family_checks": identity["checks"], "exact_reference": exact["status"], "code_fingerprint": fingerprint["status"],
                                  "layout": "run" if any(a["structure_validation_performed"] for a in assessments) else "not_run",
                                  "safe_mode": "not_run_outside_reader_scope", "object_group": "off"},
                          version_observations=identity["version_observations"], hints=identity["hints"],
                          relationships=identity.get("relationships", []),
                          symbol_count=len(module.get("symbols", [])), defined_symbol_count=sum(bool(s.get("defined")) for s in module.get("symbols", [])),
                          metadata_rejections=identity.get("metadata_rejections", []),
                          layout=next((a["layout"] for a in assessments if a.get("layout")), None),
                          depth="exact" if state == "connected" else "common", next=_next(module, state))
            if settings.include_symbols:
                record["symbols"] = module.get("symbols", [])
            record["evidence_ids"] = book.add(record.get("evidence", []))
            records.append(record)
        times["u5_ms"] = (perf_counter() - stage) * 1000
        stage = perf_counter()
        common = common_with_cache(image, modules, settings) if settings.common_enabled else {"status": "off", "observations": [], "coverage": {}, "depth": "common"}
        for observation in common["observations"]:
            observation["evidence_ids"] = book.add([observation["evidence"]])
        carving_bases = {o.get("module_base") for o in common["observations"] if o["kind"].startswith("carving_")}
        for record in records:
            if record["depth"] != "exact" and record["base"] in carving_bases:
                record["depth"] = "carving"
        times["u7_ms"] = (perf_counter() - stage) * 1000
        final_stat = image.path.stat()
        if (initial_stat.st_size, initial_stat.st_mtime_ns) != (final_stat.st_size, final_stat.st_mtime_ns):
            raise ValueError("input_changed_during_analysis")
        source_key = json.dumps([str(image.path), image.size, initial_stat.st_mtime_ns]).encode()
        capture_id = "file:" + hashlib.sha256(source_key).hexdigest()
        requests = build_requests(capture_id, image.path, records)
        result = {"schema": "kdfs.runtime-reader/1", "reader_version": __version__, "capture_id": capture_id,
                  "source": {"core": str(image.path), "bytes": image.size, "mtime_ns": initial_stat.st_mtime_ns,
                             "identity_kind": "path_size_mtime_not_content_hash", "manifest": str(manifest) if manifest else None},
                  "platform": inventory.get("platform", {}), "modules": records, "common": common,
                  "context": inventory.get("weak_context", {}), "thread_links": inventory.get("thread_links", []),
                  "executable_regions": inventory.get("executable_regions", []),
                  "optional": {"exact_reference": exact, "code_fingerprint": fingerprint},
                  "analysis_requests": requests, "evidence": list(book.records.values()),
                  "coverage": inventory["coverage"], "warnings": image.warnings,
                  "summary": {"families": sorted({family for r in records for family in r["family"]}),
                              "states": dict(Counter(r["state"] for r in records)), "modules": len(records),
                              "analysis_requests": len(requests)},
                  "scope": {"specialized_analyzers_executed": False, "object_recovery_performed": False,
                            "kernel_analysis_performed": False, "native_analysis_performed": False,
                            "unknown_engine_discovery": False},
                  "timing": dict(times, total_ms=(perf_counter() - started) * 1000,
                                 core_bytes_read=image.bytes_read, core_read_calls=image.calls)}
        return result
