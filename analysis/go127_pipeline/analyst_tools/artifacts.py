"""Conservative command/resource artifacts with paths back to Core bytes.

The extractor deliberately keeps a static os/exec call and a decoded
``exec.Cmd`` object separate unless a validated frame/object edge connects
them.  Their mere co-presence in one Core is not evidence that a particular
call constructed or ran the object.
"""
from __future__ import annotations

from .ref_graph import _objects_from, _walk_decoded, _object_id, paths_to_roots
from .resources import extract_resources


def _field(obj: dict | None, name: str) -> dict | None:
    if not isinstance(obj, dict):
        return None
    return next((row for row in obj.get("fields", ()) if row.get("name") == name), None)


def _string(field: dict | None) -> tuple[str | None, list[dict]]:
    value = field.get("value", {}) if field else {}
    backing = value.get("backing", {})
    if not isinstance(backing, dict) or backing.get("preview_truncated"):
        return None, []
    text = backing.get("utf8_preview")
    return (text if isinstance(text, str) else None,
            [loc for loc in (value.get("value_location"), backing.get("location")) if loc])


def _strings(field: dict | None, limit: int) -> tuple[list[str] | None, list[dict]]:
    value = field.get("value", {}) if field else {}
    backing = value.get("backing", {})
    if (value.get("status") != "decoded" or not isinstance(backing, dict) or
            not isinstance(backing.get("strings"), list) or
            len(backing["strings"]) > limit):
        return None, []
    values, locations = [], [backing.get("location"), value.get("value_location")]
    for row in backing["strings"]:
        candidate = row.get("value", {}).get("utf8_preview")
        if not isinstance(candidate, str) or row.get("value", {}).get("preview_truncated"):
            return None, [loc for loc in locations if loc]
        values.append(candidate)
        locations.extend((row.get("header_location"), row.get("data_location")))
    return values, [loc for loc in locations if loc]


def _pid(field: dict | None) -> tuple[int | None, list[dict]]:
    process = field.get("value", {}).get("pointee") if field else None
    pid_field = _field(process, "Pid")
    value = pid_field.get("value", {}) if pid_field else {}
    pid = value.get("integer") if value.get("status") == "decoded" else None
    return (pid if isinstance(pid, int) and 0 <= pid < 1 << 31 else None,
            [value["value_location"]] if value.get("value_location") else [])


def _root_path(graph: dict | None, obj: dict) -> dict:
    if graph is None:
        return {"status": "graph_not_supplied", "paths": []}
    return paths_to_roots(graph, _object_id(obj), max_paths=8)


def build_artifact_candidates(report_or_objects: dict | list[dict], *,
                              reference_graph: dict | None = None,
                              static_calls: list[dict] | None = None,
                              resource_analysis: dict | None = None,
                              max_objects: int = 4096,
                              max_args: int = 128) -> dict:
    """Build command configuration and resource-reference candidates.

    ``static_calls`` uses ``index_control_transfers`` rows.  Those calls are
    output as independent capabilities, never joined to an object by a name
    or by process-level co-occurrence.
    """
    if not 1 <= max_objects <= 100_000 or not 1 <= max_args <= 4096:
        raise ValueError("artifact bounds out of range")
    objects, report = _objects_from(report_or_objects)
    decoded, truncated = _walk_decoded(objects, max_objects)
    artifacts, links, rejected = [], [], []
    for obj in decoded:
        if obj.get("type") != "exec.Cmd":
            continue
        path, path_locs = _string(_field(obj, "Path"))
        args, arg_locs = _strings(_field(obj, "Args"), max_args)
        directory, dir_locs = _string(_field(obj, "Dir"))
        pid, pid_locs = _pid(_field(obj, "Process"))
        obj_id = _object_id(obj)
        if path is None and args is None and pid is None:
            rejected.append({"source_object_id": obj_id,
                             "reason": "no command path, argument list, or process PID decoded"})
            continue
        artifact_id = f"command_configuration:{obj['object_va']:x}"
        artifacts.append({"id": artifact_id, "kind": "command_configuration",
                          "status": "process_pid_recorded" if pid is not None else "configured_object",
                          "path": path, "args": args, "working_directory": directory,
                          "pid_in_target_namespace": pid,
                          "execution": "not_established_by_core_object_alone",
                          "kernel_correlation": "pending_lime" if pid is not None else "not_applicable",
                          "source_object_id": obj_id,
                          "root_paths": _root_path(reference_graph, obj),
                          "locations": [*path_locs, *arg_locs, *dir_locs, *pid_locs],
                          "limits": ["A saved exec.Cmd object may precede or outlive process execution.",
                                     "The PID is in the target namespace until independently correlated."]})
        links.append({"from": obj_id, "to": artifact_id,
                      "relation": "typed_object_fields_define_configuration",
                      "basis": "validated_type_descriptor_and_stored_field_bytes"})
    # The caller may already have extracted resources from this object report.
    # Reuse that result so one run does not walk the same decoded objects twice.
    if resource_analysis is None:
        resources = extract_resources(report, max_objects=max_objects)
    else:
        if (resource_analysis.get("schema") != "kkudrok-go127-resource-references/1"
                or not isinstance(resource_analysis.get("resources"), list)
                or not isinstance(resource_analysis.get("scan_truncated"), bool)):
            raise ValueError("invalid precomputed resource analysis")
        resources = resource_analysis
    for row in resources["resources"]:
        va = row.get("typed_object_va")
        if not isinstance(va, int):
            continue
        artifact_id = f"resource_reference:{row['kind']}:{va:x}"
        artifacts.append({"id": artifact_id, "kind": row["kind"],
                          "status": row["status"], "fd_in_process": row.get("fd_in_process"),
                          "name": row.get("name"), "source_object_id": row.get("source_object_id"),
                          "kernel_correlation": row.get("kernel_correlation"),
                          "locations": row.get("locations", []),
                          "meaning": row.get("meaning")})
        if row.get("source_object_id"):
            links.append({"from": row["source_object_id"], "to": artifact_id,
                          "relation": "typed_object_contains_resource_reference",
                          "basis": "validated_type_descriptor_and_stored_field_bytes"})
    for call in static_calls or ():
        site = call.get("site_pc", call.get("call_pc"))
        if call.get("kind", "direct_call") != "direct_call" or not isinstance(site, int):
            continue
        callee = call.get("target_name") or ""
        if not callee.startswith("os/exec."):
            continue
        artifacts.append({"id": f"static_exec_call:{site:x}",
                          "kind": "static_exec_call", "status": "static_capability_only",
                          "caller": call.get("caller_name"), "callee": callee,
                          "site_pc": site, "locations": [call.get("evidence")],
                          "object_link": "not_established"})
    return {"schema": "kkudrok-go127-artifact-candidates/1",
            "status": "partial" if truncated or resources["scan_truncated"] else "bounded_complete",
            "artifacts": artifacts, "edges": links,
            "rejected_command_candidates": rejected,
            "counts": {"command_configurations": sum(
                row["kind"] == "command_configuration" for row in artifacts),
                "resource_references": len(resources["resources"]),
                "static_exec_calls": sum(row["kind"] == "static_exec_call" for row in artifacts)},
            "limits": ["No artifact proves a command executed without runtime or kernel corroboration.",
                       "Static call sites are not joined to objects by mere co-presence.",
                       "Full file/socket/pipe state needs LiME and compatible capture time."]}
