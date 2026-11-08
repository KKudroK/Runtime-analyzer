"""Standard-library resource *references* recovered from typed Core objects.

Field names and offsets come from the Core's Go type descriptors through
``objects.decode_struct``.  A saved fd integer is a process-local snapshot
value.  Whether it was a file, pipe, or socket and whether it was open at the
kernel capture time must be checked against a compatible LiME snapshot.
"""
from __future__ import annotations

from .ref_graph import _objects_from, _walk_decoded, _object_id


def _field(obj: dict | None, name: str) -> dict | None:
    if not isinstance(obj, dict):
        return None
    return next((row for row in obj.get("fields", ()) if row.get("name") == name), None)


def _child(field: dict | None) -> dict | None:
    value = field.get("value", {}) if field else {}
    child = value.get("pointee")
    return child if isinstance(child, dict) and child.get("status") == "decoded_bytes" else None


def _text(field: dict | None) -> tuple[str | None, list[dict]]:
    value = field.get("value", {}) if field else {}
    backing = value.get("backing", {})
    if value.get("status") != "decoded" or not isinstance(backing, dict):
        return None, []
    text = backing.get("utf8_preview")
    if not isinstance(text, str) or backing.get("preview_truncated"):
        return None, [value.get("value_location"), backing.get("location")]
    return text, [value.get("value_location"), backing.get("location")]


def _fd(field: dict | None) -> tuple[int | None, list[dict]]:
    value = field.get("value", {}) if field else {}
    if value.get("status") != "decoded" or not isinstance(value.get("integer"), int):
        return None, []
    number = value["integer"]
    # objects.decode_struct currently represents both int and uint as an
    # unsigned machine word.  Interpret the signed Go int only for fd fields.
    if number >= 1 << 63:
        number -= 1 << 64
    if not -(1 << 31) <= number < (1 << 31):
        return None, [value.get("value_location")]
    return number, [value.get("value_location")]


def _os_file(obj: dict) -> dict | None:
    """Follow os.File.file → os.file.pfd/name without baked-in offsets."""
    if obj.get("type") != "os.File":
        return None
    internal = _child(_field(obj, "file"))
    if internal is None:
        return {"kind": "os_file_reference", "typed_object_va": obj["object_va"],
                "typed_object_type": obj["type"], "source_object_id": _object_id(obj),
                "status": "unresolved", "reason": "os.File.file bytes or type missing",
                "kernel_correlation": "pending_lime"}
    pfd = _child(_field(internal, "pfd"))
    name, name_locs = _text(_field(internal, "name"))
    fd, fd_locs = _fd(_field(pfd, "Sysfd"))
    locations = [loc for loc in [*name_locs, *fd_locs] if loc]
    return {"kind": "os_file_reference", "typed_object_va": obj["object_va"],
            "typed_object_type": obj["type"], "source_object_id": _object_id(obj),
            "inner_object_va": internal.get("object_va"),
            "name": name, "fd_in_process": fd,
            "fd_state": ("nonnegative_snapshot_value" if fd is not None and fd >= 0
                         else "negative_snapshot_value" if fd is not None
                         else "unresolved"),
            "status": "decoded_reference" if fd is not None or name is not None else "unresolved",
            "locations": locations,
            "kernel_correlation": "pending_lime",
            "meaning": "typed os.File fields; path existence, fd kind and activity not established"}


def extract_resources(report_or_objects: dict | list[dict], *,
                      max_objects: int = 4096) -> dict:
    """Extract typed resource references, including existing netFD views.

    The function accepts an ``objects`` report or a list of decoded objects.
    It does not open the Core a second time or identify resources by searching
    arbitrary strings.
    """
    if not 1 <= max_objects <= 100_000:
        raise ValueError("max_objects out of range")
    objects, report = _objects_from(report_or_objects)
    decoded, truncated = _walk_decoded(objects, max_objects)
    rows = []
    seen = set()
    for obj in decoded:
        resource = _os_file(obj)
        if resource is None:
            continue
        identity = resource["kind"], resource["typed_object_va"]
        if identity not in seen:
            seen.add(identity)
            rows.append(resource)
    for group in report.get("resource_views", ()):
        for view in group.get("views", ()):
            if view.get("kind") != "netfd" or view.get("status") != "decoded":
                continue
            va = view.get("typed_object_va")
            identity = "netfd_reference", va
            if identity in seen:
                continue
            seen.add(identity)
            rows.append({"kind": "netfd_reference", "typed_object_va": va,
                         "typed_object_type": view.get("typed_object_type"),
                         "source_object_id": next((
                             _object_id(obj) for obj in decoded
                             if obj.get("object_va") == va and obj.get("type") == "net.netFD"),
                             None),
                         "fd_in_process": view.get("sysfd"),
                         "status": "decoded_reference", "locations": view.get("locations", []),
                         "kernel_correlation": "pending_lime",
                         "meaning": "typed netFD Sysfd; live socket and peer not established"})
    return {"schema": "kkudrok-go127-resource-references/1",
            "status": "partial" if truncated else "bounded_complete",
            "resources": rows, "objects_visited": len(decoded),
            "scan_truncated": truncated,
            "limits": ["Core fd values do not establish kernel fd class or current activity.",
                       "LiME correlation requires process namespaces and capture-time comparison."]}
