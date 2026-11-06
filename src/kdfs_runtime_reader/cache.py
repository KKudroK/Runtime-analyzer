"""Content-addressed reuse for common observations, never for identity decisions."""
import hashlib
import json
from pathlib import Path
import tempfile

from .common import VERSION, collect_common
from .inventory import VERSION as INVENTORY_VERSION

CACHE_KEY_SCHEMA = "kdfs.common-cache-key/2"


def module_dependency_signature(modules):
    """Hash precisely the module fields read by current ``collect_common``.

    Preserve list order because ownership uses the first matching module.
    Path and symbol names do not affect U7 ownership/header exclusions. The
    common and inventory versions in the cache key cover semantic changes.
    """
    dependencies = []
    for module in modules:
        dependencies.append({
            "base": module["base"],
            "bias": module.get("bias", module["base"]),
            "header_stored": bool(module.get("residency", {}).get("header_stored")),
            "loads": [{"type": ph["type"], "va": ph["va"], "memsz": ph["memsz"]}
                      for ph in module.get("phdrs", []) if ph["type"] == 1],
        })
    encoded = json.dumps(dependencies, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def common_with_cache(core, modules, options):
    if not options.common_cache_dir:
        result = collect_common(core, modules, options)
        result["cache"] = {"enabled": False, "hit": False}
        return result
    digest = hashlib.sha256()
    for offset in range(0, core.size, 1 << 20):
        digest.update(core.read_offset(offset, min(1 << 20, core.size - offset)))
    core_hash = digest.hexdigest()
    settings = {name: getattr(options, name) for name in (
        "common_max_scan_bytes", "common_max_observations", "common_max_per_kind", "common_max_carve_bytes")}
    module_signature = module_dependency_signature(modules)
    dependency = {"schema": CACHE_KEY_SCHEMA, "core_sha256": core_hash,
                  "common_version": VERSION, "inventory_version": INVENTORY_VERSION,
                  "module_signature": module_signature, "options": settings}
    key = hashlib.sha256(json.dumps(dependency, sort_keys=True).encode()).hexdigest()
    target = Path(options.common_cache_dir) / (key + ".json")
    cache_metadata = {"enabled": True, "core_sha256": core_hash, "key": key,
                      "module_signature": module_signature, "inventory_version": INVENTORY_VERSION,
                      "key_schema": CACHE_KEY_SCHEMA, "hashing_in_stage_time": True}
    try:
        document = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("schema") != "kdfs.common-cache/1" or document.get("key") != key:
            raise ValueError("cache identity mismatch")
        result = document["result"]
        if not isinstance(result, dict) or not isinstance(result.get("observations"), list):
            raise ValueError("invalid cache result")
        if not all(isinstance(observation, dict) for observation in result["observations"]):
            raise ValueError("invalid cache observation")
        for observation in result["observations"]:
            if isinstance(observation.get("evidence"), dict):
                observation["evidence"]["source"] = str(core.path)
        result["cache"] = dict(cache_metadata, hit=True)
        return result
    except (OSError, ValueError, KeyError, TypeError):
        pass
    result = collect_common(core, modules, options)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                         suffix=".tmp", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump({"schema": "kdfs.common-cache/1", "key": key, "result": result},
                      stream, ensure_ascii=False, allow_nan=False)
        temporary.replace(target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    result["cache"] = dict(cache_metadata, hit=False)
    return result
