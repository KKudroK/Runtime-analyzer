"""Explicit budgets and opt-in features; no settings derived from target names."""
from dataclasses import dataclass, field, fields


@dataclass(frozen=True)
class ReaderOptions:
    common_enabled: bool = True
    common_max_scan_bytes: int = 64 << 20
    common_max_observations: int = 512
    common_max_per_kind: int = 96
    common_max_carve_bytes: int = 256 << 10
    layout_checks: bool = True
    include_symbols: bool = True
    exact_reference_path: str | None = None
    fingerprint_reference_path: str | None = None
    optional_module_bases: tuple[int, ...] = ()
    symbol_thresholds: dict = field(default_factory=dict)
    inventory_limits: dict = field(default_factory=dict)
    common_cache_dir: str | None = None

    @classmethod
    def from_mapping(cls, value=None):
        if isinstance(value, cls):
            return value
        if value is None:
            return cls()
        if not isinstance(value, dict):
            raise ValueError("options must be an object")
        unknown = set(value) - {item.name for item in fields(cls)}
        if unknown:
            raise ValueError("unknown options: " + ", ".join(sorted(unknown)))
        options = cls(**value)
        for name in ("common_enabled", "layout_checks", "include_symbols"):
            if not isinstance(getattr(options, name), bool):
                raise ValueError(name + " must be boolean")
        for name in ("common_max_scan_bytes", "common_max_observations", "common_max_per_kind", "common_max_carve_bytes"):
            number = getattr(options, name)
            if isinstance(number, bool) or not isinstance(number, int) or number < 0:
                raise ValueError(name + " must be a nonnegative integer")
        if options.common_max_carve_bytes > 16 << 20:
            raise ValueError("common_max_carve_bytes exceeds the 16 MiB parser safety bound")
        if not isinstance(options.symbol_thresholds, dict) or not isinstance(options.inventory_limits, dict):
            raise ValueError("symbol_thresholds and inventory_limits must be objects")
        if any(isinstance(x, bool) or not isinstance(x, int) or x < 0 for x in options.optional_module_bases):
            raise ValueError("optional_module_bases must contain nonnegative virtual addresses")
        for name in ("exact_reference_path", "fingerprint_reference_path", "common_cache_dir"):
            if getattr(options, name) is not None and not isinstance(getattr(options, name), str):
                raise ValueError(name + " must be a path string or null")
        return options
