"""Small public-header-derived layout descriptions, not target fingerprints.

No target address, Build ID or captured byte sequence is stored here. A declared
layout must still pass the bounded relational validator on the current Core.
"""
from __future__ import annotations

STATIC_PROFILES = (
    {
        "id": "cp311-standard-lp64",
        "family": "cpython",
        "source_version": "3.11.10",
        "previously_validated_versions": [],
        "declared_scope": "CPython 3.11 standard Linux amd64 release layout; validation required",
        "abi": {"bits": 64, "machine": 62, "endian": "<"},
        "runtime_symbol_size": None,
        "offsets": {
            "runtime_initialized": 16, "runtime_interpreters_head": 40, "runtime_interpreters_main": 48,
            "interp_next": 0, "interp_runtime": 40, "interp_id": 48, "interp_initialized": 80,
            "interp_threads_head": 16, "thread_prev": 0, "thread_next": 8, "thread_interp": 16,
            "thread_native_id": 160, "thread_cframe": 56, "cframe_current_frame": 8,
            "frame_code": 32, "frame_previous": 48, "frame_owner": 69,
            "object_type": 8, "type_name": 24, "type_basicsize": 32,
        },
        "sources": [
            "https://github.com/python/cpython/blob/v3.11.10/Include/internal/pycore_runtime.h",
            "https://github.com/python/cpython/blob/v3.11.10/Include/internal/pycore_interp.h",
            "https://github.com/python/cpython/blob/v3.11.10/Include/cpython/pystate.h",
            "https://github.com/python/cpython/blob/v3.11.10/Include/internal/pycore_frame.h",
        ],
    },
    {
        "id": "cp312-release-lp64",
        "family": "cpython",
        "source_version": "3.12.3",
        "previously_validated_versions": ["3.12.3"],
        "declared_scope": "CPython 3.12.3 release-shape Linux amd64, no TraceRefs; not all 3.12 builds",
        "abi": {"bits": 64, "machine": 62, "endian": "<"},
        "runtime_symbol_size": 459944,
        "offsets": {
            "runtime_initialized": 16, "runtime_interpreters_head": 40, "runtime_interpreters_main": 48,
            "interp_next": 0, "interp_runtime": 96, "interp_id": 8, "interp_initialized": 40,
            "interp_threads_head": 72, "thread_prev": 0, "thread_next": 8, "thread_interp": 16,
            "thread_native_id": 144, "thread_cframe": 56, "cframe_current_frame": 0,
            "frame_code": 0, "frame_previous": 8, "frame_owner": 70,
            "object_type": 8, "type_name": 24, "type_basicsize": 32,
        },
        "sources": [
            "https://github.com/python/cpython/blob/v3.12.3/Include/internal/pycore_runtime.h",
            "https://github.com/python/cpython/blob/v3.12.3/Include/internal/pycore_interp.h",
            "https://github.com/python/cpython/blob/v3.12.3/Include/internal/pycore_frame.h",
            "https://github.com/python/cpython/blob/v3.12.3/Include/object.h",
        ],
    },
)

DEBUG_OFFSET_FIELDS = {
    "runtime_state": "size finalizing interpreters_head",
    "interpreter_state": "size id next threads_head gc imports_modules sysdict builtins ceval_gil gil_runtime_state gil_runtime_state_enabled gil_runtime_state_locked gil_runtime_state_holder",
    "thread_state": "size prev next interp current_frame thread_id native_thread_id datastack_chunk status",
    "interpreter_frame": "size previous executable instr_ptr localsplus owner",
    "code_object": "size filename name qualname linetable firstlineno argcount localsplusnames localspluskinds co_code_adaptive",
    "pyobject": "size ob_type", "type_object": "size tp_name tp_repr tp_flags",
    "tuple_object": "size ob_item ob_size", "list_object": "size ob_item ob_size",
    "dict_object": "size ma_keys ma_values", "float_object": "size ob_fval",
    "long_object": "size lv_tag ob_digit", "bytes_object": "size ob_size ob_sval",
    "unicode_object": "size state length asciiobject_size", "gc": "size collecting",
}
DEBUG_OFFSET_BYTES = 24 + 8 * sum(len(fields.split()) for fields in DEBUG_OFFSET_FIELDS.values())
DEBUG_OFFSET_SOURCE = "https://github.com/python/cpython/blob/v3.13.0/Include/internal/pycore_runtime.h"

