"""Go 1.27 metadata and runtime-private layout candidates.

An offset here is a *candidate*, not proof that a Core contains that field.
The consumer must first validate build identity and then validate the field's
contents and Core coverage.  Private offsets are eligible only for the tested
Go 1.27.3 Linux/amd64 baseline; a nearby patch is not silently equivalent.

This module is deliberately data-only.  It centralizes the offsets that were
previously repeated in metadata, global_roots, goroutines and type_index.
"""
from __future__ import annotations


PROFILE = {
    "id": "go1.27.0-1.27.3-metadata-linux-amd64-lp64-candidate",
    "candidate_versions": ("go1.27.0", "go1.27.1", "go1.27.2", "go1.27.3"),
    "core_tested_versions": ("go1.27.3",),
    "runtime_private_profile_id": "go1.27.3-linux-amd64-lp64",
    "tested_settings": {"GOOS": "linux", "GOARCH": "amd64",
                        "GOAMD64": "v1", "CGO_ENABLED": "0"},
    # moduledata's first 200 bytes are checked separately by Go127CodeProbe.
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

PCHEADER_BYTES = 72
MODULEDATA_PREFIX_BYTES = 200
PCHEADER_OFFSETS = {
    "nfunc": 8, "nfiles": 16, "unused_text": 24,
    "funcname": 32, "cu": 40, "files": 48, "pctab": 56, "pcln": 64,
}
MODULEDATA_PREFIX = {
    "pc_header": 0, "funcname_slice": 8, "cu_slice": 32,
    "file_slice": 56, "pctab_slice": 80, "pcln_slice": 104,
    "ftab_slice": 128, "minpc": 160, "maxpc": 168,
    "text": 176, "etext": 184,
}
FUNC_OFFSETS = {
    "entry": 0, "name": 4, "args": 8, "deferreturn": 12,
    "pcsp": 16, "pcfile": 20, "pcln": 24, "npcdata": 28,
    "cuoff": 32, "startline": 36, "funcid": 40, "flag": 41,
    "nfuncdata": 43, "variable_tables": 44,
}
FUNC_FIXED_BYTES = 44
PCDATA_INDEX = {"stack_map": 1, "inline_tree": 2, "arg_live": 3}
FUNCDATA_INDEX = {"args_pointer_maps": 0, "locals_pointer_maps": 1,
                  "stack_objects": 2, "inline_tree": 3,
                  "arg_info": 5, "arg_live_info": 6}
INLINE_RECORD_BYTES = 16
ARGINFO_ENCODING = {"max_bytes": 171, "max_depth": 5, "end": 0xff,
                    "aggregate_start": 0xfe, "aggregate_end": 0xfd,
                    "ellipsis": 0xfc, "offset_too_large": 0xfb,
                    "max_ordinary_offset": 0xef}

# runtime.g fields for the *tested* private layout.  Consumers also validate
# stack bounds, status and saved PCs before accepting any goroutine.
G = {
    "stack_lo": 0, "stack_hi": 8,
    "sched_sp": 56, "sched_pc": 64, "sched_g": 72, "sched_bp": 96,
    "atomicstatus": 144, "goid": 152, "waitreason": 176,
    "m": 48, "syscallsp": 104, "syscallpc": 112,
    "waiting": 320, "timer": 360, "sleep_when": 368,
    "select_done": 376,
}
G_HEADER_BYTES = 184

# DWARF from an unstripped Go 1.27.3 reference binary gives m.tls=128 and
# m.curg=184.  Linux/amd64 sets FS to &m.tls[1] (runtime/sys_linux_amd64.s),
# hence the register's FS base is m+136, not the start of the tls field.
M = {"g0": 0, "tls": 128, "fs_base_anchor": 136, "curg": 184}
SUDOG = {"header_bytes": 104, "g": 0, "next": 8, "elem_vu": 32, "is_select": 60,
         "waitlink": 72, "chan_vu": 96}
HCHAN = {
    "header_bytes": 104, "qcount": 0, "capacity": 8, "buffer": 16,
    "elem_size": 24, "closed": 28, "timer": 32, "elem_type": 40,
    "sendx": 48, "recvx": 56,
    "recvq_first": 64, "sendq_first": 80,
}

# Go 1.27.3 runtime/time.go timer.  The in-Core runtime.timer descriptor
# independently yielded these offsets on three distinct PodDump Go Cores.
# state/astate are snapshots; they need not agree during an in-flight update.
TIMER = {
    "header_bytes": 80, "astate": 8, "state": 9,
    "is_chan": 10, "is_fake": 11, "blocked": 12,
    "when": 24, "period": 32, "funcval": 40,
    "arg_type": 48, "arg_data": 56, "seq": 64, "ts": 72,
}

# Go 1.27.3 Swiss-map private layout.  MapType's key/value/group addresses and
# strides are still read from the Core; these numbers locate the descriptors.
SWISS_MAP = {"type_bytes": 136, "type_layout_offset": 48,
             "type_layout_bytes": 88, "header_bytes": 48,
             "used": 0, "directory": 16, "writing": 34,
             "global_depth": 32, "global_shift": 33}
SWISS_TABLE = {"header_bytes": 32, "used": 0, "capacity": 2,
               "local_depth": 6, "index": 8, "data": 16,
               "length_mask": 24}

# moduledata.gcdatamask / gcbssmask bitvector {int32 n, pad, *byte data}.
GLOBAL_MASK_OFFSETS = {"data": (520, 528), "bss": (536, 544)}

# internal/abi.Type.DescriptorSize base sizes on Linux/amd64 LP64.
TYPE_BASE_SIZE = {
    17: 72,  # ArrayType
    18: 64,  # ChanType
    19: 56,  # FuncType
    20: 80,  # InterfaceType
    21: 136, # MapType
    22: 56,  # PtrType
    23: 56,  # SliceType
    25: 80,  # StructType
}
TYPE_OFFSETS = {
    "header_bytes": 48, "size": 0, "pointer_prefix": 8,
    "hash": 16, "tflag": 20, "name_offset": 40,
    "element_type": 48, "struct_fields_slice": 56,
    "struct_fields_count": 64, "struct_field_record_bytes": 24,
}


def private_layout_eligible(profile: dict, core=None) -> bool:
    """Gate private-field decoders on the exact validated build/architecture."""
    if (profile.get("runtime_private_profile_id") !=
            PROFILE["runtime_private_profile_id"] or
            profile.get("runtime_private_layout_status") !=
            "eligible_tested_baseline"):
        return False
    if core is None:
        return True
    return core.bits == 64 and core.endian == "<" and core.machine == 62
