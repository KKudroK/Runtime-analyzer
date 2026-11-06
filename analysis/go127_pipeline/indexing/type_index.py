"""Go 1.27.3 moduledata가 가리키는 연속 타입 설명자를 검증하며 순회한다.

런타임의 moduleTypelinks()처럼 `types+8`에서 출발해 포인터 크기로
정렬하고 각 `abi.Type.DescriptorSize()`만큼 전진한다. 단순 바이트 패턴
검색은 타입 목록으로 취급하지 않는다. 타입 **설명자**와 itab은 객체의
실제 할당/생존 또는 goroutine 실행을 뜻하지 않으므로 여기서 끝낸다.

근거: go1.27.3 runtime/type.go moduleTypelinks, internal/abi/type.go의
Type, DescriptorSize, Name 및 internal/abi/map.go MapType 레이아웃.
"""
from __future__ import annotations

from collections import Counter
import struct


SOURCE = {
    "type_walk": "https://github.com/golang/go/blob/go1.27.3/src/runtime/type.go#L470",
    "descriptor": "https://github.com/golang/go/blob/go1.27.3/src/internal/abi/type.go#L698",
    "map": "https://github.com/golang/go/blob/go1.27.3/src/internal/abi/map.go#L29",
    "itab": "https://github.com/golang/go/blob/go1.27.3/src/internal/abi/iface.go#L17",
}

KIND_NAMES = (
    "invalid", "bool", "int", "int8", "int16", "int32", "int64",
    "uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
    "float32", "float64", "complex64", "complex128", "array", "chan",
    "func", "interface", "map", "ptr", "slice", "string", "struct",
    "unsafe.Pointer",
)

# `unsafe.Sizeof`를 Linux/amd64 LP64로 계산한 결과. 이 표는 Go 1.27.3
# 프로파일 전용이다. 버전 변경 시 가장 가까운 표를 그대로 쓰지 않는다.
BASE_SIZE = {
    17: 72,  # ArrayType: Type(48) + Elem/Slice/Len(24)
    18: 64,  # ChanType: Type(48) + Elem/Dir(16)
    19: 56,  # FuncType: Type(48) + InCount/OutCount + padding
    20: 80,  # InterfaceType: Type(48) + PkgPath(8) + Methods slice(24)
    21: 136, # MapType: see go1.27.3 internal/abi/map.go
    22: 56,  # PtrType
    23: 56,  # SliceType
    25: 80,  # StructType: Type(48) + PkgPath(8) + Fields slice(24)
}


class TypeIndexError(ValueError):
    """타입 경계/이름/구조 검증 실패. 결과를 억지로 계속 걷지 않는다."""


def _uvarint(data: bytes, start: int) -> tuple[int, int]:
    """Go encoded Name의 길이 prefix; 5바이트를 넘는 이름은 거부한다."""
    value = 0
    for n in range(5):
        if start + n >= len(data):
            raise TypeIndexError("truncated Name length")
        byte = data[start + n]
        value |= (byte & 0x7f) << (7 * n)
        if byte < 128:
            return value, n + 1
    raise TypeIndexError("overlong Name length")


def _read_name(core, base: int, type_end: int, offset: int) -> tuple[str, dict]:
    """NameOff는 설명자 기준이 아니라 moduledata.types 기준이다.

    이름은 descriptor 구간 뒤의 type data에 놓일 수 있다. 그래서 상한은
    typedesclen이 아니라 etypes이다. Name의 길이와 원본 파일 offset을
    모두 검증하고, 실제 바이트를 evidence로 남긴다.
    """
    address = base + offset
    if offset <= 0 or not base <= address < type_end:
        raise TypeIndexError("NameOff outside module type data")
    lead = core.va(address, min(8, type_end - address))
    length, count = _uvarint(lead, 1)
    if length <= 0 or length > 4096:
        raise TypeIndexError("Name length outside conservative bound")
    total = 1 + count + length
    if address + total > type_end or not core.is_stored(address, total):
        raise TypeIndexError("encoded Name bytes are missing")
    raw = core.va(address, total)
    try:
        name = raw[1 + count:].decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise TypeIndexError(f"Name is not UTF-8: {exc}") from exc
    if not name or any(ord(ch) < 32 for ch in name):
        raise TypeIndexError("Name is empty or contains control bytes")
    return name, core.loc(va=address, length=total, raw=raw,
                          kind="Go127_encoded_type_name")


def _descriptor(core, base: int, end: int, type_end: int, address: int) -> dict:
    """abi.Type 머리 + 종류별 연속 크기를 계산한다.

    `DescriptorSize()`의 각 분기를 옮겼지만 타입별 필드/메서드 객체 자체를
    재귀 해독한 것은 아니다. 서로 맞는 크기로 다음 설명자에 도달하는지와
    이름 오프셋이 실제 읽히는지를 교차 검증한다.
    """
    if address + 48 > end or not core.is_stored(address, 48):
        raise TypeIndexError("Type header unavailable")
    head = core.va(address, 48)
    size, ptrbytes = struct.unpack_from("<QQ", head, 0)
    type_hash = struct.unpack_from("<I", head, 16)[0]
    tflag, align, field_align, kind = struct.unpack_from("<BBBB", head, 20)
    name_offset = struct.unpack_from("<i", head, 40)[0]
    if kind <= 0 or kind >= len(KIND_NAMES):
        raise TypeIndexError(f"invalid kind {kind} at 0x{address:x}")
    if ptrbytes > size or align not in (1, 2, 4, 8) or field_align not in (1, 2, 4, 8):
        raise TypeIndexError("implausible Type size, pointer prefix or alignment")
    if tflag & ~0x3f:
        raise TypeIndexError("unknown TFlag bit in profiled Go version")

    base_size = BASE_SIZE.get(kind, 48)
    if address + base_size > end or not core.is_stored(address, base_size):
        raise TypeIndexError("kind-specific Type header unavailable")
    kind_head = core.va(address, base_size)
    add_size = 0
    member_count = 0
    if kind == 19:  # FuncType InCount/OutCount; top bit of OutCount is variadic.
        in_count, out_flags = struct.unpack_from("<HH", kind_head, 48)
        add_size = 8 * (in_count + (out_flags & 0x7fff))
    elif kind in (20, 25):  # Interface.Methods / Struct.Fields slice length.
        member_count = struct.unpack_from("<Q", kind_head, 64)[0]
        if member_count > 65535:
            raise TypeIndexError("implausible interface/struct member count")
        add_size = member_count * (8 if kind == 20 else 24)

    mcount = 0
    if tflag & 1:  # TFlagUncommon: UncommonType 바로 다음 16바이트.
        uncommon_at = address + base_size
        if uncommon_at + 16 > end or not core.is_stored(uncommon_at, 16):
            raise TypeIndexError("UncommonType bytes unavailable")
        uncommon = core.va(uncommon_at, 16)
        mcount, xcount = struct.unpack_from("<HH", uncommon, 4)
        if xcount > mcount:
            raise TypeIndexError("exported method count exceeds method count")
    descriptor_size = base_size + (16 if tflag & 1 else 0) + add_size + mcount * 16
    if descriptor_size <= 0 or address + descriptor_size > end:
        raise TypeIndexError("DescriptorSize crosses typedesclen")
    if not core.is_stored(address, descriptor_size):
        raise TypeIndexError("descriptor bytes not stored")
    name, name_evidence = _read_name(core, base, type_end, name_offset)
    if tflag & 2:  # TFlagExtraStar: 이름 앞의 공유 '*'를 노출 이름에서 제거.
        if not name.startswith("*"):
            raise TypeIndexError("TFlagExtraStar without '*' name prefix")
        name = name[1:]
    raw = core.va(address, descriptor_size)
    return {
        "descriptor_va": address,
        "descriptor_size": descriptor_size,
        "name": name,
        "kind": KIND_NAMES[kind],
        "kind_number": kind,
        "type_hash": type_hash,
        "value_size": size,
        "pointer_prefix_bytes": ptrbytes,
        "tflag": tflag,
        "method_count": mcount,
        "member_count": member_count,
        "evidence": [
            core.loc(va=address, length=descriptor_size, raw=raw,
                     kind="Go127_type_descriptor"),
            name_evidence,
        ],
        "meaning": "linked static type descriptor, not a live heap object",
    }


def _itab_candidates(core, begin: int, end: int, base: int,
                     type_end: int, descriptors: list[dict]) -> list[dict]:
    """정렬된 itab 구간에서 `Inter/Type/Hash`를 서로 대조한다.

    Go 1.27.3 `abi.ITab`의 정적 부분은 Inter*, Type*, Hash, Fun[1]이다.
    위치를 8바이트씩 훑되 (1) 두 타입 포인터가 검증 가능한 설명자, (2) Inter가
    interface, (3) Hash가 구체 타입 해시와 일치할 때만 후보로 반환한다.
    동적 생성 itab은 별도 할당이므로 이 구간에 없을 수 있다.
    """
    by_va = {row["descriptor_va"]: row for row in descriptors}

    def linked_type(address: int) -> dict | None:
        # typelinks는 모든 타입의 목록이 아니다. itab이 가리키는 인터페이스
        # 설명자는 typedesclen 뒤에 있을 수 있으므로 [types, etypes) 내부의
        # 머리도 한 번 더 검증해 읽는다. 해당 주소를 무작위 scan으로 찾지는 않는다.
        if address in by_va:
            return by_va[address]
        if address % 8 or not base <= address <= type_end - 48:
            return None
        try:
            row = _descriptor(core, base, type_end, type_end, address)
        except (TypeIndexError, ValueError):
            return None
        by_va[address] = row
        return row

    found = []
    for at in range(begin, end - 31, 8):
        if not core.is_stored(at, 32):
            continue
        raw = core.va(at, 32)
        inter, concrete, digest = struct.unpack_from("<QQI", raw)
        iface = linked_type(inter)
        typ = linked_type(concrete)
        if iface is None or iface["kind"] != "interface" or typ is None:
            continue
        if digest != typ["type_hash"]:
            continue
        method_count = iface["member_count"]
        if method_count == 0:
            continue  # 빈 인터페이스는 ITab을 쓰지 않는다.
        fun0 = struct.unpack_from("<Q", raw, 24)[0]
        size = 32 if fun0 == 0 else 32 + (method_count - 1) * 8
        if at + size > end or not core.is_stored(at, size):
            continue
        full_raw = core.va(at, size)
        found.append({
            "itab_va": at,
            "interface_type_va": inter,
            "interface_type": iface["name"],
            "concrete_type_va": concrete,
            "concrete_type": typ["name"],
            "hash_matches_type": True,
            "interface_method_count": method_count,
            "itab_size": size,
            "first_method_pc": fun0,
            "failed_type_assertion_entry": fun0 == 0,
            "evidence": [
                core.loc(va=at, length=size, raw=full_raw,
                         kind="Go127_static_ITab"),
                iface["evidence"][0], typ["evidence"][0],
            ],
            "meaning": "static ITab and typed endpoints; not an interface object in use",
        })
    return found


def index_static_types(core, modules: list[dict], *,
                       max_descriptors_per_module: int = 100000) -> dict:
    """검증된 moduledata의 타입 설명자와 정적 itab 머리를 반환한다.

    호출부는 `ProfiledProbe.run_code()`와 `check_profile()`이 성공한 뒤에
    사용한다. 누락 페이지/예상 밖 레이아웃이면 그 모듈은 `partial`로 남고
    앞서 읽은 타입만 유지한다. 그 뒤의 바이트를 임의 정렬로 재동기화하지
    않는다. 이는 무작위 문자열이 타입으로 승격되는 것을 막기 위함이다.
    """
    out = []
    for module in modules:
        base, end = module["layout"]["type_descriptor_range"]
        type_end = module["layout"]["all_type_data_range"][1]
        ibegin, iend = module["layout"]["itab_range"]
        descriptors = []
        at = base + 8  # runtime.moduleTypelinks()의 명시적 시작점.
        error = None
        while at < end:
            at = (at + 7) & ~7
            if at >= end:
                break
            if len(descriptors) >= max_descriptors_per_module:
                error = "descriptor_limit_reached"
                break
            try:
                row = _descriptor(core, base, end, type_end, at)
            except (TypeIndexError, ValueError) as exc:
                error = f"0x{at:x}: {exc}"
                break
            descriptors.append(row)
            at += row["descriptor_size"]
        # 1~7바이트 끝 패딩은 허용하되 중간 실패를 complete로 부르지 않는다.
        completed = error is None and end - at < 8
        itabs = (_itab_candidates(core, ibegin, iend, base, type_end, descriptors)
                 if completed and core.is_stored(ibegin, iend - ibegin) else [])
        # `abi.ITab.Size()`로 계산한 크기가 처음부터 끝까지 정확히 타일처럼
        # 채워질 때만 정적 itab 색인이 완전하다고 말한다. 단순 후보 1개를
        # 찾았다는 이유로 뒤쪽 미해독 구간까지 성공으로 취급하지 않는다.
        cursor = ibegin
        for itab in itabs:
            if itab["itab_va"] != cursor:
                break
            cursor += itab["itab_size"]
        itab_contiguous = cursor == iend
        if completed and not itab_contiguous:
            error = f"ITab region not fully decoded; stopped at 0x{cursor:x}"
        out.append({
            "module_va": module["address"],
            "status": "complete" if completed and itab_contiguous else "partial",
            "stop_va": at,
            "reason": error,
            "type_descriptor_range": [base, end],
            "static_itab_range": [ibegin, iend],
            "itab_contiguous": itab_contiguous,
            "descriptors": descriptors,
            "itab_candidates": itabs,
            "counts": {"descriptors": len(descriptors),
                       "itab_candidates": len(itabs),
                       "kinds": dict(Counter(row["kind"] for row in descriptors))},
        })
    return {
        "status": "complete" if all(m["status"] == "complete" for m in out)
        else "partial",
        "modules": out,
        "source_layout_refs": list(SOURCE.values()),
        "limits": [
            "Types are linked static descriptors, not allocated Go objects.",
            "Runtime reflect-created types can reside on the heap and are not indexed here.",
            "ITab method slots and dynamically created ITabs are not decoded.",
        ],
    }
