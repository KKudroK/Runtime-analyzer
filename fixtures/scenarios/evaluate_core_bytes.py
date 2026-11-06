"""정답 canary가 PodDump Core에 실제 저장됐는지 사후 대조한다.

이 스크립트는 평가용 oracle이다. 정답 문자열을 입력받아 Core를 찾으므로
파이프라인의 자동 복원 결과로 계산하면 안 된다. `writable` 매핑 여부와
원본 Core 파일 오프셋까지 확인해, 실행파일의 정적 문자열과 런타임 바이트를
구별하는 데 사용한다. 존재만으로 객체·실행·전송의 인과는 증명하지 않는다.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from kdfs_runtime_reader.core import CoreImage  # noqa: E402


def scan(core: CoreImage, needles: dict[str, bytes], limit: int = 24) -> dict:
    """PT_LOAD에서 실제 저장된 바이트만 읽는다. Core의 빈 구간은 메우지 않는다."""
    if not needles or any(not value or len(value) >= 4096
                          for value in needles.values()):
        raise ValueError("needles must be nonempty and shorter than 4096 bytes")
    overlap = max(len(value) for value in needles.values()) - 1
    found = {name: {} for name in needles}
    for _offset, chunk_va, raw in core.scan_chunks(
            budget=core.path.stat().st_size, overlap=overlap):
        for name, pattern in needles.items():
            position = 0
            while (position := raw.find(pattern, position)) >= 0:
                va = chunk_va + position
                # 겹쳐 읽은 청크에서 같은 VA가 두 번 발견될 수 있다.
                if va not in found[name]:
                    load = next((segment for segment in core.loads
                                 if segment["va"] <= va <
                                 segment["va"] + segment["filesz"]), None)
                    if load is not None:
                        found[name][va] = {
                            "evidence": core.loc(
                                va=va, length=len(pattern), raw=pattern,
                                kind="known_canary_posthoc_match"),
                            "writable_mapping": bool(load["flags"] & 2),
                            "executable_mapping": bool(load["flags"] & 1),
                            "mapped_files": [row["path"]
                                             for row in core.mapping(va)],
                        }
                position += 1
    return {name: {"match_count": len(locations),
                   "writable_match_count": sum(
                       row["writable_mapping"] for row in locations.values()),
                   "first_locations": list(locations.values())[:limit]}
            for name, locations in found.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--binary", type=Path,
                        help="동일 바이너리의 정적 파일에 canary가 있는지 대조")
    parser.add_argument("--needle-hex", action="append", default=[],
                        metavar="NAME=HEX", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    needles = {}
    for spec in args.needle_hex:
        if "=" not in spec:
            parser.error("--needle-hex needs NAME=HEX")
        name, raw = spec.split("=", 1)
        if not name or name in needles:
            parser.error("needle names must be nonempty and unique")
        try:
            needles[name] = bytes.fromhex(raw)
        except ValueError as exc:
            parser.error(str(exc))
    binary = args.binary.read_bytes() if args.binary else None
    with CoreImage(args.core) as core:
        results = scan(core, needles)
    for name, pattern in needles.items():
        results[name]["binary_contains_exact_bytes"] = (
            pattern in binary if binary is not None else None)
    output = {
        "method": "post-hoc exact canary search in stored Core PT_LOAD bytes",
        "not_an_automatic_analyzer_result": True,
        "core": str(args.core.resolve()),
        "binary": str(args.binary.resolve()) if args.binary else None,
        "results": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, ensure_ascii=False, indent=2),
                        encoding="utf-8")
    print(json.dumps({name: {"matches": row["match_count"],
                             "writable": row["writable_match_count"],
                             "in_binary": row["binary_contains_exact_bytes"]}
                      for name, row in results.items()}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
