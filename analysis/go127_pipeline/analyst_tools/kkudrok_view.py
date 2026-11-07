"""kkudrok_go.py 결과 JSON을 터미널에서 눈으로 보는 도구 (읽기 전용).

  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py summary    evidence.json
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py strings    evidence.json --grep "P4-VICTIM|LAB RANSOM"
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py types      evidence.json --grep "main\\."
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py functions  evidence.json --category application
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py globals    evidence.json
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py goroutines evidence.json
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py threads    evidence.json
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py calls      evidence.json
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py object     objects.json
  python analysis/go127_pipeline/analyst_tools/kkudrok_view.py aes        aes.json

Core는 열지 않는다. 분석기가 만든 JSON만 읽는다.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(errors="replace")
except AttributeError:
    pass

LINE = "-" * 100


def load(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def nodes(report: dict, kind: str) -> list[dict]:
    return [n["values"] for n in report.get("evidence_nodes", []) if n.get("kind") == kind]


def h(value) -> str:
    return "-" if value is None else f"0x{value:x}"


def cut(text: str, width: int) -> str:
    text = text.replace("\r", "\\r").replace("\n", "\\n")
    return text if len(text) <= width else text[: width - 1] + "…"


# ---------------------------------------------------------------- summary
def cmd_summary(args) -> None:
    r = load(args.evidence)
    key = r.get("profile", {}).get("key", {})
    print(LINE)
    print(f"결과 상태       {r.get('status')}")
    print(f"Go 버전         {key.get('version')}  ({key.get('GOOS')}/{key.get('GOARCH')}, "
          f"GOAMD64={key.get('GOAMD64')}, CGO_ENABLED={key.get('CGO_ENABLED')})")
    print(f"런타임 구조     {r.get('profile', {}).get('runtime_private_layout_status')}")
    inputs = r.get("target_inputs", {})
    print(f"Core            {inputs.get('core')}")
    print(f"Core SHA-256    {inputs.get('core_sha256')}")
    ident = r.get("capture", {}).get("process_identity", {})
    print(f"프로세스        host PID {ident.get('pid')}, 시작 tick {ident.get('starttime')}, "
          f"컨테이너 {str(ident.get('container_id'))[:12]}")
    print(f"원본 실행파일   {'사용' if r.get('uses_original_executable') else '안 씀'}, "
          f"소스 {'사용' if r.get('uses_source') else '안 씀'}, "
          f"DWARF {'사용' if r.get('uses_dwarf') else '안 씀'}")
    print(LINE)
    print("단계별 상태")
    for name, state in r.get("stages", {}).items():
        print(f"  {name:36} {state}")
    print(LINE)
    print("개수")
    for name, value in (r.get("summary") or {}).items():
        print(f"  {name:36} {value:,}" if isinstance(value, int) else f"  {name:36} {value}")
    counts = r.get("goroutine_index", {}).get("status_counts")
    if counts:
        print(f"  {'goroutine 상태':36} {counts}")
    print(LINE)
    print(f"분석 시간 {r.get('elapsed_ms', 0) / 1000:.1f}초")


# ---------------------------------------------------------------- strings
def _regions(report: dict):
    """moduledata에서 VA 구간 이름표를 만든다."""
    mods = nodes(report, "go_moduledata")
    table = []
    for m in mods:
        lay = m.get("layout", {})
        table.append(("text", m.get("text"), m.get("etext")))
        if lay.get("rodata") is not None and m.get("pc_header") is not None:
            table.append(("rodata", lay["rodata"], m["pc_header"]))
        if m.get("pc_header") is not None and lay.get("epclntab") is not None:
            table.append(("pclntab", m["pc_header"], lay["epclntab"]))
        for name, label in (("type_descriptor_range", "types"), ("itab_range", "itab"),
                            ("data_range", "data"), ("bss_range", "bss")):
            rng = lay.get(name)
            if rng:
                table.append((label, rng[0], rng[1]))
    return [(n, s, e) for n, s, e in table if s is not None and e is not None]


def _where(va: int, flags: int | None, regions) -> str:
    for name, start, end in regions:
        if start <= va < end:
            return name
    if flags is not None and flags & 2:
        return "RW 익명(힙 등)"
    return "기타 R"


def cmd_strings(args) -> None:
    r = load(args.evidence)
    regions = _regions(r)
    pattern = re.compile(args.grep) if args.grep else None
    rows = [v for v in nodes(r, "go_string_header_candidate")
            if pattern is None or pattern.search(v.get("value_preview", ""))]
    print(f"문자열 헤더 후보 {len(rows)}개" + (f" (필터: {args.grep})" if pattern else ""))
    print(LINE)
    print(f"{'헤더 VA':>16} {'데이터 VA':>16} {'길이':>5}  {'값':42} {'헤더 위치':14} {'데이터 위치':14}")
    print(LINE)
    for v in rows[: args.limit]:
        head = _where(v["header_va"], v.get("header_mapping_flags"), regions)
        data = _where(v["data_va"], v.get("backing_mapping_flags"), regions)
        print(f"{h(v['header_va']):>16} {h(v['data_va']):>16} {v['byte_length']:>5}  "
              f"{cut(repr(v.get('value_preview', '')), 42):42} {head:14} {data:14}")
    if len(rows) > args.limit:
        print(f"... {len(rows) - args.limit}개 더 있음 (--limit 로 늘리기)")
    print(LINE)
    print("헤더는 (포인터, 길이) 16바이트가 있는 곳, 데이터는 실제 바이트가 있는 곳이다.")
    print("데이터가 rodata면 바이너리에 박힌 상수, RW 익명이면 실행 중 만든 바이트일 가능성이 크다.")


# ---------------------------------------------------------------- types
def cmd_types(args) -> None:
    r = load(args.evidence)
    pattern = re.compile(args.grep) if args.grep else None
    rows = [v for v in nodes(r, "go_static_type_descriptor")
            if pattern is None or pattern.search(v.get("name", ""))]
    print(f"타입 설명자 {len(rows)}개" + (f" (필터: {args.grep})" if pattern else ""))
    print(LINE)
    print(f"{'설명자 VA':>12} {'종류':10} {'값 크기':>8}  이름")
    print(LINE)
    for v in rows[: args.limit]:
        print(f"{h(v.get('descriptor_va')):>12} {v.get('kind', ''):10} {v.get('value_size', 0):>8}  {v.get('name')}")
    if len(rows) > args.limit:
        print(f"... {len(rows) - args.limit}개 더 있음")
    print(LINE)
    print("포인터 타입(*패키지.X)이 objects의 --pointer-type 후보다.")


def cmd_functions(args) -> None:
    """Show function provenance, including app code outside ``main.*``."""
    report = load(args.evidence)
    pattern = re.compile(args.grep) if args.grep else None
    rows = [value for value in nodes(report, "go_function")
            if (not args.category or value.get("category") == args.category)
            and (pattern is None or pattern.search(value.get("name", "")))]
    rows.sort(key=lambda value: value.get("entry_va") or 0)
    print(f"함수 {len(rows)}개" + (f" (분류: {args.category})" if args.category else ""))
    print(LINE)
    for value in rows[:args.limit]:
        basis = value.get("category_basis") or {}
        print(f"{h(value.get('entry_va')):>16}  {value.get('category') or '-':18} "
              f"{value.get('name')}")
        if basis:
            print(f"{'':>18}근거 {basis.get('rule') or basis.get('reason') or '-'}"
                  + (f" / {basis['module_path']}" if basis.get("module_path") else ""))
    if len(rows) > args.limit:
        print(f"... {len(rows) - args.limit}개 더 있음 (--limit 로 늘리기)")
    print("분류는 빌드 메타데이터에 기록된 출처다. 실행 여부나 악성 여부는 뜻하지 않는다.")


# ---------------------------------------------------------------- globals
def cmd_globals(args) -> None:
    r = load(args.evidence)
    idx = r.get("global_root_index", {})
    print(f"상태 {idx.get('status')}")
    print(f"요약 {idx.get('summary')}")
    print(LINE)
    slots = idx.get("slots", [])
    shown = slots if args.all else [s for s in slots if s.get("app_store_references")]
    print(f"{'전역 칸 VA':>12} {'구간':5} {'칸의 포인터 값':>16} {'상태':14} 앱 코드의 저장 명령")
    print(LINE)
    for s in shown[: args.limit]:
        refs = s.get("app_store_references") or []
        ref = "; ".join(f"{x['function']} @ {h(x['instruction_pc'])}: {x['instruction']}" for x in refs) or "-"
        print(f"{h(s['slot_va']):>12} {s.get('region', ''):5} {h(s.get('pointer_value')):>16} "
              f"{s.get('pointer_status', ''):14} {ref}")
    print(LINE)
    print("앱 코드가 쓰는 칸이 objects의 --root-slot 후보다. 이 표만으로 변수 이름과 타입은 모른다.")


# ---------------------------------------------------------------- goroutines
def cmd_goroutines(args) -> None:
    r = load(args.evidence)
    idx = r.get("goroutine_index", {})
    print(f"상태 {idx.get('status')}, goroutine {idx.get('count')}개, {idx.get('status_counts')}")
    print(LINE)
    for g in idx.get("goroutines", []):
        frames = " > ".join(f.get("function", "?") for f in g.get("frames") or [])
        stack = g.get("stack", {})
        size = (stack.get("hi", 0) - stack.get("lo", 0)) if stack else 0
        print(f"goid {g.get('goid'):>4}  {g.get('status'):8} 대기 이유 {str(g.get('wait_reason')):22} "
              f"스택 {size:>7} B  문맥 {g.get('saved_context')}"
              + ("  (스택 반납됨)" if g.get("stack_released") else ""))
        if frames:
            print(f"           프레임 {frames}")
    print(LINE)
    print("프레임은 저장된 PC와 BP 체인으로 따라간 것이다. 종료(dead) goroutine은 프레임이 없다.")


def cmd_threads(args) -> None:
    r = load(args.evidence)
    rows = nodes(r, "os_thread_pc")
    print(f"OS 스레드 {len(rows)}개 (NT_PRSTATUS)")
    print(LINE)
    for v in rows:
        print(f"tid {v.get('tid'):>6}  PPID {v.get('ppid'):>6}  RIP {h(v.get('rip')):>10}  {v.get('function')}")


# ---------------------------------------------------------------- calls
def cmd_calls(args) -> None:
    r = load(args.evidence)
    caller = re.compile(args.caller) if args.caller else None
    target = re.compile(args.target) if args.target else None
    functions = nodes(r, "go_function")
    classified = any("category" in function for function in functions)
    app_entries = {function.get("entry_va") for function in functions
                   if function.get("category") == "application"}

    def selected(value: dict) -> bool:
        if caller is not None:
            return bool(caller.search(value.get("caller") or ""))
        if classified:
            return (value.get("caller_entry_va") in app_entries or
                    value.get("caller_category") == "application")
        # Older evidence files have no category; keep their historical view.
        return bool(re.match(r"^main\.", value.get("caller") or ""))

    kinds = {"static_direct_call": "CALL", "static_tail_jump_candidate": "tail JMP",
             "static_indirect_jump_candidate": "간접 JMP"}
    rows = []
    for kind, label in kinds.items():
        for v in nodes(r, kind):
            if selected(v) and (target is None or target.search(str(v.get("target")))):
                rows.append((v.get("site_pc", 0), label, v))
    rows.sort(key=lambda x: x[0])
    print(f"호출 지점 {len(rows)}개 (호출자 필터: {args.caller or 'application'})")
    print(LINE)
    for site, label, v in rows[: args.limit]:
        print(f"{h(site):>10}  {label:8} {v.get('caller', ''):36} -> {v.get('target') or '(대상 미해결)'}")
    if len(rows) > args.limit:
        print(f"... {len(rows) - args.limit}개 더 있음")
    print(LINE)
    print("코드에 있는 호출이다. 실행됐다는 뜻은 아니다.")


# ---------------------------------------------------------------- object
def _leaf(v) -> str:
    if not isinstance(v, dict):
        return str(v)
    if "integer" in v:
        return str(v["integer"])
    backing = v.get("backing")
    if isinstance(backing, dict):
        if "strings" in backing:
            items = [s.get("value", {}).get("utf8_preview") for s in backing["strings"]]
            return f"[]string {len(items)}개: " + ", ".join(repr(x) for x in items[:8])
        text = backing.get("utf8_preview")
        size = backing.get("length")
        if not text and backing.get("hex_preview"):
            try:
                raw = bytes.fromhex(backing["hex_preview"]).rstrip(b"\x00")
                text = raw.decode("utf-8") if raw else None
            except ValueError:
                text = None
                n = 0
                while n < len(raw) and (32 <= raw[n] < 127 or raw[n] in (9, 10, 13)):
                    n += 1
                if n >= 16:
                    return f"{size} B  {cut(repr(raw[:n].decode('ascii')), 90)} (뒤는 바이너리)"
        if text:
            body = text.rstrip("\x00")
            readable = sum((ch.isprintable() and ch != "\ufffd") or ch in "\r\n\t" for ch in body)
            if body and readable >= 0.9 * len(body):
                tail = " (뒤는 0)" if len(body) < len(text) else ""
                return f"{size} B  {cut(repr(body), 90)}{tail}"
        return f"{size} B  hex {backing.get('hex_preview', '')[:48]}{'…' if size and size > 24 else ''}"
    if isinstance(v.get("value"), dict) and "hex_preview" in v["value"]:
        val = v["value"]
        return f"{val.get('length')} B  hex {val['hex_preview'][:64]}"
    if "raw" in v:
        return f"raw {v['raw'].get('hex_preview')}"
    if v.get("status") == "decoded" and v.get("length") == 0:
        return "(빈 값)"
    return f"[{v.get('status')}]"


def _tree(fields, prefix="") -> None:
    for i, f in enumerate(fields):
        last = i == len(fields) - 1
        branch = "└─ " if last else "├─ "
        v = f.get("value")
        pointee = v.get("pointee") if isinstance(v, dict) else None
        show = "" if isinstance(pointee, dict) and "fields" in pointee else _leaf(v)
        if f.get("type") == "net.IP" and isinstance(v, dict):
            raw = (v.get("backing") or {}).get("hex_preview", "")
            if len(raw) == 8:
                show = ".".join(str(int(raw[i:i + 2], 16)) for i in range(0, 8, 2)) + f"  (hex {raw})"
        extra = ""
        if isinstance(v, dict) and v.get("concrete_type"):
            extra = f"  (구체 타입 {v['concrete_type']}, itab 확인)"
        print(f"{prefix}{branch}{f['name']:14} {f['type']:24} {show}{extra}")
        if isinstance(pointee, dict) and "fields" in pointee:
            _tree(pointee["fields"], prefix + ("   " if last else "│  "))


def cmd_object(args) -> None:
    r = load(args.objects)
    root = r.get("root", {})
    print(f"상태 {r.get('status')}")
    print(f"뿌리 {root.get('region')} 칸 {h(root.get('slot_va'))} -> {h(root.get('pointer_value'))}")
    for ref in root.get("app_store_references") or []:
        print(f"     {ref['function']} @ {h(ref['instruction_pc'])}: {ref['instruction']}")
    print(f"타입 가설 {r.get('pointer_type_hypothesis')} ({r.get('type_hypothesis_origin')})")
    print(f"판정 축 {r.get('evidence_axes')}")
    print(LINE)
    for obj in r.get("objects", []):
        print(f"{obj.get('type')}  {obj.get('object_size')} B @ {h(obj.get('object_va'))}  "
              f"배치 출처 {obj.get('layout_source')}")
        _tree(obj.get("fields", []))
    print(LINE)
    for rv in r.get("resource_views", []):
        for v in rv.get("views", []):
            line = f"[{v['kind']}] {v.get('typed_object_type')} {h(v.get('typed_object_va'))}"
            if "sysfd" in v:
                line += f"  fd {v['sysfd']}"
            if "range" in v:
                line += f"  범위 {v['range']}  {v.get('value', {}).get('byte_length')} B"
            print(line)
            print(f"    뜻: {v.get('meaning')}")
    print(LINE)
    for text in r.get("limits", []):
        print(f"한계: {text}")


# ---------------------------------------------------------------- aes
def cmd_aes(args) -> None:
    r = load(args.aes)
    print(f"상태 {r.get('status')}, 키 SHA-256 {r.get('key_sha256')}")
    print(LINE)
    for m in r.get("matches", []):
        kinds = ", ".join(sorted({x.get("kind", "") for x in m.get("locations", [])}))
        print(f"{h(m.get('va')):>16}  {m.get('status'):32} {kinds}")
    print(LINE)
    print("raw_match는 키 32바이트 원본 사본, schedule_match는 FIPS-197로 계산한 확장 키가 놓인 자리다.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("summary", "strings", "types", "functions", "globals", "goroutines", "threads", "calls"):
        p = sub.add_parser(name)
        p.add_argument("evidence", type=Path)
        p.add_argument("--limit", type=int, default=60)
        if name in ("strings", "types"):
            p.add_argument("--grep", help="정규식으로 걸러 보기")
        if name == "functions":
            p.add_argument("--category", help="예: application, dependency, runtime")
            p.add_argument("--grep", help="함수 이름 정규식")
        if name == "globals":
            p.add_argument("--all", action="store_true", help="앱이 안 쓰는 칸까지 전부")
        if name == "calls":
            p.add_argument("--caller", help="호출자 함수 이름 정규식 (기본: application)")
            p.add_argument("--target", help="피호출 함수 이름 정규식")
    p = sub.add_parser("object")
    p.add_argument("objects", type=Path)
    p = sub.add_parser("aes")
    p.add_argument("aes", type=Path)
    args = parser.parse_args()
    {"summary": cmd_summary, "strings": cmd_strings, "types": cmd_types,
     "functions": cmd_functions,
     "globals": cmd_globals, "goroutines": cmd_goroutines, "threads": cmd_threads,
     "calls": cmd_calls, "object": cmd_object, "aes": cmd_aes}[args.cmd](args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
