"""PodDump Go 1.27 Core 분석기 (1차 코드).

수집물이 가진 사실과 분석기의 추론을 분리한다. 코드는 역할별로 묶었다.

    core_flow/       진입점, 실행 흐름, Core/manifest 결합, 프로파일, 근거 JSON
    indexing/        함수 호출, 타입, 문자열, 전역 뿌리, goroutine 색인
    analyst_tools/   수동 타입 가설 기반 객체 해독, 알려진 AES 키 검증, JSON 뷰어
    ghidra_support/  선택적인 Ghidra 실행, P-code 해석, Java 스크립트

`run`은 core_flow.pipeline이 indexing 단계와 선택적 Ghidra 단계를 호출한다.
객체 해독과 알려진 키 검증은 별도 하위 명령으로 실행한다.

전역 타입의 자동 귀속, mspan 할당 상태, 프레임 지역값/반환값, LiME 대조는
아직 구현되지 않았으므로 상태를 명시하고 값을 만들지 않는다.
"""
from pathlib import Path as _Path
import sys as _sys

# 묶음 루트의 src/ (공용 Core 판독기 kdfs_runtime_reader)와 선택적 deps/를
# 어디서 실행하든 먼저 찾게 한다. 테스트와 명령행이 같은 경로를 쓴다.
_ROOT = _Path(__file__).resolve().parents[2]
for _extra in (_ROOT / "deps", _ROOT / "src"):
    if _extra.is_dir() and str(_extra) not in _sys.path:
        _sys.path.insert(0, str(_extra))

SCHEMA = "kdfs-go127-evidence/0.3"
