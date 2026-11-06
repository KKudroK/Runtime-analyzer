# Runtime-analyzer

PodDump가 수집한 **Go 프로세스의 ELF Core와 같은 수집의 manifest**를 읽어 함수, 타입, 문자열 후보, 전역 포인터, goroutine을 색인하고 원본 Core 위치가 붙은 JSON 근거를 만든다. 대상 실행파일, 소스, DWARF는 분석 입력으로 사용하지 않는다.

## 실행

Python 3.10 이상이 필요하다. 저장소 루트의 PowerShell에서 실행한다.

```powershell
py -3.10 -m pip install -r requirements.txt
$tool = 'analysis/go127_pipeline/core_flow/kkudrok_go.py'
$core = 'C:/path/to/target.core'
$manifest = 'C:/path/to/manifest.json'
py -3.10 $tool run --core $core --manifest $manifest --out out/evidence.json
py -3.10 analysis/go127_pipeline/analyst_tools/kdfs_view.py summary out/evidence.json
```

수동 분석 또는 부분 실행 명령은 `py -3.10 $tool --help`로 볼 수 있다. 예를 들어 검증된 전역 슬롯과 **분석자가 지정한 타입 가설**로 구조체를 읽는다.

```powershell
py -3.10 $tool objects --core $core --manifest $manifest --root-slot 0x5BD3C0 --pointer-type '*main.IncidentState' --out out/objects.json
```

위 주소와 타입은 실험 Core의 예시이며 다른 Core에는 그대로 적용할 수 없다. `aes-key`는 이미 아는 키의 복사본을 대조하며 키를 자동 발견하지 않는다.

## 폴더

| 위치 | 역할 |
| --- | --- |
| `analysis/go127_pipeline/core_flow/` | `kkudrok_go.py` 진입점, 명령 분기, Core와 manifest 결합, 프로파일 검증, 근거 JSON |
| `analysis/go127_pipeline/indexing/` | 코드 CALL/JMP, 타입, 문자열 후보, 전역 포인터, goroutine 색인 |
| `analysis/go127_pipeline/analyst_tools/` | 수동 타입 가설 기반 객체 해독, 알려진 AES 키 대조, JSON 뷰어 |
| `analysis/go127_pipeline/ghidra_support/` | 선택적 Ghidra 실행과 P-code 내보내기 스크립트 |
| `src/kdfs_runtime_reader/core.py` | ELF Core 주소를 저장 바이트와 파일 오프셋으로 연결하는 공용 판독기 |
| `analysis/tests/`, `fixtures/` | 단위 테스트와 통제된 실험 자료 |
| `collector/PodDump/`, `deps/` | PodDump 소스 스냅샷과 선택적 로컬 의존성 |

## 처리 흐름

```text
Core + manifest
  → 파일과 프로세스 식별, 수집 시각·누락 범위 확인
  → Go buildinfo·moduledata·함수표 및 레이아웃 검증
  → 전역 포인터·goroutine·타입·문자열 후보·CALL/JMP 색인
  → [선택] Ghidra P-code 후보 연결
  → 근거 위치와 판정 상태를 포함한 JSON
```

`objects`, `aes-key`, `links`, `code`는 필요할 때 별도로 실행한다. `links`는 같은 manifest의 프로세스 관계를 확인한다. Ghidra는 `run --ghidra-headless <analyzeHeadless 경로>`를 지정할 때만 실행한다.

현재 **Linux/amd64 Go 1.27.3, GOAMD64=v1, CGO_ENABLED=0**의 런타임 내부 레이아웃을 Core로 검증했다. 1.27.0~1.27.3은 메타데이터 레이아웃 후보군이며 각 Core의 구조 검증을 통과해야 한다. 전역 타입 자동 귀속, 힙 할당 상태, 프레임 지역값·반환값 흐름, LiME 대조는 아직 구현되지 않았다. 미구현 단계는 결과에 `partial` 또는 개별 상태로 기록한다.

테스트: `py -3.10 -m unittest discover -s analysis/tests -p 'test_*.py'`. 파일별 상세 역할은 [SOURCE_INVENTORY.md](SOURCE_INVENTORY.md)에 있다.