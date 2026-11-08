# Runtime-analyzer

PodDump가 수집한 **Go 프로세스의 ELF Core와 같은 수집의 manifest**를 읽어 함수, 타입, 문자열 후보, 전역 포인터, goroutine과 캡처 순간의 프레임을 색인하고 원본 Core 위치가 붙은 JSON 근거를 만든다. 대상 실행파일, 소스, DWARF는 분석 입력으로 사용하지 않는다.

## 실행

Python 3.10 이상이 필요하다. 저장소 루트의 PowerShell에서 실행한다. Capstone은 `requirements.txt`에서 설치한다.

```powershell
py -3.10 -m pip install -r requirements.txt
$tool = 'analysis/go127_pipeline/core_flow/kkudrok_go.py'
$core = 'C:/path/to/target.core'
$manifest = 'C:/path/to/manifest.json'
py -3.10 $tool run --core $core --manifest $manifest --out out/evidence.json
py -3.10 analysis/go127_pipeline/analyst_tools/kkudrok_view.py summary out/evidence.json
py -3.10 analysis/go127_pipeline/analyst_tools/kkudrok_view.py functions out/evidence.json --category application
```

검증된 함수표에서 함수를 하나 골라 Core 바이트만으로 Go 유사 정적 코드를 자동 생성할 수도 있다.

```powershell
py -3.10 $tool pseudocode --core $core --manifest $manifest --function main.main --out out/main.pseudocode.json
```

결과의 각 줄에는 명령 주소, Core 파일 오프셋, 확인 가능한 소스 줄과 미해결 상태가 붙는다. 생성물은 **원본 Go 소스가 아니라 정적 제어 흐름 스케치**다. 변수 이름, 인자와 반환값, 실제 분기 이력은 확인되지 않으면 그대로 미해결로 남긴다. 함수 이름이 중복되면 `--entry 0x주소`로 지정한다.

수동 분석 또는 부분 실행 명령은 `py -3.10 $tool --help`로 볼 수 있다. 예를 들어 검증된 전역 슬롯과 **분석자가 지정한 타입 가설**로 구조체를 읽는다.

```powershell
py -3.10 $tool objects --core $core --manifest $manifest --root-slot 0x5BD3C0 --pointer-type '*main.IncidentState' --out out/objects.json
```

위 주소와 타입은 실험 Core의 예시이며 다른 Core에는 그대로 적용할 수 없다. `aes-key`는 이미 아는 키의 복사본을 대조하며 키를 자동 발견하지 않는다.

## 폴더

| 위치 | 역할 |
| --- | --- |
| `analysis/go127_pipeline/core_flow/` | `kkudrok_go.py` 진입점, 명령 분기, Core와 manifest 결합, Go 모듈 출처 및 프로파일 검증, 확장 분석 연결, 근거 JSON |
| `analysis/go127_pipeline/indexing/` | 코드 CALL/JMP, 타입, 문자열·형식 후보, 전역 포인터, goroutine·대기 상태, 프레임·스택 칸, 줄·CFG와 실행 매핑 출처(`exec_regions.py`) 색인 |
| `analysis/go127_pipeline/analyst_tools/` | 기본 `run`이 호출하는 객체·참조·자원·아티팩트 후보 분석과 별도 `objects`·`aes-key`·JSON 뷰어 |
| `analysis/go127_pipeline/ghidra_support/` | 선택적 Ghidra 실행과 P-code 내보내기 스크립트 |
| `analysis/validation/` | 여러 ELF Core를 중복 해시로 묶어 전수 회귀하는 실행기와 대기·실행 중 goroutine 검증용 Go 소스 |
| `src/kkudrok_runtime_reader/core.py` | ELF Core 주소를 저장 바이트와 파일 오프셋으로 연결하는 공용 판독기 |
| `analysis/tests/` | 분석기 단위 테스트 |
| `requirements.txt` | Python 의존성 |
| `LICENSE` | 원래 코드의 저작권 고지와 사용 허가 |

## 처리 흐름

```text
Core + manifest
  → 파일과 프로세스 식별, 수집 시각·누락 범위 확인
  → Go buildinfo·moduledata·함수표 및 레이아웃 검증
  → 함수 이름을 buildinfo의 주 모듈과 대조해 앱 패키지 범위 분류
  → 전역 포인터·goroutine·타입·문자열 후보·CALL/JMP 색인
  → 캡처 프레임·대기 상태·스택 칸·줄·CFG의 검증된 범위 분석
  → 조건이 맞는 메서드 수신자 칸에서 타입 객체·map·chan·참조 후보 연결
  → [선택] Ghidra P-code 후보 연결
  → 근거 위치와 판정 상태를 포함한 JSON
```

`objects`, `aes-key`, `links`, `code`는 필요할 때 별도로 실행한다. `links`는 같은 manifest의 프로세스 관계를 확인한다. Ghidra는 `run --ghidra-headless <analyzeHeadless 경로>`를 지정할 때만 실행한다.

프레임 복원은 pcsp 되감기 결과를 기준으로 보고, 저장된 BP 사슬은 교차 확인 근거로 별도 기록한다. `run`의 조건에 맞는 메서드 수신자 객체, 참조 그래프, 자원·아티팩트 후보 분석은 자동 실행된다. 별도 `objects` 명령은 분석자가 루트와 타입 가설을 지정하는 더 깊은 해독이다.

앱 함수는 `main.*`와, 해당 Core의 검증된 buildinfo가 가리키는 **주 모듈의 하위 패키지 함수**다. 모듈 정보가 없거나 복수 이미지의 귀속이 모호하면 하위 패키지를 이름만으로 앱 소속으로 추정하지 않고 근거와 함께 보류한다. 이 분류는 `code`의 앱 코드 추출, 앱 전역 저장 명령 탐색, 함수 보기, 함수 수 제한이 걸린 Ghidra 내보내기에 사용한다. 전체 CALL/JMP 색인과 기본 Ghidra 묶음은 원래도 저장된 모든 함수가 대상이다. 앱 소속은 빌드 출처이지 실행 여부나 악성 여부의 판정이 아니다. 하위 패키지 분류는 단위 테스트를 통과했으며, 기존 PodDump 표본에 주 모듈 경로가 없어 실제 모듈 빌드 Core 검증은 아직 필요하다.

현재 **Linux/amd64 Go 1.27.3, GOAMD64=v1, CGO_ENABLED=0**의 런타임 내부 레이아웃을 Core로 검증했다. 1.27.0~1.27.3은 메타데이터 레이아웃 후보군이며 각 Core의 구조 검증을 통과해야 한다. 프레임 값은 검증된 메서드 수신자 스택 칸에 한정된다. 일반 지역변수 이름, 레지스터만 보유한 인자, 전역 타입 자동 귀속, 힙 할당 상태, 반환값 데이터 흐름, LiME 대조는 아직 구현되지 않았다. CFG는 기본 실행에서 함수 수·바이트 예산으로 제한되며, 미구현·누락 단계는 결과에 개별 상태로 기록한다.

테스트: `py -3.10 -m unittest discover -s analysis/tests -p 'test_*.py'`.
