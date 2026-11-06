# 소스 파일 목록

경로는 이 폴더 기준이다. 진입점은 `analysis/go127_pipeline/core_flow/kkudrok_go.py`이다.

## 분석기 `analysis/go127_pipeline/`

| 폴더 | 파일 | 내용 |
| --- | --- | --- |
| `core_flow/` | `kkudrok_go.py` | 명령행 진입점 |
|  | `pipeline.py` | `run`과 7개 부분 실행 명령, 단계 호출 |
|  | `capture.py` | Core와 manifest 1:1 결합, 수집 정보와 프로세스 관계 검증 |
|  | `metadata.py` | buildinfo → pcHeader → moduledata → 함수표, Go 1.27 프로파일 검증 |
|  | `evidence.py` | 색인 결과를 근거 노드와 관계로 조립, 실패/미구현 상태 명시 |
| `indexing/` | `code_index.py` | 전체 함수 CALL/JMP 색인, Ghidra 입력 묶음, 앱 코드 추출 |
|  | `type_index.py` | 정적 타입 설명자와 ITab 색인 |
|  | `string_index.py` | 문자열 헤더와 실제 바이트 위치의 후보 색인 |
|  | `global_roots.py` | GC 포인터 마스크, 전역 슬롯과 앱 저장 명령 연결 |
|  | `goroutines.py` | allgs, g 상태, 저장 프레임과 대기 스택 후보 |
| `analyst_tools/` | `objects.py` | 분석자가 지정한 뿌리와 타입으로 구조체 필드 해독 |
|  | `aes_schedule.py` | 이미 아는 AES-256 키의 확장 키를 Core와 대조 |
|  | `kdfs_view.py` | JSON 요약과 후보를 터미널에 표시하는 읽기 전용 도구 |
| `ghidra_support/` | `ghidra_pcode.py` | 선택적 Ghidra 실행, 캐시, P-code 흐름 후보 |
|  | `ghidra/GoPcodeExport.java` | Ghidra P-code 내보내기 스크립트 |
| 패키지 루트 | `__init__.py` | 출력 스키마, 공용 `src/`와 선택적 `deps/` 경로 설정 |

`run`은 `core_flow`에서 `indexing`을 호출하고 선택한 경우에만 `ghidra_support`를 호출한다. `objects.py`와 `aes_schedule.py`는 기본 `run`에 포함되지 않는다.

## 테스트 `analysis/tests/`

| 파일 | 내용 |
| --- | --- |
| `test_code_index.py` | CALL과 직접, 간접 JMP 후보의 분리와 함수 경계 |
| `test_goroutine_states.py` | 실행 중 g와 스택 반납한 죽은 g를 정상으로 받는지, 대기 g는 여전히 SP를 검사하는지 |
| `test_profile_identity.py` | 패치와 빌드 설정 식별, 미검증 레이아웃 보류 |
| `test_process_links.py` | `NSpid` 깊이와 매핑 누락 시 보류 |
| `test_ghidra_cache.py` | 코드, 로드 주소, 함수 경계, Ghidra 빌드 변경 시 캐시 무효화 |
| `test_pcode_flow.py` | P-code 후보가 정적 근거를 넘어서 주장하지 않는지 |
| `test_aes_schedule.py` | 알려진 AES-256 키 확장 예제 |

## 공용 Core 판독기 `src/kdfs_runtime_reader/`

분석기는 이 중 `core.py`(ELF Core PT_LOAD, 노트, NT_PRSTATUS, 가상주소 → 파일 오프셋)만 쓴다.
나머지는 범용 런타임 판독기(계열 판정, 모듈 목록, 프로파일)다.

## 이전 실험판 `analysis/legacy/`

유지보수하지 않는다. 목록은 `analysis/legacy/README.md`에 있다.

## 수집기 `collector/PodDump/`

`vendor`와 빌드 산출물은 제외했다. 이번 변경의 직접 대상은 `src/identity.rs`
(`host_pid`, `NSpid`, 누락 이유)와 `src/pipeline.rs`(직렬화 호환성 테스트)다.

## 재현용 `fixtures/`

| 폴더 | 내용 |
| --- | --- |
| `scenarios/` | 복호화, 두 흐름, 송수신과 decoy, 명령 실행 시나리오와 런타임 키 시나리오. 빌드, K3s Pod, 수집, 사후 바이트 대조, 정답(분석 입력 아님) |
| `stack_only/` | 앱 전역 없이 대기 goroutine 프레임만 값을 붙잡는 변형과 그 평가 스크립트 |
| `code_recovery/` | 초기 함수 코드 복원 실험과 원본 대조 사후 평가 |
