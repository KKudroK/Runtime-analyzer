# legacy: 주 경로 이전의 실험 스크립트

`kkudrok_go.py`의 주 경로가 생기기 전에 쓰던 실험판이다. 유지보수하지 않으며
분석 결과의 근거로 쓰지 않는다. 기록과 재현 확인용으로만 남긴다.

| 파일 | 내용 |
| --- | --- |
| `go127_evidence_pipeline.py` | 주 경로 이전의 단일 파일 실험판 |
| `extract_call_values.py` | 호출 직전 상수와 주소 후보를 디스어셈블리에서 추출 |
| `static_call_args.py` | Go ABI 레지스터의 정적 호출 인자 후보 탐색 |
| `inspect_live_case.py` | 초기 K3s Core의 표본 값 수동 확인 |
| `go_metadata_probe.py` | Go 1.22용 기존 메타데이터 파서. 1.27에서 쓰던 공통 메서드는 `go127_pipeline/core_flow/metadata.py`로 옮김 |
| `draw_pipeline.py` | 설명용 파이프라인 그림 생성 (Pillow 필요) |
| `go127_lab.ps1` | 기존 캡처를 PowerShell에서 단계별로 보는 도우미. 원래 작업 공간 경로를 전제함 |
