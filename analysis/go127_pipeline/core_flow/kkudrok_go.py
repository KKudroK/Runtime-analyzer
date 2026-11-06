"""KKUDROK Go 1.27 Core 분석기 진입점. 하위 명령은 `--help`로 본다.

    python analysis/go127_pipeline/core_flow/kkudrok_go.py run --core <target.core> --manifest <manifest.json> --out evidence.json
"""
from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from go127_pipeline.core_flow.pipeline import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())
