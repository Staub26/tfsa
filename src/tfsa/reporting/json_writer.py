from __future__ import annotations

import json
from pathlib import Path

from tfsa.model.report import ConsolidatedReport


def write_json(report: ConsolidatedReport, path: Path) -> Path:
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return path


def write_schema(path: Path) -> Path:
    path.write_text(json.dumps(ConsolidatedReport.model_json_schema(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
