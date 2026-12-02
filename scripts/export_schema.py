"""Exporta os esquemas JSON do modelo canônico para docs/schema/."""
import json
from pathlib import Path

from tfsa.model.consolidated import ConsolidatedFinding
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.report import ConsolidatedReport

out = Path(__file__).resolve().parents[1] / "docs" / "schema"
out.mkdir(parents=True, exist_ok=True)
for name, model in [("finding", Finding), ("consolidated_finding", ConsolidatedFinding), ("config_diagnostic", ConfigDiagnostic), ("consolidated_report", ConsolidatedReport)]:
    (out / f"{name}.schema.json").write_text(json.dumps(model.model_json_schema(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("escrito", name)
