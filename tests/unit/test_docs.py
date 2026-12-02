"""A documentação não pode divergir do código: gerada a partir das definições ou verificada contra elas."""
import importlib.util
import json
from pathlib import Path

from tfsa.config import CorrelationConfig
from tfsa.correlation import CRITERIA
from tfsa.metrics.definitions import DEFINITIONS
from tfsa.model.consolidated import ConsolidatedFinding, PairLink
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.report import ConsolidatedReport

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_metrics_doc_is_generated_and_up_to_date():
    assert (DOCS / "metrics.md").read_text(encoding="utf-8") == _load("gen_metrics_doc").render(), "rode: PYTHONPATH=src python scripts/gen_metrics_doc.py"
    text = (DOCS / "metrics.md").read_text(encoding="utf-8")
    assert all(f"`{mid}`" in text for mid in DEFINITIONS) and "Nenhuma métrica usa 0" in text


def test_json_schemas_in_docs_are_up_to_date():
    for name, model in (("finding", Finding), ("consolidated_finding", ConsolidatedFinding), ("config_diagnostic", ConfigDiagnostic), ("consolidated_report", ConsolidatedReport)):
        on_disk = json.loads((DOCS / "schema" / f"{name}.schema.json").read_text(encoding="utf-8"))
        assert on_disk == json.loads(json.dumps(model.model_json_schema())), f"{name}: rode scripts/export_schema.py"
    assert PairLink.model_json_schema()["properties"]["link_id"]


def test_correlation_doc_covers_every_criterion_and_parameter():
    text = (DOCS / "correlation.md").read_text(encoding="utf-8")
    for name, c in CRITERIA.items():
        assert f"`{name}`" in text and str(c.confidence) in text, name
    for field in CorrelationConfig.model_fields:
        assert field in text, field
    for needle in ("não uma probabilidade calibrada", "Não há gabarito", "melhor vínculo mútuo", "resource_name"):
        assert needle in text or needle.lower() in text.lower(), needle


def test_report_doc_covers_every_integrity_check():
    text = (DOCS / "report.md").read_text(encoding="utf-8")
    for cid in ("raw_report_hashes", "terraform_files_unchanged", "counts_manifest_vs_source", "tool_declared_totals", "source_traceability", "normalization_reproducible", "partition", "group_consistency", "diagnostics_separated", "metric_partitions"):
        assert f"`{cid}`" in text, cid
    assert "Hash ≠ autenticidade" in text and "assinatura digital" in text


def test_default_config_documents_correlation_defaults():
    import yaml
    from tfsa.config import DEFAULT_CATEGORY_EQUIVALENCES

    cfg = yaml.safe_load((ROOT / "config" / "default.yaml").read_text())
    assert CorrelationConfig(**cfg["correlation"]).topic_min_shared_tokens == 2
    assert cfg["metrics"]["category_equivalences"] == DEFAULT_CATEGORY_EQUIVALENCES
    assert {"kics", "terrascan", "checkov"} <= set(cfg["metrics"]["category_equivalences"])
