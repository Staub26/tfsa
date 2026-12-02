"""Testes do parser SARIF 2.1.0, severidades SARIF, rastreabilidade e equivalência semântica com JSON nativo."""
from __future__ import annotations

import pytest

from conftest import KICS_BASE_DIR, TARGET_ROOT, load_fixture
from tfsa.correlation import correlate
from tfsa.integrity.source import declared_total, source_mismatches
from tfsa.model.consolidated import CorrelationState as S
from tfsa.model.severity import Severity, Tool
from tfsa.normalization import NORMALIZERS, sarif
from tfsa.normalization.common import NormalizationContext
from tfsa.normalization.loader import ReportParseError, load_json_report


@pytest.mark.parametrize(
    "tool,fixture_path,expected_count",
    [
        (Tool.CHECKOV, "sarif/checkov.sarif.json", 2),
        (Tool.TFSEC, "sarif/tfsec.sarif.json", 1),
        (Tool.KICS, "sarif/kics.sarif.json", 2),
        (Tool.TERRASCAN, "sarif/terrascan.sarif.json", 1),
    ],
)
def test_valid_sarif_fixtures_across_four_tools(tool, fixture_path, expected_count, ctx, kics_ctx):
    c = kics_ctx if tool is Tool.KICS else ctx
    doc = load_fixture(fixture_path)
    assert sarif.is_sarif_document(doc)
    res = NORMALIZERS[tool](doc, c)
    assert len(res.findings) == res.source_records == expected_count and not res.skipped
    assert declared_total(tool, doc) == expected_count
    for f in res.findings:
        assert f.tool is tool and f.source_ref.pointer.startswith("/runs/0/results/")
        assert f.file_path in {"storage.tf", "sql.tf"}
        assert f.evidence.get("format") == "sarif"
        assert source_mismatches(f, doc) == []


def test_sarif_rule_resolved_by_rule_index_only_and_relative_paths(kics_ctx):
    doc = load_fixture("sarif/kics.sarif.json")
    res = sarif.normalize(doc, kics_ctx)
    # O segundo resultado de kics.sarif.json tem apenas ruleIndex=1 (sem ruleId no resultado)
    f0, f1 = res.findings
    assert f0.rule_id == "a5613650-32ec-4975-a305-31af783153ea" and f0.cwe == ["CWE-284"]
    assert f0.severity is Severity.HIGH and f0.tool_fingerprint == "8f29e04d9e8a9c6e2f24d4f1d28e7b11092a3b4c5d6e7f8091a2b3c4d5e6f701"
    assert f0.resource == "azurerm_storage_account.example" and f0.file_path == "storage.tf"
    assert f1.rule_id == "3790d386-be81-4dcf-9850-eaa7df6c10d9"
    assert f1.title == "PostgreSQL Log Checkpoints Disabled"
    assert f1.category == "Observability" and f1.cwe == ["CWE-778"]
    assert f1.resource == "azurerm_postgresql_configuration.example" and f1.file_path == "sql.tf"


def test_sarif_level_is_never_confused_with_security_severity(ctx):
    doc = load_fixture("sarif/checkov.sarif.json")
    res = sarif.normalize(doc, ctx, tool=Tool.CHECKOV)
    # Checkov SARIF informa apenas level='error' sem severidade de segurança -> UNKNOWN explícito
    for f in res.findings:
        assert f.severity is Severity.UNKNOWN
        assert f.severity_original == "error"
        assert "nível SARIF" in (f.severity_note or "")
        assert f.evidence["sarif_level"] == "error"


@pytest.mark.parametrize("level", ["error", "warning", "note", "none"])
def test_all_four_sarif_levels_map_to_unknown_without_security_metadata(ctx, level):
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "checkov", "rules": [{"id": "CKV_1", "shortDescription": {"text": "Rule 1"}}]}},
                "results": [{"ruleId": "CKV_1", "level": level, "message": {"text": "msg"}}],
            }
        ],
    }
    f = sarif.normalize(doc, ctx).findings[0]
    assert f.severity is Severity.UNKNOWN and f.severity_original == level and f.evidence["sarif_level"] == level


@pytest.mark.parametrize(
    "score,expected",
    [("9.5", Severity.CRITICAL), ("7.5", Severity.HIGH), ("5.0", Severity.MEDIUM), ("2.0", Severity.LOW), ("0.0", Severity.INFO)],
)
def test_sarif_explicit_cvss_security_severity_mapping(ctx, score, expected):
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tfsec",
                        "rules": [{"id": "AVD-1", "properties": {"security-severity": score}}],
                    }
                },
                "results": [{"ruleId": "AVD-1", "level": "warning"}],
            }
        ],
    }
    f = sarif.normalize(doc, ctx).findings[0]
    assert f.severity is expected and f.severity_original == score and "security-severity" in (f.severity_note or "")


def test_sarif_multiple_runs_missing_locations_and_skipped_records(ctx):
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "checkov", "version": "3.4.0", "rules": [{"id": "R1", "shortDescription": {"text": "First"}}]}},
                "results": [
                    {"ruleIndex": 0, "message": {"text": "no location result"}},
                    {"message": {"text": "missing ruleId and ruleIndex"}},
                ],
            },
            {
                "tool": {"driver": {"name": "checkov", "version": "3.4.0", "rules": [{"id": "R2", "shortDescription": {"text": "Second"}}]}},
                "results": [
                    {
                        "ruleId": "R2",
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "aks.tf"}, "region": {"startLine": 10, "endLine": 5}}}],
                    }
                ],
            },
        ],
    }
    res = sarif.normalize(doc, ctx)
    assert res.source_records == 3 and len(res.findings) == 2 and len(res.skipped) == 1
    assert res.skipped[0].pointer == "/runs/0/results/1"
    f0, f1 = res.findings
    assert f0.source_ref.pointer == "/runs/0/results/0" and f0.file_path is None and f0.severity is Severity.UNKNOWN and f0.severity_original is None
    assert f1.source_ref.pointer == "/runs/1/results/0" and f1.file_path == "aks.tf" and f1.start_line is None and any("inválido" in w for w in res.warnings)


@pytest.mark.parametrize("bad_version", [None, "", "1.0.0", "2.0.0", "2.2.0"])
def test_sarif_incompatible_versions_rejected(ctx, bad_version):
    doc = {"version": bad_version, "runs": []}
    with pytest.raises(ReportParseError) as exc:
        sarif.normalize(doc, ctx, tool=Tool.CHECKOV)
    assert exc.value.reason == "unexpected_structure"


def test_sarif_invalid_json_and_bad_structures(tmp_path, ctx):
    bad_file = tmp_path / "corrupted.sarif"
    bad_file.write_text("{not valid sarif json", encoding="utf-8")
    with pytest.raises(ReportParseError) as exc:
        load_json_report(bad_file)
    assert exc.value.reason == "invalid_json"

    with pytest.raises(ReportParseError):
        sarif.normalize({"version": "2.1.0", "runs": "nao-lista"}, ctx, tool=Tool.CHECKOV)
    with pytest.raises(ReportParseError):
        sarif.normalize({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "unknown-scanner"}}, "results": []}]}, ctx)


def test_sarif_semantic_consistency_with_native_json_and_cross_tool_correlation(ctx, kics_ctx):
    # Os 4 relatórios SARIF contêm o achado de 'log_checkpoints' em sql.tf (azurerm_postgresql_configuration.example)
    findings = []
    for tool, path, c in (
        (Tool.CHECKOV, "sarif/checkov.sarif.json", ctx),
        (Tool.TFSEC, "sarif/tfsec.sarif.json", ctx),
        (Tool.KICS, "sarif/kics.sarif.json", kics_ctx),
        (Tool.TERRASCAN, "sarif/terrascan.sarif.json", ctx),
    ):
        findings.extend(NORMALIZERS[tool](load_fixture(path), c).findings)

    # Comparar campos semânticos essenciais com os achados correspondentes do JSON nativo
    native_ckv = {f.rule_id: f for f in NORMALIZERS[Tool.CHECKOV](load_fixture("checkov/azure_real.json"), ctx).findings}
    sarif_ckv = {f.rule_id: f for f in findings if f.tool is Tool.CHECKOV}
    for rid in ("CKV_AZURE_59", "CKV_AZURE_30"):
        assert (sarif_ckv[rid].file_path, sarif_ckv[rid].start_line, sarif_ckv[rid].end_line, sarif_ckv[rid].resource, sarif_ckv[rid].title) == (
            native_ckv[rid].file_path,
            native_ckv[rid].start_line,
            native_ckv[rid].end_line,
            native_ckv[rid].resource,
            native_ckv[rid].title,
        )

    # Correlacionar os achados vindos de SARIF: o achado de log_checkpoints em sql.tf deve formar um grupo MATCHED de 4 ferramentas
    corr = correlate(findings)
    sql_matched = [g for g in corr.groups if g.state is S.MATCHED and len(g.tools) == 4]
    assert len(sql_matched) == 1
    assert set(sql_matched[0].tools) == {Tool.CHECKOV, Tool.TFSEC, Tool.KICS, Tool.TERRASCAN}
