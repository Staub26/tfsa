"""Normalizadores x relatórios REAIS (TerraGoat/azure). Expectativas calculadas do JSON bruto."""
from collections import Counter

import pytest

from conftest import load_fixture
from tfsa.model.severity import Severity, Tool
from tfsa.normalization import NORMALIZERS


def run(tool, rel, c):
    return NORMALIZERS[tool](load_fixture(rel), c)


def assert_invariants(res):
    assert len(res.findings) + len(res.skipped) == res.source_records
    ids = [f.finding_id for f in res.findings]
    assert len(ids) == len(set(ids)), "finding_id duplicado"
    for f in res.findings:
        assert f.tool is res.tool and f.source_ref.pointer.startswith("/")
        assert f.file_path is None or not f.file_path.startswith("/"), f.file_path
        assert f.file_path is None or "/" not in f.file_path  # azure não tem subpastas
        assert f.run_id == "run-test"


def test_checkov(ctx):
    raw = load_fixture("checkov/azure_real.json")
    expected = sum(len(b["results"]["failed_checks"]) for b in raw)
    res = run(Tool.CHECKOV, "checkov/azure_real.json", ctx)
    assert expected == 175 and len(res.findings) == expected and not res.skipped
    assert_invariants(res)
    # sem chave de API todas as severidades vêm nulas -> UNKNOWN explícito
    assert {f.severity for f in res.findings} == {Severity.UNKNOWN}
    assert all(f.severity_original is None and f.severity_note for f in res.findings)
    # linhas do relatório original preservadas
    f = res.findings[[x.rule_id for x in res.findings].index("CKV_AZURE_171")]
    src = raw[1]["results"]["failed_checks"][int(f.source_ref.pointer.split("/")[-1])]
    assert (f.start_line, f.end_line) == tuple(src["file_line_range"])
    assert f.file_path == "aks.tf" and f.resource == "azurerm_kubernetes_cluster.k8s_cluster"


def test_checkov_secret_block_not_treated_as_resource(ctx):
    res = run(Tool.CHECKOV, "checkov/azure_real.json", ctx)
    secrets = [f for f in res.findings if f.evidence.get("check_type") == "secrets"]
    assert len(secrets) == 1
    assert secrets[0].resource is None and secrets[0].evidence["secret_hash"]


def test_tfsec(ctx):
    raw = load_fixture("tfsec/azure_real.json")["results"]
    res = run(Tool.TFSEC, "tfsec/azure_real.json", ctx)
    assert len(raw) == 86 and len(res.findings) == 86 and not res.skipped
    assert_invariants(res)
    assert Counter(f.severity.value for f in res.findings) == Counter(r["severity"] for r in raw)
    f = res.findings[0]
    assert (f.rule_id, f.rule_aliases) == ("AVD-AZU-0002", ["azure-appservice-account-identity-registered"])
    assert (f.file_path, f.start_line, f.end_line) == ("app_service.tf", 43, 63)
    assert f.resource == "azurerm_app_service.app-service2" and f.remediation == "Register the app identity with AD"
    assert f.category is None


def test_kics_counts_match_report_own_counters(kics_ctx):
    raw = load_fixture("kics/azure_real.json")
    res = run(Tool.KICS, "kics/azure_real.json", kics_ctx)
    assert len(res.findings) == raw["total_counter"] == 93 and not res.skipped
    assert_invariants(res)
    c = Counter(f.severity.value for f in res.findings)
    sc = raw["severity_counters"]
    assert c["HIGH"] == sc["HIGH"] and c["MEDIUM"] == sc["MEDIUM"] and c["LOW"] == sc["LOW"]
    assert c["INFO"] == sc["INFO"] + sc["TRACE"] and c["CRITICAL"] == sc["CRITICAL"]
    assert Severity.UNKNOWN.value not in c


def test_kics_paths_cwe_and_optional_fields(kics_ctx):
    res = run(Tool.KICS, "kics/azure_real.json", kics_ctx)
    assert all(f.file_path and f.file_path.endswith(".tf") for f in res.findings)
    assert all(f.end_line is None and f.tool_fingerprint for f in res.findings)
    assert all(c.startswith("CWE-") for f in res.findings for c in f.cwe) and any(f.cwe for f in res.findings)
    assert any(f.remediation for f in res.findings) and any(f.remediation is None for f in res.findings)
    assert any(f.resource is None for f in res.findings)  # 9 registros sem resource_name


def test_kics_wrong_base_dir_is_flagged_not_silent(ctx):
    res = run(Tool.KICS, "kics/azure_real.json", ctx)  # sem base_dir: caminho cai fora do alvo
    assert any("fora do diretório analisado" in w for w in res.warnings)


def test_same_file_set_across_real_tools(ctx, kics_ctx):
    files = {
        t: {f.file_path for f in run(t, rel, c).findings}
        for t, rel, c in [
            (Tool.CHECKOV, "checkov/azure_real.json", ctx),
            (Tool.TFSEC, "tfsec/azure_real.json", ctx),
            (Tool.KICS, "kics/azure_real.json", kics_ctx),
        ]
    }
    union = set().union(*files.values())
    assert files[Tool.TFSEC] <= union and "storage.tf" in files[Tool.KICS] & files[Tool.TFSEC]


def test_all_findings_validate_roundtrip(ctx, kics_ctx):
    from tfsa.model.finding import Finding

    for t, rel, c in [(Tool.CHECKOV, "checkov/azure_real.json", ctx), (Tool.KICS, "kics/azure_real.json", kics_ctx)]:
        for f in run(t, rel, c).findings[:20]:
            assert Finding.model_validate_json(f.model_dump_json()) == f


def test_terrascan_real(ctx):
    raw = load_fixture("terrascan/azure_real.json")
    res = run(Tool.TERRASCAN, "terrascan/azure_real.json", ctx)
    assert len(res.findings) == raw["results"]["scan_summary"]["violated_policies"] == 14 and not res.skipped
    assert_invariants(res)
    sevs = Counter(f.severity.value for f in res.findings)
    assert sevs == Counter({"HIGH": 5, "MEDIUM": 8, "LOW": 1})
    assert all(f.category and f.resource and "." in f.resource and f.file_path.endswith(".tf") for f in res.findings)


def test_terraform_validate_real(ctx):
    from tfsa.normalization.terraform_validate import parse_validate

    raw = load_fixture("terraform_validate/azure_real.json")
    res = parse_validate(raw, ctx)
    assert res.valid is False and res.source_records == 35 and len(res.diagnostics) == 35 and not res.skipped
    sevs = Counter(d.severity for d in res.diagnostics)
    assert sevs == Counter({"error": 34, "warning": 1})
    assert all(d.file_path and d.file_path.endswith(".tf") and d.start_line is not None for d in res.diagnostics)
