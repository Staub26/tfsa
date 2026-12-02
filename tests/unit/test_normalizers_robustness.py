"""Campos ausentes, estruturas inesperadas, dados sintéticos (Terrascan / Terraform Validate)."""
import pytest

from conftest import load_fixture
from tfsa.model.severity import Severity, Tool
from tfsa.normalization import NORMALIZERS
from tfsa.normalization.loader import ReportParseError
from tfsa.normalization.terraform_validate import parse_validate


@pytest.mark.parametrize("tool", list(Tool))
@pytest.mark.parametrize("bad", [None, 42, "texto", []])
def test_unexpected_top_level_raises(tool, bad, ctx):
    if tool is Tool.CHECKOV and bad == []:
        assert NORMALIZERS[tool](bad, ctx).findings == []  # lista vazia é válida (sem frameworks)
        return
    with pytest.raises(ReportParseError) as e:
        NORMALIZERS[tool](bad, ctx)
    assert e.value.reason == "unexpected_structure"


def test_no_findings_is_not_an_error(ctx):
    assert NORMALIZERS[Tool.TFSEC](dict(results=None), ctx).findings == []
    assert NORMALIZERS[Tool.KICS]({"queries": None}, ctx).findings == []
    assert NORMALIZERS[Tool.TERRASCAN]({"results": {"violations": None}}, ctx).findings == []
    r = NORMALIZERS[Tool.CHECKOV]([{"check_type": "terraform", "results": {"failed_checks": []}}], ctx)
    assert r.findings == [] and r.source_records == 0


def test_tfsec_missing_fields_stay_null(ctx):
    res = NORMALIZERS[Tool.TFSEC]({"results": [{"rule_id": "X-1", "status": 0}]}, ctx)
    f = res.findings[0]
    assert f.severity is Severity.UNKNOWN and f.severity_original is None
    assert f.file_path is None and f.start_line is None and f.title is None and f.remediation is None


def test_tfsec_skips_without_rule_id_and_nonzero_status(ctx):
    res = NORMALIZERS[Tool.TFSEC]({"results": [{"status": 0}, {"rule_id": "A", "status": 1}, "lixo"]}, ctx)
    assert res.findings == [] and len(res.skipped) == 3 and res.source_records == 3
    assert [s.pointer for s in res.skipped] == ["/results/0", "/results/1", "/results/2"]


def test_invalid_line_range_dropped_with_warning(ctx):
    rec = {"rule_id": "A", "severity": "LOW", "location": {"filename": f"{ctx.target_root}/a.tf", "start_line": 9, "end_line": 3}}
    res = NORMALIZERS[Tool.TFSEC]({"results": [rec]}, ctx)
    f = res.findings[0]
    assert f.start_line is None and f.end_line is None and res.warnings and f.file_path == "a.tf"


def test_checkov_object_and_list_forms_equivalent(ctx):
    rec = {"check_id": "CKV_X", "file_abs_path": f"{ctx.target_root}/a.tf", "file_line_range": [1, 3], "resource": "t.n", "severity": "HIGH"}
    block = {"check_type": "terraform", "results": {"failed_checks": [rec]}}
    a = NORMALIZERS[Tool.CHECKOV](block, ctx).findings[0]
    b = NORMALIZERS[Tool.CHECKOV]([block], ctx).findings[0]
    assert a.severity is Severity.HIGH and (a.rule_id, a.file_path, a.start_line) == (b.rule_id, b.file_path, b.start_line)
    assert a.source_ref.pointer == "/results/failed_checks/0" and b.source_ref.pointer == "/0/results/failed_checks/0"


def test_checkov_uses_unknown_for_unrecognised_severity(ctx):
    rec = {"check_id": "C", "severity": "SEVERE"}
    f = NORMALIZERS[Tool.CHECKOV]({"results": {"failed_checks": [rec]}}, ctx).findings[0]
    assert f.severity is Severity.UNKNOWN and f.severity_original == "SEVERE"


def test_kics_query_without_files_warns(ctx):
    res = NORMALIZERS[Tool.KICS]({"queries": [{"query_id": "q", "files": []}]}, ctx)
    assert res.findings == [] and res.warnings


def test_kics_trace_maps_to_info_with_note(kics_ctx):
    q = {"query_id": "q", "severity": "TRACE", "files": [{"file_name": "../terragoat/terraform/azure/a.tf", "line": 2}]}
    f = NORMALIZERS[Tool.KICS]({"queries": [q]}, kics_ctx).findings[0]
    assert f.severity is Severity.INFO and f.severity_original == "TRACE" and "TRACE" in f.severity_note
    assert f.file_path == "a.tf"


def test_terrascan_synthetic(ctx):
    res = NORMALIZERS[Tool.TERRASCAN](load_fixture("terrascan/synthetic.json"), ctx)
    assert len(res.findings) == 3 and not res.skipped
    by = {f.rule_id: f for f in res.findings}
    assert by["AC_AZURE_0001"].file_path == "storage.tf" and by["AC_AZURE_0001"].start_line == 23
    assert by["AC_AZURE_0001"].resource == "azurerm_storage_account.storage_account"
    assert by["AC_AZURE_0001"].category == "Data Protection"
    assert by["AC_AZURE_9999"].severity is Severity.UNKNOWN and by["AC_AZURE_9999"].severity_original == "MODERATE"


def test_validate_invalid_is_diagnostic_not_finding(ctx):
    res = parse_validate(load_fixture("terraform_validate/synthetic_invalid.json"), ctx)
    assert res.valid is False and res.source_records == 3 and len(res.diagnostics) == 3
    d = {x.summary: x for x in res.diagnostics}
    assert d["Unsupported argument"].severity == "error" and d["Unsupported argument"].file_path == "storage.tf"
    assert (d["Unsupported argument"].start_line, d["Unsupported argument"].end_line) == (12, 12)
    assert (d["Argument is deprecated"].start_line, d["Argument is deprecated"].end_line) == (7, 9)
    assert d["Missing required provider"].file_path is None and d["Missing required provider"].start_line is None
    assert not hasattr(res.diagnostics[0], "rule_id")  # tipo distinto de Finding


def test_validate_valid_and_garbage(ctx):
    ok = parse_validate(load_fixture("terraform_validate/synthetic_valid.json"), ctx)
    assert ok.valid is True and ok.diagnostics == []
    with pytest.raises(ReportParseError):
        parse_validate(["x"], ctx)
    bad = parse_validate({"valid": False, "diagnostics": [{"detail": "sem summary"}]}, ctx)
    assert bad.diagnostics == [] and bad.warnings


# ---------------- KICS: endereço do recurso derivado do search_key (correção da Etapa 4) ----------------
from tfsa.normalization.kics import derive_address, parse_search_key  # noqa: E402


@pytest.mark.parametrize(
    "sk,expected",
    [
        ("azurerm_storage_account[example].public_network_access_enabled", ("azurerm_storage_account", "example", ["public_network_access_enabled"])),
        ("azurerm_mssql_server[mssql7]", ("azurerm_mssql_server", "mssql7", [])),
        ("'azurerm_app_service[app-service2].auth_settings.enabled'", ("azurerm_app_service", "app-service2", ["auth_settings", "enabled"])),
        ("resource.azurerm_app_service.app-service1", ("azurerm_app_service", "app-service1", [])),
        ("azurerm_x[a].queue_properties[0].logging", ("azurerm_x", "a", ["queue_properties", "logging"])),
        (None, (None, None, [])),
        ("", (None, None, [])),
        ("sem formato reconhecível", (None, None, [])),
    ],
)
def test_parse_search_key_formats_seen_in_real_reports(sk, expected):
    assert parse_search_key(sk) == expected


def test_derive_address_requires_coherent_type():
    assert derive_address("azurerm_x[a].b", "azurerm_x") == "azurerm_x.a" and derive_address("azurerm_x[a].b", None) == "azurerm_x.a"
    assert derive_address("azurerm_x[a].b", "azurerm_y") is None and derive_address(None, "azurerm_x") is None


def test_kics_resource_is_terraform_label_not_name_attribute(kics_ctx):
    res = NORMALIZERS[Tool.KICS](load_fixture("kics/azure_real.json"), kics_ctx)
    with_res = [f for f in res.findings if f.resource]
    assert len(with_res) == 80 and len(res.findings) - len(with_res) == 13  # caracterização do relatório REAL (medida)
    assert not any("$" in f.resource for f in with_res)  # nunca o valor interpolado de 'name'
    f = next(f for f in with_res if f.file_path == "storage.tf" and f.start_line == 23)
    assert f.resource == "azurerm_storage_account.example"
    assert f.evidence["resource_name"].startswith("tgsadev") and "$" in f.evidence["resource_name"]  # preservado como evidência
    secrets = [f for f in res.findings if f.resource is None and not f.evidence.get("search_key")]
    assert len(secrets) == 9
    # inconsistência do próprio KICS: resource_type=mssql_server mas search_key=mysql_server => nenhum endereço é inventado
    conflict = [f for f in res.findings if f.resource is None and f.evidence.get('search_key') and f.evidence.get('resource_type') == 'azurerm_mssql_server']
    assert len(conflict) == 2 and all('mysql' in f.evidence['search_key'] for f in conflict)


def test_kics_resource_addresses_exist_in_other_tools_real_reports(ctx, kics_ctx):
    k = NORMALIZERS[Tool.KICS](load_fixture("kics/azure_real.json"), kics_ctx).findings
    others = {(f.file_path, f.resource) for t, rel in ((Tool.CHECKOV, "checkov/azure_real.json"), (Tool.TFSEC, "tfsec/azure_real.json"))
              for f in NORMALIZERS[t](load_fixture(rel), ctx).findings if f.resource}
    derived = [(f.file_path, f.resource) for f in k if f.resource]
    assert sum(d in others for d in derived) == 78 and len(derived) == 80  # 78/80 batem com Checkov/tfsec no mesmo arquivo


def test_checkov_non_list_failed_checks_raises_unexpected_structure(ctx):
    with pytest.raises(ReportParseError) as exc:
        NORMALIZERS[Tool.CHECKOV]({"check_type": "terraform", "results": {"failed_checks": "invalido"}}, ctx)
    assert exc.value.reason == "unexpected_structure"


def test_validate_skipped_keeps_source_records_invariant(ctx):
    res = parse_validate(
        {"valid": False, "diagnostics": [{"severity": "error", "summary": "ok"}, {"detail": "sem summary"}, "lixo"]},
        ctx,
    )
    assert len(res.diagnostics) == 1 and len(res.skipped) == 2 and res.source_records == 3
    assert [s.pointer for s in res.skipped] == ["/diagnostics/1", "/diagnostics/2"]


def test_validate_adapter_warning_count_and_null_init_timeout(tmp_path):
    from tfsa.adapters.runner import ProcessResult
    from tfsa.adapters.terraform_validate import TerraformValidateAdapter
    from tfsa.config import AnalyzerConfig
    from datetime import UTC, datetime

    ad = TerraformValidateAdapter(AnalyzerConfig(options={"init_timeout_seconds": None}))
    steps = ad.build_steps("/bin/terraform", tmp_path, tmp_path, tmp_path)
    assert steps[0].timeout == 600.0
    doc = {"valid": False, "error_count": True, "warning_count": 9, "diagnostics": [{"severity": "warning", "summary": "aviso"}]}
    proc = ProcessResult(["terraform", "validate"], str(tmp_path), 0, b"{}", b"", 0.1, datetime.now(UTC))
    parsed = ad.parse(doc, __import__("tfsa.normalization.common", fromlist=["NormalizationContext"]).NormalizationContext(str(tmp_path)), proc)
    assert any("warning_count=9" in i for i in parsed.issues) and not any("error_count" in i for i in parsed.issues)
