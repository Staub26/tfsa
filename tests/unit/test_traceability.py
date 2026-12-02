"""Rastreabilidade: cada Finding aponta (JSON Pointer) para o registro certo do relatório REAL."""
import posixpath

import pytest

from conftest import TARGET_ROOT, load_fixture
from tfsa.model.severity import Tool
from tfsa.normalization import NORMALIZERS
from tfsa.normalization.pointer import resolve_pointer


def rel(abs_or_rel, base=TARGET_ROOT):
    return posixpath.normpath(abs_or_rel).removeprefix(base.rstrip("/") + "/")


def test_pointer_resolver_basics():
    doc = {"a": [{"b/c": 1, "d~e": 2}]}
    assert resolve_pointer(doc, "/a/0/b~1c") == 1 and resolve_pointer(doc, "/a/0/d~0e") == 2
    with pytest.raises(KeyError):
        resolve_pointer(doc, "a")


def test_checkov_every_finding_matches_its_source(ctx):
    raw = load_fixture("checkov/azure_real.json")
    for f in NORMALIZERS[Tool.CHECKOV](raw, ctx).findings:
        src = resolve_pointer(raw, f.source_ref.pointer)
        assert src["check_id"] == f.rule_id and src["check_name"] == f.title
        assert rel(src["file_abs_path"]) == f.file_path and src["file_abs_path"] == f.file_path_original
        if f.start_line:
            assert src["file_line_range"] == [f.start_line, f.end_line]
        if f.evidence.get("check_type") != "secrets":
            assert src["resource"] == f.resource


def test_tfsec_every_finding_matches_its_source(ctx):
    raw = load_fixture("tfsec/azure_real.json")
    for f in NORMALIZERS[Tool.TFSEC](raw, ctx).findings:
        src = resolve_pointer(raw, f.source_ref.pointer)
        assert src["rule_id"] == f.rule_id and src["severity"] == f.severity_original == f.severity.value
        assert (src["location"]["start_line"], src["location"]["end_line"]) == (f.start_line, f.end_line)
        assert rel(src["location"]["filename"]) == f.file_path and src["resource"] == f.resource


def test_kics_every_finding_matches_its_source(kics_ctx):
    raw = load_fixture("kics/azure_real.json")
    for f in NORMALIZERS[Tool.KICS](raw, kics_ctx).findings:
        rec = resolve_pointer(raw, f.source_ref.pointer)
        query = resolve_pointer(raw, f.source_ref.pointer.rsplit("/files/", 1)[0])
        assert query["query_id"] == f.rule_id and query["severity"] == f.severity_original
        assert rec["line"] == f.start_line and rec["similarity_id"] == f.tool_fingerprint
        assert rec["file_name"] == f.file_path_original
        assert posixpath.basename(rec["file_name"]) == f.file_path


def test_source_pointers_are_unique_per_tool(ctx, kics_ctx):
    for tool, rel_path, c in [
        (Tool.CHECKOV, "checkov/azure_real.json", ctx),
        (Tool.TFSEC, "tfsec/azure_real.json", ctx),
        (Tool.KICS, "kics/azure_real.json", kics_ctx),
        (Tool.TERRASCAN, "terrascan/azure_real.json", ctx),
    ]:
        ptrs = [f.source_ref.pointer for f in NORMALIZERS[tool](load_fixture(rel_path), c).findings]
        assert len(ptrs) == len(set(ptrs))


def test_terrascan_every_finding_matches_its_source(ctx):
    from tfsa.integrity.source import declared_total, source_mismatches

    raw = load_fixture("terrascan/azure_real.json")
    assert declared_total(Tool.TERRASCAN, raw) == 14
    findings = NORMALIZERS[Tool.TERRASCAN](raw, ctx).findings
    assert all(source_mismatches(f, raw) == [] for f in findings)
    bad = findings[0].model_copy(update={"title": "outro", "category": "Outra", "resource": "azurerm_x.y"})
    msgs = source_mismatches(bad, raw)
    assert any("title:" in m for m in msgs) and any("category:" in m for m in msgs) and any("resource:" in m for m in msgs)


def test_terraform_validate_every_diagnostic_matches_its_source(ctx):
    from tfsa.integrity.source import diagnostic_mismatches
    from tfsa.normalization.terraform_validate import parse_validate

    raw = load_fixture("terraform_validate/azure_real.json")
    diags = parse_validate(raw, ctx).diagnostics
    assert len({d.source_ref.pointer for d in diags}) == 35
    assert all(diagnostic_mismatches(d, raw) == [] for d in diags)
    bad = diags[0].model_copy(update={"detail": "alterado", "end_line": (diags[0].end_line or 1) + 5})
    msgs = diagnostic_mismatches(bad, raw)
    assert any("detail:" in m for m in msgs) and any("linha_fim:" in m for m in msgs)
