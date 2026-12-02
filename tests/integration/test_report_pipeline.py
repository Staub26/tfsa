"""Relatório consolidado de ponta a ponta: pipeline, integridade, JSON, HTML (consistência com o JSON), CSV.

Ambientes: dublês de ferramentas (subprocessos reais servindo fixtures reais retargetadas) e a execução REAL versionada
em tests/fixtures/real_run. Nada aqui executa as ferramentas reais."""
import csv
import hashlib
import json
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conftest import FIXTURES
from html_parse import parse
from pipeline_env import multi_env, run_env  # noqa: F401  (fixtures)
from tfsa.correlation.relations import NO_EVIDENCE, finding_relations
from tfsa.model.consolidated import CorrelationState as S
from tfsa.model.report import ConsolidatedReport, MetricStatus
from tfsa.model.run import RunStatus
from tfsa.reporting import ReportError, build_report, generate_reports, write_csv, write_html, write_json, write_schema
from tfsa.reporting.generate import summarize

FIXED = lambda: datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)  # noqa: E731
REAL = FIXTURES / "real_run" / "etapa4-real-1"


def check(rep, cid):
    return next(c for c in rep.integrity.checks if c.id == cid)


def metric(rep, mid):
    return next(m for m in rep.metrics if m.id == mid)


# ---------------- pipeline ----------------
def test_pipeline_end_to_end_with_tool_doubles(run_env):
    s, run_dir, target = run_env
    rep = build_report(run_dir, settings=s, clock=FIXED)
    st = {t.analyzer.value: t.status for t in rep.tools}
    assert st == {"checkov": RunStatus.OK_WITH_FINDINGS, "tfsec": RunStatus.OK_WITH_FINDINGS, "kics": RunStatus.OK_WITH_FINDINGS, "terrascan": RunStatus.UNAVAILABLE, "terraform_validate": RunStatus.OK_WITH_FINDINGS}
    assert len(rep.findings) == 354 and len(rep.diagnostics) == 3
    assert rep.integrity.overall == "passed", [(c.id, c.status, c.failures[:1]) for c in rep.integrity.checks if c.status != "passed"]
    assert sorted(m for g in rep.groups for m in g.member_ids) == sorted(f.finding_id for f in rep.findings)  # nenhum achado descartado
    assert {g.state for g in rep.groups} == {S.MATCHED, S.POSSIBLE_MATCH, S.DISTINCT}
    assert all(f.tool.value != "terraform_validate" for f in rep.findings)  # diagnósticos separados dos achados de segurança
    assert rep.run.run_id == "r1" and rep.target.label == "terraform/azure" and len(rep.run.manifest_sha256) == 64


def test_report_is_offline_and_never_runs_tools(run_env, monkeypatch):
    s, run_dir, _ = run_env

    def boom(*a, **k):
        raise AssertionError("o relatório não deve executar processos")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)
    assert len(build_report(run_dir, settings=s).findings) == 354


def test_findings_come_from_hashed_raw_reports_and_keep_traceability(run_env):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s)
    for f in rep.findings:
        assert (run_dir / f.source_ref.report_file).is_file()
    kics = [f for f in rep.findings if f.tool.value == "kics"]
    doc = json.loads((run_dir / kics[0].source_ref.report_file).read_text())
    q, i = kics[0].source_ref.pointer.split("/")[2], kics[0].source_ref.pointer.split("/")[4]
    assert doc["queries"][int(q)]["files"][int(i)]["similarity_id"] == kics[0].tool_fingerprint
    assert check(rep, "source_traceability").n_checked == 354 + 3


def test_deterministic_outputs_with_fixed_clock(run_env, tmp_path):
    s, run_dir, _ = run_env
    outs = []
    for n in (1, 2):
        rep = build_report(run_dir, settings=s, clock=FIXED)
        d = tmp_path / f"o{n}"
        d.mkdir()
        write_json(rep, d / "c.json"); write_html(rep, d / "r.html"); write_csv(rep, d / "f.csv")
        outs.append({p.name: p.read_bytes() for p in d.iterdir()})
    assert outs[0] == outs[1]


def test_json_validates_against_model_and_schema_exports(run_env, tmp_path):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s, clock=FIXED)
    write_json(rep, tmp_path / "c.json")
    again = ConsolidatedReport.model_validate_json((tmp_path / "c.json").read_text())
    assert again == rep and again.schema_version == "1.0"
    schema = json.loads(write_schema(tmp_path / "s.json").read_text())
    assert {"findings", "groups", "links", "metrics", "integrity", "methodology"} <= set(schema["properties"])


# ---------------- integridade ----------------
def test_tampered_raw_report_is_detected(run_env):
    s, run_dir, _ = run_env
    p = run_dir / "terraform_azure" / "tfsec" / "raw" / "tfsec.json"
    p.write_bytes(p.read_bytes().replace(b"AVD-AZU-0002", b"AVD-AZU-9999", 1))
    rep = build_report(run_dir, settings=s)
    assert rep.integrity.overall == "failed"
    c = check(rep, "raw_report_hashes")
    assert c.status == "failed" and any("SHA-256 difere" in f and "tfsec.json" in f for f in c.failures)
    assert "failed" in write_html_text(rep) and 'data-integrity="failed"' in write_html_text(rep)  # banner visível


def test_missing_raw_report_is_detected(run_env):
    s, run_dir, _ = run_env
    (run_dir / "terraform_azure" / "kics" / "raw" / "results.json").unlink()
    rep = build_report(run_dir, settings=s)
    assert rep.integrity.overall == "failed" and any("ausente" in f for f in check(rep, "raw_report_hashes").failures)
    assert check(rep, "counts_manifest_vs_source").status == "failed" and not [f for f in rep.findings if f.tool.value == "kics"]


def test_changed_terraform_source_is_detected(run_env):
    s, run_dir, target = run_env
    assert check(build_report(run_dir, settings=s), "terraform_files_unchanged").status == "passed"
    (target / "main.tf").write_text("# alterado depois da análise\n")
    rep = build_report(run_dir, settings=s)
    assert check(rep, "terraform_files_unchanged").status == "failed" and "alterado desde a análise" in check(rep, "terraform_files_unchanged").failures[0]
    shutil.rmtree(target)
    assert check(build_report(run_dir, settings=s), "terraform_files_unchanged").status == "not_checked"


def test_hash_integrity_is_not_authenticity_documented_and_second_line_of_defense(run_env):
    """Quem altera o relatório E o hash no manifesto passa na verificação de hash (limitação declarada),
    mas a divergência com normalized.json/consistência ainda aparece."""
    s, run_dir, _ = run_env
    raw = run_dir / "terraform_azure" / "tfsec" / "raw" / "tfsec.json"
    doc = json.loads(raw.read_text())
    old = doc["results"][0]["severity"]
    doc["results"][0]["severity"] = "LOW" if old != "LOW" else "HIGH"  # garantidamente diferente do original
    raw.write_text(json.dumps(doc))
    mpath = run_dir / "manifest.json"
    m = json.loads(mpath.read_text())
    for r in m["runs"]:
        for rf in r["report_files"]:
            if rf["path"].endswith("tfsec/raw/tfsec.json"):
                rf["sha256"], rf["size_bytes"] = hashlib.sha256(raw.read_bytes()).hexdigest(), raw.stat().st_size
    mpath.write_text(json.dumps(m))
    rep = build_report(run_dir, settings=s)
    assert check(rep, "raw_report_hashes").status == "passed"  # hash consistente com o manifesto adulterado
    assert check(rep, "normalization_reproducible").status == "failed"  # mas normalized.json (escrito no scan) denuncia
    assert "INTEGRIDADE" in rep.integrity.authenticity_note and "AUTENTICIDADE" in rep.integrity.authenticity_note
    assert rep.run.manifest_sha256 == hashlib.sha256(mpath.read_bytes()).hexdigest()


def test_source_traceability_detects_normalized_record_that_diverges_from_source(run_env):
    from tfsa.integrity.source import source_mismatches
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s)
    f = next(f for f in rep.findings if f.tool.value == "tfsec")
    doc = json.loads((run_dir / f.source_ref.report_file).read_text())
    assert source_mismatches(f, doc) == []
    bad = f.model_copy(update={"start_line": (f.start_line or 1) + 7, "severity_original": "LOW"})
    msgs = source_mismatches(bad, doc)
    assert any("linhas" in m for m in msgs) and any("severity_original" in m for m in msgs)
    ghost = f.model_copy(update={"source_ref": f.source_ref.model_copy(update={"pointer": "/results/99999"})})
    assert "não resolve" in source_mismatches(ghost, doc)[0]


def test_partition_and_group_checks_detect_dropped_or_duplicated_findings(run_env):
    from tfsa.integrity.consolidation import group_failures, partition_failures
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s)
    assert partition_failures(rep.findings, rep.groups) == [] and group_failures(rep.findings, rep.groups, rep.links) == []
    assert any("sem grupo" in m for m in partition_failures(rep.findings, rep.groups[1:]))
    assert any("achado em 2 grupos" in m for m in partition_failures(rep.findings, rep.groups + rep.groups[:1]))
    broken = rep.groups[0].model_copy(update={"tools": []})
    assert group_failures(rep.findings, [broken, *rep.groups[1:]], rep.links)


def test_declared_totals_and_counts_checks_run_on_real_tools(run_env):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s)
    assert check(rep, "tool_declared_totals").n_checked == 3 and check(rep, "counts_manifest_vs_source").n_checked == 4  # inclui Terraform Validate


# ---------------- JSON x HTML ----------------
def html_of(rep):
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        return Path(write_html(rep, Path(d) / "r.html")).read_text(encoding="utf-8")


write_html_text = html_of


def test_html_and_json_are_consistent(run_env, tmp_path):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s, clock=FIXED)
    write_json(rep, tmp_path / "c.json")
    js = json.loads((tmp_path / "c.json").read_text())
    c = parse(html_of(rep))
    rows = c.rows

    # métricas: id, chave, estado, valor, numerador e denominador idênticos; motivo exibido quando não calculada
    html_m = {(a["data-metric-id"], a["data-key"]): (a["data-status"], a["data-value"], a["data-numerator"], a["data-denominator"], text) for _, a, text in rows if "data-metric-id" in a}
    json_m = {}
    for m in js["metrics"]:
        for v in m["values"]:
            json_m[(m["id"], json.dumps(v["key"], ensure_ascii=False, sort_keys=True))] = v
    assert set(html_m) == set(json_m) and len(json_m) > 80
    for k, v in json_m.items():
        st, val, num, den, text = html_m[k]
        assert st == v["status"]
        for got, want in ((val, v["value"]), (num, v["numerator"]), (den, v["denominator"])):
            assert (got == "") == (want is None) and (want is None or float(got) == pytest.approx(want))
        if v["status"] != "computed":
            assert v["reason"] in text and val == "" and num == ""  # nunca 0: o dado ausente aparece como motivo
    # ferramentas, grupos, integridade, divergências, possíveis
    assert {a["data-analyzer"]: a["data-status"] for _, a, _ in rows if "data-analyzer" in a} == {t["analyzer"]: t["status"] for t in js["tools"]}
    g_html = {a["data-group-id"]: a for _, a, _ in rows if a.get("class") == "grp"}
    assert set(g_html) == {g["consolidated_id"] for g in js["groups"]}
    for g in js["groups"]:
        a = g_html[g["consolidated_id"]]
        assert a["data-state"] == g["state"] and a["data-members"] == str(len(g["member_ids"])) and a["data-tools"] == ",".join(g["tools"])
    assert {a["data-check-id"]: (a["data-status"], int(a["data-n-checked"]), int(a["data-n-failed"])) for _, a, _ in rows if "data-check-id" in a} == {x["id"]: (x["status"], x["n_checked"], x["n_failed"]) for x in js["integrity"]["checks"]}
    assert [a for _, a in c.tags if "data-integrity-overall" in a][0]["data-integrity-overall"] == js["integrity"]["overall"]
    ov = next(m for m in js["metrics"] if m["id"] == "severity_divergence_overall")["values"][0]
    assert sum(1 for _, a, _ in rows if "data-divergence" in a) == ov["numerator"] == 3
    assert sum(1 for _, a, _ in rows if a.get("data-group-id") and a.get("data-state") is None and "data-divergence" not in a) == sum(1 for g in js["groups"] if g["state"] == "POSSIBLE_MATCH")
    assert sum(1 for _, a, _ in rows if "data-link-id" in a) == sum(1 for l in js["links"] if l["group_id"] is None)
    # classes de relação e achados sem contraparte
    rel = finding_relations(rep.groups, rep.links)
    assert sum(1 for _, a, _ in rows if "data-finding-id" in a) == sum(1 for v in rel.values() if v == NO_EVIDENCE)
    assert {a["data-relation"]: int(a["data-count"]) for _, a, _ in c.elems if "data-relation" in a} == {k: sum(1 for v in rel.values() if v == k) for k in set(rel.values())}
    # cartões de resumo, hash do manifesto, limitações
    cards = {a["data-summary"]: a["data-value"] for _, a, _ in c.elems if "data-summary" in a and "data-key" not in a}
    assert int(cards["raw_findings_total"]) == next(m for m in js["metrics"] if m["id"] == "raw_findings_total")["values"][0]["value"] == 354
    assert c.limitations == js["methodology"]["limitations"] and js["run"]["manifest_sha256"] in html_of(rep)
    # diagnósticos exibidos == diagnósticos do JSON
    assert sum(1 for _, a, _ in rows if "data-diagnostic-id" in a) == len(js["diagnostics"]) == 3


def test_html_shows_undefined_metrics_and_limitations_without_hiding_missing_data(run_env):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s, clock=FIXED)
    h = html_of(rep)
    for needle in ("indefinida", "não aplicável", "severidade ausente/UNKNOWN em checkov", "UNAVAILABLE", "Fórmula", "Denominador", "Indefinida quando", "AUTENTICIDADE", "ground truth", "não equivale a baixa severidade"):
        assert needle in h, needle
    assert "checkov não informa severidade válida" in h  # limitação dinâmica


def test_html_is_self_contained_and_escapes_untrusted_tool_text(run_env):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s, clock=FIXED)
    f = rep.findings[0]
    f.title = '<script>alert("xss")</script>'
    f.description = "<img src=x onerror=alert(1)>"
    f.remediation = '"><b>pwn</b>'
    h = html_of(rep)
    assert "<script>alert" not in h and "&lt;script&gt;alert" in h and "<img src=x" not in h and "<b>pwn</b>" not in h
    c = parse(h)
    assert not [a for t, a in c.tags if t == "script" and "src" in a] and not [1 for t, _ in c.tags if t == "link"]
    assert not [a for t, a in c.tags if "src" in a or (t == "a" and "href" in a)]  # nenhum recurso externo carregado


# ---------------- CSV ----------------
def test_csv_has_one_row_per_raw_finding_and_neutralizes_formulas(run_env, tmp_path):
    s, run_dir, _ = run_env
    rep = build_report(run_dir, settings=s, clock=FIXED)
    rep.findings[0].title = "=HYPERLINK(\"http://x\")"
    rep.findings[1].title = "@cmd"
    write_csv(rep, tmp_path / "f.csv")
    rows = list(csv.DictReader((tmp_path / "f.csv").open(encoding="utf-8")))
    assert len(rows) == 354 and len({r["finding_id"] for r in rows}) == 354
    byid = {r["finding_id"]: r for r in rows}
    assert byid[rep.findings[0].finding_id]["title"].startswith("'=") and byid[rep.findings[1].finding_id]["title"].startswith("'@")
    assert {r["group_state"] for r in rows} == {"MATCHED", "POSSIBLE_MATCH", "DISTINCT"} and all(r["source_pointer"].startswith("/") for r in rows)


# ---------------- múltiplos alvos e geração ----------------
def test_multi_target_requires_explicit_target_and_never_mixes_targets(multi_env):
    s, run_dir = multi_env
    with pytest.raises(ReportError, match="2 alvos"):
        build_report(run_dir, settings=s)
    with pytest.raises(ReportError, match="desconhecido"):
        build_report(run_dir, "terraform/nao-existe", s)
    gens = generate_reports(run_dir, s, formats=["json", "csv"])
    assert [g.label for g in gens] == ["terraform/azure", "terraform/azure2"]
    assert sorted(p.name for p in (run_dir / "report").iterdir()) == ["terraform_azure", "terraform_azure2"]
    assert all(len(g.report.findings) == 261 for g in gens) and not any((run_dir / "report" / d / "report.html").exists() for d in ("terraform_azure",))


def test_generate_rejects_unknown_format_and_bad_run(run_env, tmp_path):
    s, run_dir, _ = run_env
    with pytest.raises(ReportError, match="formato"):
        generate_reports(run_dir, s, formats=["pdf"])
    with pytest.raises(ReportError, match="manifest.json"):
        build_report(tmp_path / "vazio", settings=s)


def test_summary_text_covers_required_items(run_env):
    s, run_dir, _ = run_env
    g = generate_reports(run_dir, s)[0]
    text = "\n".join(summarize(g))
    for needle in ("OK_WITH_FINDINGS", "UNAVAILABLE", "versão 3.3.29", "checkov=175", "Consolidados [possible_not_merged]: 319", "confirmados=29", "Severidade tfsec", "Divergência de severidade: 3/6", "Integridade: passed", "consolidated.json"):
        assert needle in text, needle


# ---------------- execução REAL versionada ----------------
@pytest.fixture(scope="module")
def real_report():
    from tfsa.config import Settings
    return build_report(REAL, settings=Settings(), clock=FIXED)


def test_real_run_report_facts(real_report):
    rep = real_report
    assert {t.analyzer.value: t.status.value for t in rep.tools} == {"checkov": "OK_WITH_FINDINGS", "tfsec": "OK_WITH_FINDINGS", "kics": "OK_WITH_FINDINGS", "terrascan": "TIMEOUT", "terraform_validate": "UNAVAILABLE"}
    assert [t.version for t in rep.tools[:4]] == ["3.3.29", "1.28.14", "2.1.20", "1.19.9"] and rep.target.git_commit == "729f8da62c6a85ce4af5ad3d123de97776d954c4"
    assert (len([f for f in rep.findings if f.tool.value == t]) for t in ("checkov", "tfsec", "kics"))
    assert [len([f for f in rep.findings if f.tool.value == t]) for t in ("checkov", "tfsec", "kics")] == [175, 86, 93]
    assert {s: sum(1 for g in rep.groups if g.state.value == s) for s in ("MATCHED", "POSSIBLE_MATCH", "DISTINCT")} == {"MATCHED": 29, "POSSIBLE_MATCH": 43, "DISTINCT": 195}


def test_real_run_integrity_checks(real_report):
    rep = real_report
    # O manifesto aponta para o clone do TerraGoat do ambiente de origem: se ele existir aqui, os 17 .tf são conferidos por hash;
    # caso contrário a verificação fica 'not_checked' (nunca 'passed' sem ter verificado).
    here = Path(rep.target.path).is_dir()
    expected_tf = "passed" if here else "not_checked"
    assert {c.id: c.status for c in rep.integrity.checks} == {
        "raw_report_hashes": "passed", "terraform_files_unchanged": expected_tf, "counts_manifest_vs_source": "passed", "tool_declared_totals": "passed",
        "source_traceability": "passed", "normalization_reproducible": "passed", "partition": "passed", "group_consistency": "passed", "diagnostics_separated": "passed", "metric_partitions": "passed"}
    assert rep.integrity.overall == ("passed" if here else "passed_with_unchecked")
    assert check(rep, "raw_report_hashes").n_checked == 3 and check(rep, "source_traceability").n_checked == 354


def test_real_run_with_target_absent_is_not_checked_rather_than_passed(monkeypatch):
    from tfsa.config import Settings
    target = json.loads((REAL / "manifest.json").read_text())["targets"][0]["path"]
    orig = Path.is_dir
    monkeypatch.setattr(Path, "is_dir", lambda self: False if str(self) == target else orig(self))  # alvo "ausente" sem adulterar o manifesto
    rep = build_report(REAL, settings=Settings())
    c = check(rep, "terraform_files_unchanged")
    assert c.status == "not_checked" and "não encontrado" in c.notes and rep.integrity.overall == "passed_with_unchecked"


def test_real_run_metrics_respect_data_availability(real_report):
    d = metric(real_report, "severity_divergence_by_tool_pair")
    by = {(v.key["tool_a"], v.key["tool_b"]): v for v in d.values}
    assert (by[("kics", "tfsec")].numerator, by[("kics", "tfsec")].denominator) == (3, 6)
    assert by[("checkov", "kics")].status is MetricStatus.UNDEFINED and by[("checkov", "tfsec")].status is MetricStatus.UNDEFINED
    assert all(v.status is MetricStatus.UNDEFINED for v in metric(real_report, "category_divergence_by_tool_pair").values)
    assert metric(real_report, "config_diagnostics").values[0].status is MetricStatus.NOT_APPLICABLE


def test_real_run_detects_tampering_of_real_raw_report(tmp_path):
    from tfsa.config import Settings
    run = tmp_path / "run"
    shutil.copytree(REAL, run)
    p = run / "terraform_azure" / "checkov" / "raw" / "results_json.json"
    p.write_bytes(p.read_bytes() + b" ")
    rep = build_report(run, settings=Settings())
    assert rep.integrity.overall == "failed" and check(rep, "raw_report_hashes").n_failed == 1


def test_normalization_reproducible_detects_tampered_diagnostics(run_env):
    s, run_dir, _ = run_env
    nz = run_dir / "terraform_azure" / "terraform_validate" / "normalized.json"
    doc = json.loads(nz.read_text())
    doc["diagnostics"][0]["summary"] = "resumo adulterado"
    nz.write_text(json.dumps(doc))
    rep = build_report(run_dir, settings=s)
    c = check(rep, "normalization_reproducible")
    assert c.status == "failed" and any("terraform_validate" in f for f in c.failures)


def test_load_run_rejects_corrupted_manifest_dates_as_run_load_error(tmp_path):
    from tfsa.pipeline import RunLoadError, load_run

    run = tmp_path / "bad_run"
    run.mkdir()
    (run / "manifest.json").write_text(json.dumps({"run_id": "x", "started_at": "nao-e-data", "targets": [], "runs": []}))
    with pytest.raises(RunLoadError, match="manifest.json inválido"):
        load_run(run)


def test_resolve_targets_ignores_dot_terraform_only_directory(tmp_path):
    from tfsa.config import Settings
    from tfsa.orchestration import Orchestrator, TargetError

    d = tmp_path / "only_dot_tf"
    (d / ".terraform").mkdir(parents=True)
    (d / ".terraform" / "cached.tf").write_text("# cache\n")
    with pytest.raises(TargetError, match="não contém arquivos .tf"):
        Orchestrator(Settings()).resolve_targets([d])
