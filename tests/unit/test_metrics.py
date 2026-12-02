"""Métricas: denominador zero, severidade/categoria ausentes, divergência, elegibilidade dinâmica, partições.
Dados SINTÉTICOS (factories) e caracterização medida sobre os relatórios REAIS."""
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from conftest import KICS_BASE_DIR, TARGET_ROOT, load_fixture
from factories import ckv, kics, mkf, tfsec
from tfsa.config import MetricsConfig
from tfsa.correlation import correlate
from tfsa.metrics.compute import MetricInputs, compute_metrics
from tfsa.metrics.definitions import DEFINITIONS
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import SourceRef
from tfsa.model.report import MetricStatus as MS
from tfsa.model.report import MetricValue
from tfsa.model.run import AnalyzerId as A
from tfsa.model.run import RunStatus as R
from tfsa.model.run import ToolRunRecord
from tfsa.model.severity import Tool
from tfsa.normalization import NORMALIZERS
from tfsa.normalization.common import NormalizationContext

NOW = datetime(2026, 1, 1, tzinfo=UTC)
OKF = R.OK_WITH_FINDINGS


def rec(a, status=OKF, dur=1.5):
    return ToolRunRecord(analyzer=a, target="t", status=status, status_reason=None if status.is_ok else "motivo", started_at=NOW, finished_at=NOW, duration_seconds=dur)


def run(findings, tools=None, diagnostics=(), cfg=None, wall=10.0):
    tools = tools or {A.CHECKOV: OKF, A.TFSEC: OKF, A.KICS: OKF}
    res = correlate(list(findings))
    ms = compute_metrics(MetricInputs([rec(a, s, 0.0 if s is R.UNAVAILABLE else 1.5) for a, s in tools.items()], list(findings), res.groups, res.links, list(diagnostics), res.stats, cfg or MetricsConfig(), wall))
    return {m.id: m for m in ms}, res


def val(m, **key):
    hits = [v for v in m.values if v.key == key]
    assert len(hits) == 1, (m.id, key, [v.key for v in m.values])
    return hits[0]


def pair_match(rule, sev_a, sev_b, res="azurerm_x.r1", tools=("tfsec", "kics")):
    """Dois achados que se confirmam por identificador (MATCHED), com severidades controladas."""
    mk = {"tfsec": tfsec, "kics": kics, "checkov": ckv}
    kw = lambda s: dict(res=res, sev=s, title=f"t {rule}")  # noqa: E731
    a = mk[tools[0]](rule, **kw(sev_a))
    b = mk[tools[1]](rule, **kw(sev_b))
    return [a, b]


# ---------- invariantes do modelo: nunca zero para ausência ----------
def test_metric_value_rejects_zero_for_uncomputed():
    with pytest.raises(ValidationError):
        MetricValue(status=MS.UNDEFINED, value=0, reason="x")
    with pytest.raises(ValidationError):
        MetricValue(status=MS.NOT_APPLICABLE, numerator=0, reason="x")
    with pytest.raises(ValidationError):
        MetricValue(status=MS.UNDEFINED)  # motivo obrigatório
    with pytest.raises(ValidationError):
        MetricValue(status=MS.COMPUTED)  # valor obrigatório
    assert MetricValue(status=MS.COMPUTED, value=0).value == 0  # zero legítimo é permitido quando calculado


def test_no_metric_in_any_scenario_has_value_for_uncomputed():
    for fs in ([], [tfsec("T1", title="aa bb cc")], pair_match("r", "HIGH", "LOW")):
        ms, _ = run(fs)
        for m in ms.values():
            for v in m.values:
                assert (v.value is None) == (v.status is not MS.COMPUTED) and (v.status is MS.COMPUTED or v.reason)


# ---------- denominador zero ----------
def test_zero_denominators_are_undefined_while_real_zero_counts_stay_computed():
    ms, _ = run([])  # todas as ferramentas OK_WITH_FINDINGS no estado, mas sem achados
    assert val(ms["raw_findings_by_tool"], tool="checkov").value == 0  # contagem zero legítima
    assert val(ms["raw_findings_total"]).value == 0
    assert all(v.status is MS.UNDEFINED and "N_t = 0" in v.reason for v in ms["severity_validity_coverage_by_tool"].values)
    assert all(v.status is MS.UNDEFINED for v in ms["category_coverage_by_tool"].values)
    assert all(v.status is MS.UNDEFINED and "união vazia" in v.reason for v in ms["agreement_by_tool_pair"].values)
    assert all(v.status is MS.UNDEFINED for v in ms["correlated_percentage_by_tool"].values)
    assert all(v.status is MS.UNDEFINED for v in ms["exclusive_findings_by_tool"].values)
    red = ms["consolidation_reduction"]
    assert val(red, scenario="possible_merged", measure="absolute").value == 0
    assert val(red, scenario="possible_merged", measure="ratio").status is MS.UNDEFINED
    assert val(ms["consolidated_findings"], scenario="possible_merged").value == 0


def test_no_ok_tool_makes_everything_undefined_or_not_applicable():
    ms, _ = run([], tools={A.CHECKOV: R.TIMEOUT, A.TFSEC: R.UNAVAILABLE, A.KICS: R.EXEC_ERROR})
    assert ms["raw_findings_total"].values[0].status is MS.UNDEFINED
    assert all(v.status is MS.NOT_APPLICABLE for v in ms["raw_findings_by_tool"].values)
    assert ms["consolidated_findings"].values[0].status is MS.UNDEFINED and ms["tool_execution"].values[0].status is MS.COMPUTED
    assert val(ms["tool_execution"], state="failed").value == 2 and val(ms["tool_execution"], state="unavailable").value == 1


def test_single_ok_tool_makes_comparative_metrics_undefined_not_zero():
    ms, _ = run([tfsec("T1", title="aa bb cc")], tools={A.CHECKOV: R.TIMEOUT, A.TFSEC: OKF, A.KICS: R.UNAVAILABLE})
    for mid in ("shared_findings_by_tool_pair", "agreement_by_tool_pair", "exclusive_findings_by_tool", "correlated_percentage_by_tool", "severity_divergence_by_tool_pair"):
        assert ms[mid].values[0].status is MS.UNDEFINED and "menos de 2 ferramentas" in ms[mid].values[0].reason
    assert val(ms["raw_findings_by_tool"], tool="checkov").status is MS.NOT_APPLICABLE
    assert val(ms["raw_findings_by_tool"], tool="tfsec").value == 1


# ---------- severidade ausente e divergência ----------
def test_missing_severity_excludes_pair_and_never_acts_as_low():
    fs = pair_match("r1", None, "HIGH", tools=("checkov", "kics")) + pair_match("r2", None, "LOW", res="azurerm_x.r2", tools=("checkov", "kics"))
    ms, res = run(fs)
    d = val(ms["severity_divergence_by_tool_pair"], tool_a="checkov", tool_b="kics")
    assert d.status is MS.UNDEFINED and "0 de 2 grupos" in d.reason and "checkov (2 grupos)" in d.reason
    assert val(ms["severity_distance_by_tool_pair"], tool_a="checkov", tool_b="kics").status is MS.UNDEFINED
    ex = val(ms["severity_comparison_exclusions"], tool_a="checkov", tool_b="kics")
    assert (ex.value, ex.denominator) == (2, 2)
    assert ms["severity_divergence_overall"].values[0].status is MS.UNDEFINED
    cov = val(ms["severity_validity_coverage_by_tool"], tool="checkov")
    assert (cov.status, cov.value, cov.numerator, cov.denominator) == (MS.COMPUTED, 0.0, 0, 2)  # 0 válidos de 2: zero REAL


def test_severity_divergence_numerator_denominator_and_distance():
    fs = pair_match("r1", "HIGH", "HIGH", res="azurerm_x.r1") + pair_match("r2", "MEDIUM", "HIGH", res="azurerm_x.r2") + pair_match("r3", "LOW", "CRITICAL", res="azurerm_x.r3")
    fs += pair_match("r4", None, "HIGH", res="azurerm_x.r4")  # severidade ausente no tfsec: excluído
    ms, _ = run(fs, tools={A.TFSEC: OKF, A.KICS: OKF})
    d = val(ms["severity_divergence_by_tool_pair"], tool_a="kics", tool_b="tfsec")
    assert (d.status, d.numerator, d.denominator, d.value) == (MS.COMPUTED, 2, 3, pytest.approx(2 / 3))
    dist = val(ms["severity_distance_by_tool_pair"], tool_a="kics", tool_b="tfsec")
    assert (dist.numerator, dist.denominator) == (1 + 3, 3) and dist.value == pytest.approx(4 / 3)  # |HIGH-MEDIUM|=1, |CRITICAL-LOW|=3
    ex = val(ms["severity_comparison_exclusions"], tool_a="kics", tool_b="tfsec")
    assert (ex.value, ex.denominator) == (1, 4)
    assert (ms["severity_divergence_overall"].values[0].numerator, ms["severity_divergence_overall"].values[0].denominator) == (2, 3)


def test_eligibility_is_dynamic_per_tool_pair_not_fixed_to_tfsec_kics():
    # Checkov COM severidade válida (p.ex. execução com chave de API) passa a ser elegível; Terrascan também
    fs = pair_match("r1", "HIGH", "LOW", res="azurerm_x.r1", tools=("checkov", "kics")) + [
        mkf("terrascan", "r2", res="azurerm_x.r2", sev="MEDIUM", title="t r2"), tfsec("r2", res="azurerm_x.r2", sev="HIGH", title="t r2")]
    ms, _ = run(fs, tools={A.CHECKOV: OKF, A.TFSEC: OKF, A.KICS: OKF, A.TERRASCAN: OKF})
    assert val(ms["severity_divergence_by_tool_pair"], tool_a="checkov", tool_b="kics").value == 1.0
    assert val(ms["severity_divergence_by_tool_pair"], tool_a="terrascan", tool_b="tfsec").value == 1.0
    assert val(ms["severity_divergence_by_tool_pair"], tool_a="kics", tool_b="tfsec").status is MS.UNDEFINED  # sem grupo confirmado
    assert ms["severity_divergence_overall"].values[0].denominator == 2


def test_possible_matches_never_count_for_severity_divergence():
    c = ckv("C1", title="Ensure the latest version of TLS encryption is used", sev="LOW")
    t = tfsec("T1", title="Storage account uses an insecure TLS version", sev="CRITICAL")
    ms, res = run([c, t], tools={A.CHECKOV: OKF, A.TFSEC: OKF})
    assert val(ms["severity_divergence_by_tool_pair"], tool_a="checkov", tool_b="tfsec").status is MS.UNDEFINED
    assert val(ms["possible_matches_by_tool_pair"], tool_a="checkov", tool_b="tfsec").value == 1


# ---------- categorias ----------
def test_category_divergence_undefined_without_categories_in_both_sources():
    fs = pair_match("r1", "HIGH", "HIGH")
    fs[1] = kics("r1", res="azurerm_x.r1", sev="HIGH", cat="Encryption", title="t r1")
    ms, _ = run(fs, tools={A.TFSEC: OKF, A.KICS: OKF})
    v = ms["category_divergence_by_tool_pair"].values[0]
    assert v.status is MS.UNDEFINED and "tfsec" in v.reason and "categoria ausente" in v.reason
    dist = ms["category_distribution_by_tool"]
    assert val(dist, tool="tfsec").status is MS.UNDEFINED and "não informou categoria" in val(dist, tool="tfsec").reason
    assert val(dist, tool="kics", category="Encryption").value == 1 and val(ms["category_coverage_by_tool"], tool="tfsec").value == 0.0


def test_category_divergence_requires_explicit_equivalence_for_comparability():
    a = kics("r1", res="azurerm_x.r1", sev="HIGH", cat="Encryption", title="t r1")
    b = mkf("terrascan", "r1", res="azurerm_x.r1", sev="HIGH", cat="Data Protection", title="t r1")
    tools = {A.KICS: OKF, A.TERRASCAN: OKF}
    ms, _ = run([a, b], tools=tools)
    v = ms["category_divergence_by_tool_pair"].values[0]
    assert v.status is MS.UNDEFINED and "sem equivalência explícita" in v.reason  # strings diferentes NÃO são tratadas como divergência
    cfg = MetricsConfig(category_equivalences={"kics": {"Encryption": "crypto"}, "terrascan": {"Data Protection": "crypto"}})
    v = run([a, b], tools=tools, cfg=cfg)[0]["category_divergence_by_tool_pair"].values[0]
    assert (v.status, v.numerator, v.denominator, v.value) == (MS.COMPUTED, 0, 1, 0.0)  # mesma categoria canônica: 0 divergências REAIS
    cfg2 = MetricsConfig(category_equivalences={"kics": {"Encryption": "crypto"}, "terrascan": {"Data Protection": "access"}})
    v = run([a, b], tools=tools, cfg=cfg2)[0]["category_divergence_by_tool_pair"].values[0]
    assert (v.numerator, v.denominator, v.value) == (1, 1, 1.0)


# ---------- duplicatas, ambiguidade e faixa consolidada ----------
def test_duplicates_count_as_raw_findings_but_one_consolidated_unit():
    d1, d2 = tfsec("T1", title="same title here", desc="s"), tfsec("T1", title="same title here", desc="s")
    k = kics("K1", title="other words entirely", res="azurerm_x.zz")
    ms, res = run([d1, d2, k], tools={A.TFSEC: OKF, A.KICS: OKF})
    assert val(ms["raw_findings_by_tool"], tool="tfsec").value == 2 and ms["raw_findings_total"].values[0].value == 3
    assert val(ms["consolidated_findings"], scenario="possible_not_merged").value == 2  # 2 unidades (duplicatas colapsadas)
    assert val(ms["consolidation_reduction"], scenario="possible_not_merged", measure="absolute").value == 1
    assert val(ms["consolidation_reduction"], scenario="possible_not_merged", measure="ratio").value == pytest.approx(1 / 3)


def test_consolidated_range_and_pending_identity():
    c = ckv("C1", title="Ensure the latest version of TLS encryption is used", sev="LOW")
    t = tfsec("T1", title="Storage account uses an insecure TLS version", sev="HIGH")
    x = ckv("C2", title="zzz yyy", res="azurerm_x.other")
    ms, res = run([c, t, x], tools={A.CHECKOV: OKF, A.TFSEC: OKF})
    assert val(ms["consolidated_findings"], scenario="possible_not_merged").value == 3
    assert val(ms["consolidated_findings"], scenario="possible_merged").value == 2  # o par POSSIBLE seria 1 só problema
    assert val(ms["possible_duplicates"], unit="groups").value == 1 and val(ms["possible_duplicates"], unit="findings").value == 2
    assert ms["confirmed_unique_findings"].values[0].value == 1  # só x tem identidade decidida; o par é incerto


def test_ambiguity_is_reported_as_unresolved_links_and_not_confirmed():
    c1 = ckv("CKV_A", ["attr"], title="alpha one")
    c2 = ckv("CKV_B", ["attr"], title="beta two")
    k = kics("K1", "attr", start=12, title="gamma three")
    ms, res = run([c1, c2, k])
    assert ms["unresolved_links"].values[0].value == 2
    assert val(ms["exclusive_findings_by_tool"], tool="kics", **{"class": "possibly_shared"}).value == 1
    assert val(ms["shared_findings_by_tool_pair"], tool_a="checkov", tool_b="kics").value == 0  # zero REAL: calculado, nenhum grupo confirmado
    assert val(ms["correlated_percentage_by_tool"], tool="kics").value == 0.0


# ---------- partições, execução e separação ----------
def test_partition_identities_hold_on_synthetic_data():
    fs = pair_match("r1", "HIGH", "LOW") + [ckv("C9", title="zzz www", res="azurerm_x.q"), kics("K9", title="uuu vvv", res="azurerm_x.p"), tfsec("T9", title="ppp qqq", res="azurerm_x.s")]
    ms, _ = run(fs)
    for t in ("checkov", "tfsec", "kics"):
        classes = [v for v in ms["exclusive_findings_by_tool"].values if v.key["tool"] == t]
        sev = [v for v in ms["severity_distribution_by_tool"].values if v.key.get("tool") == t and "severity" in v.key]
        n = val(ms["raw_findings_by_tool"], tool=t).value
        assert sum(v.value for v in classes) == n and sum(v.value for v in sev) == n


def test_terraform_validate_diagnostics_never_enter_security_metrics():
    d = lambda sev, n: ConfigDiagnostic(diagnostic_id=f"tfvalidate-{n:012x}", severity=sev, summary="s", source_ref=SourceRef(pointer=f"/diagnostics/{n}"))  # noqa: E731
    tools = {A.TFSEC: OKF, A.KICS: OKF, A.TERRAFORM_VALIDATE: OKF}
    ms, _ = run([tfsec("T1", title="aa bb")], tools=tools, diagnostics=[d("error", 1), d("error", 2), d("warning", 3)])
    assert val(ms["config_diagnostics"], severity="error").value == 2 and val(ms["config_diagnostics"], severity="warning").value == 1
    assert ms["raw_findings_total"].values[0].value == 1 and "terraform_validate" not in ms["raw_findings_total"].tools_considered
    assert [v.key["tool"] for v in ms["raw_findings_by_tool"].values] == ["tfsec", "kics"]
    ms2, _ = run([], tools={A.TFSEC: OKF, A.TERRAFORM_VALIDATE: R.UNAVAILABLE})
    assert ms2["config_diagnostics"].values[0].status is MS.NOT_APPLICABLE
    ms3, _ = run([], tools={A.TFSEC: OKF})
    assert ms3["config_diagnostics"].values[0].status is MS.NOT_APPLICABLE and "não foi executado" in ms3["config_diagnostics"].values[0].reason


def test_durations_unavailable_is_not_applicable_not_zero():
    ms, _ = run([], tools={A.TFSEC: OKF, A.KICS: R.UNAVAILABLE})
    assert val(ms["durations"], tool="kics").status is MS.NOT_APPLICABLE and val(ms["durations"], tool="tfsec").value == 1.5
    assert val(ms["durations"], scope="sum_of_tools").value == 1.5 and val(ms["durations"], scope="wall_clock_run").value == 10.0
    ms, _ = run([], tools={A.KICS: R.UNAVAILABLE}, wall=None)
    assert val(ms["durations"], scope="sum_of_tools").status is MS.UNDEFINED and val(ms["durations"], scope="wall_clock_run").status is MS.UNDEFINED


def test_every_metric_has_a_complete_definition_and_vice_versa():
    ms, _ = run([tfsec("T1", title="aa bb"), kics("K1", title="cc dd")])
    assert set(ms) == set(DEFINITIONS)
    for mid, (name, d) in DEFINITIONS.items():
        assert name and all(getattr(d, f) for f in ("formula", "numerator", "denominator", "unit", "inclusion", "exclusion", "undefined_when", "limitations")), mid
        assert ms[mid].definition == d and ms[mid].name == name


# ---------- caracterização medida nos relatórios REAIS ----------
@pytest.fixture(scope="module")
def real_metrics():
    c, k = NormalizationContext(TARGET_ROOT), NormalizationContext(TARGET_ROOT, base_dir=KICS_BASE_DIR)
    fs = []
    for t, rel, ctx in ((Tool.CHECKOV, "checkov/azure_real.json", c), (Tool.TFSEC, "tfsec/azure_real.json", c), (Tool.KICS, "kics/azure_real.json", k)):
        fs += NORMALIZERS[t](load_fixture(rel), ctx).findings
    ms, res = run(fs, tools={A.CHECKOV: OKF, A.TFSEC: OKF, A.KICS: OKF, A.TERRASCAN: R.TIMEOUT, A.TERRAFORM_VALIDATE: R.UNAVAILABLE})
    return ms


def test_real_data_metrics(real_metrics):
    ms = real_metrics
    assert [val(ms["raw_findings_by_tool"], tool=t).value for t in ("checkov", "tfsec", "kics")] == [175, 86, 93]
    assert val(ms["raw_findings_by_tool"], tool="terrascan").status is MS.NOT_APPLICABLE and ms["raw_findings_total"].values[0].value == 354
    assert [val(ms["consolidated_findings"], scenario=s).value for s in ("possible_not_merged", "possible_merged")] == [319, 267]
    assert val(ms["shared_findings_by_tool_pair"], tool_a="checkov", tool_b="kics").value == 24
    assert val(ms["shared_findings_by_tool_pair"], tool_a="checkov", tool_b="tfsec").value == 11
    assert val(ms["shared_findings_by_tool_pair"], tool_a="kics", tool_b="tfsec").value == 6
    ag = val(ms["agreement_by_tool_pair"], tool_a="checkov", tool_b="kics")
    assert (ag.numerator, ag.denominator) == (24, 175 + 93 - 24) and ag.value == pytest.approx(24 / 244)


def test_real_data_severity_divergence_only_where_both_have_valid_severity(real_metrics):
    ms = real_metrics
    d = ms["severity_divergence_by_tool_pair"]
    assert val(d, tool_a="kics", tool_b="tfsec").status is MS.COMPUTED and (val(d, tool_a="kics", tool_b="tfsec").numerator, val(d, tool_a="kics", tool_b="tfsec").denominator) == (3, 6)
    for a, b in (("checkov", "kics"), ("checkov", "tfsec")):
        v = val(d, tool_a=a, tool_b=b)
        assert v.status is MS.UNDEFINED and "checkov" in v.reason and v.value is None
    assert (ms["severity_divergence_overall"].values[0].numerator, ms["severity_divergence_overall"].values[0].denominator) == (3, 6)
    assert val(ms["severity_validity_coverage_by_tool"], tool="checkov").value == 0.0
    assert val(ms["severity_validity_coverage_by_tool"], tool="kics").value == 1.0


def test_real_data_categories_and_percentages(real_metrics):
    ms = real_metrics
    assert all(v.status is MS.UNDEFINED for v in ms["category_divergence_by_tool_pair"].values)
    assert val(ms["category_coverage_by_tool"], tool="kics").value == 1.0 and val(ms["category_coverage_by_tool"], tool="checkov").value == 0.0
    c = val(ms["correlated_percentage_by_tool"], tool="kics")
    assert (c.numerator, c.denominator) == (24, 93)  # 18 grupos checkov+kics + 6 grupos de 3 ferramentas; 1 achado KICS por grupo
    overall = val(ms["correlated_percentage_by_tool"], scope="all")
    assert overall.denominator == 354 and overall.numerator == sum(val(ms["correlated_percentage_by_tool"], tool=t).numerator for t in ("checkov", "tfsec", "kics"))
    assert ms["config_diagnostics"].values[0].status is MS.NOT_APPLICABLE


# ---------- equivalências de categoria e divergência (Frente 3) ----------
def test_category_equivalences_normalization_and_pair_combinations():
    from tfsa.config import DEFAULT_CATEGORY_EQUIVALENCES

    cfg = MetricsConfig(category_equivalences=DEFAULT_CATEGORY_EQUIVALENCES)
    # 1. KICS vs Terrascan: 1 equivalente (Observability ~ Logging and Monitoring) e 1 divergente (Encryption vs Infrastructure Security)
    #    + 1 com categoria desconhecida (ignorada do denominador elegível)
    fs = [
        kics("r1", res="azurerm_x.r1", sev="HIGH", cat="  observability ", title="t r1"),
        mkf("terrascan", "r1", res="azurerm_x.r1", sev="HIGH", cat="LOGGING_AND_MONITORING", title="t r1"),
        kics("r2", res="azurerm_x.r2", sev="HIGH", cat="Encryption", title="t r2"),
        mkf("terrascan", "r2", res="azurerm_x.r2", sev="HIGH", cat="Infrastructure-Security", title="t r2"),
        kics("r3", res="azurerm_x.r3", sev="HIGH", cat="UnknownCatX", title="t r3"),
        mkf("terrascan", "r3", res="azurerm_x.r3", sev="HIGH", cat="Logging and Monitoring", title="t r3"),
        # Checkov (com bc_category preenchido) vs KICS e vs Terrascan
        ckv("r1", res="azurerm_x.r1", sev="HIGH", cat="logging", title="t r1"),
        # tfsec (sem categoria)
        tfsec("r1", res="azurerm_x.r1", sev="HIGH", cat=None, title="t r1"),
    ]
    ms, _ = run(fs, tools={A.CHECKOV: OKF, A.TFSEC: OKF, A.KICS: OKF, A.TERRASCAN: OKF}, cfg=cfg)
    cd = ms["category_divergence_by_tool_pair"]

    # KICS vs Terrascan: r1 concorda, r2 diverge, r3 tem categoria desconhecida -> 1 divergente em 2 elegíveis (0.5)
    kt = val(cd, tool_a="kics", tool_b="terrascan")
    assert (kt.status, kt.numerator, kt.denominator, kt.value) == (MS.COMPUTED, 1, 2, pytest.approx(0.5))

    # Checkov vs KICS e Checkov vs Terrascan (em r1 todos mapeiam para observability_and_logging -> 0 divergências em 1)
    ck = val(cd, tool_a="checkov", tool_b="kics")
    ct = val(cd, tool_a="checkov", tool_b="terrascan")
    assert (ck.status, ck.numerator, ck.denominator, ck.value) == (MS.COMPUTED, 0, 1, 0.0)
    assert (ct.status, ct.numerator, ct.denominator, ct.value) == (MS.COMPUTED, 0, 1, 0.0)

    # tfsec vs KICS: tfsec não informa categoria -> UNDEFINED por ausência de categoria
    tk = val(cd, tool_a="kics", tool_b="tfsec")
    assert tk.status is MS.UNDEFINED and "tfsec" in tk.reason


def test_real_four_tools_kics_vs_terrascan_category_divergence():
    from tfsa.config import DEFAULT_CATEGORY_EQUIVALENCES

    c, k = NormalizationContext(TARGET_ROOT), NormalizationContext(TARGET_ROOT, base_dir=KICS_BASE_DIR)
    fs = []
    for t, rel, ctx_ in (
        (Tool.CHECKOV, "checkov/azure_real.json", c),
        (Tool.TFSEC, "tfsec/azure_real.json", c),
        (Tool.KICS, "kics/azure_real.json", k),
        (Tool.TERRASCAN, "terrascan/azure_real.json", c),
    ):
        fs += NORMALIZERS[t](load_fixture(rel), ctx_).findings
    cfg = MetricsConfig(category_equivalences=DEFAULT_CATEGORY_EQUIVALENCES)
    ms, _ = run(fs, tools={A.CHECKOV: OKF, A.TFSEC: OKF, A.KICS: OKF, A.TERRASCAN: OKF}, cfg=cfg)
    cd = ms["category_divergence_by_tool_pair"]

    # Nos 3 grupos MATCHED que contêm KICS e Terrascan (AC_AZURE_0414, AC_AZURE_0409, AC_AZURE_0408):
    # - AC_AZURE_0414 (Logging and Monitoring) == 2b3c671f (Observability) -> observability_and_logging
    # - AC_AZURE_0409 (Logging and Monitoring) == 3790d386 (Observability) -> observability_and_logging
    # - AC_AZURE_0408 (Infrastructure Security -> network_and_infrastructure_security) != 0437633b (Encryption -> encryption_and_data_protection)
    kt = val(cd, tool_a="kics", tool_b="terrascan")
    assert (kt.status, kt.numerator, kt.denominator, kt.value) == (MS.COMPUTED, 1, 3, pytest.approx(1 / 3))
    # Ferramentas sem categoria no relatório real (Checkov sem API key e tfsec) permanecem UNDEFINED
    assert val(cd, tool_a="checkov", tool_b="terrascan").status is MS.UNDEFINED
    assert val(cd, tool_a="terrascan", tool_b="tfsec").status is MS.UNDEFINED
