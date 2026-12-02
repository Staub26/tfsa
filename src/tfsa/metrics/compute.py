"""Cálculo das métricas. Dados ausentes => UNDEFINED/NOT_APPLICABLE com motivo; nunca zero."""
from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
from itertools import combinations

from tfsa.config import MetricsConfig
from tfsa.correlation.relations import NO_EVIDENCE, POSSIBLY, SHARED, finding_relations
from tfsa.metrics.definitions import DEFINITIONS
from tfsa.model.consolidated import ConsolidatedFinding, CorrelationState, PairLink
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.report import Metric, MetricStatus, MetricValue
from tfsa.model.run import AnalyzerId, RunStatus, ToolRunRecord
from tfsa.model.severity import SEVERITY_RANK, Severity, Tool

C, U, N = MetricStatus.COMPUTED, MetricStatus.UNDEFINED, MetricStatus.NOT_APPLICABLE
SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.UNKNOWN]


@dataclass
class MetricInputs:
    tools: list[ToolRunRecord]
    findings: list[Finding]
    groups: list[ConsolidatedFinding]
    links: list[PairLink]
    diagnostics: list[ConfigDiagnostic]
    stats: dict
    metrics_cfg: MetricsConfig
    wall_clock_seconds: float | None = None


def _c(key, value, num=None, den=None) -> MetricValue:
    return MetricValue(key=key, value=value, numerator=num, denominator=den, status=C)


def _u(key, reason) -> MetricValue:
    return MetricValue(key=key, status=U, reason=reason)


def _na(key, reason) -> MetricValue:
    return MetricValue(key=key, status=N, reason=reason)


def _ratio(key, num, den, why_undefined="denominador = 0") -> MetricValue:
    return _c(key, num / den, num, den) if den else _u(key, why_undefined)


def compute_metrics(inp: MetricInputs) -> list[Metric]:
    sec_records = [r for r in inp.tools if r.analyzer.is_security_tool]
    ok = [r for r in sec_records if r.status.is_ok]
    ok_names = sorted(r.analyzer.value for r in ok)
    ok_tools = [Tool(n) for n in ok_names]
    findings = [f for f in inp.findings if f.tool.value in ok_names]
    by_tool: dict[Tool, list[Finding]] = {t: [f for f in findings if f.tool is t] for t in ok_tools}
    fby = {f.finding_id: f for f in inp.findings}
    groups = [g for g in inp.groups if all(t.value in ok_names for t in g.tools)]
    xmatched = [g for g in groups if g.state is CorrelationState.MATCHED and g.scope == "cross_tool"]
    possible = [g for g in groups if g.state is CorrelationState.POSSIBLE_MATCH]
    rel = finding_relations(inp.groups, inp.links)
    no_ok = "nenhuma ferramenta de segurança terminou com estado OK_*"
    one_ok = "menos de 2 ferramentas OK: não há com o que comparar"
    out: list[Metric] = []

    def add(mid: str, values: list[MetricValue], considered: list[str] | None = None) -> None:
        name, d = DEFINITIONS[mid]
        out.append(Metric(id=mid, name=name, definition=d, tools_considered=ok_names if considered is None else considered, values=values))

    def per_tool(fn) -> list[MetricValue]:
        vals = []
        for r in sec_records:
            k = {"tool": r.analyzer.value}
            vals.append(fn(Tool(r.analyzer.value), k) if r.status.is_ok else _na(k, f"estado {r.status.value}: ferramenta sem resultado válido"))
        return vals

    # ---- volume ----
    add("raw_findings_by_tool", per_tool(lambda t, k: _c(k, len(by_tool[t]))))
    add("raw_findings_total", [_c({}, len(findings)) if ok else _u({}, no_ok)])

    units_by_tool = {t: len(by_tool[t]) - sum(1 for g in inp.groups for m in g.intra_tool_duplicates if fby[m].tool is t) for t in ok_tools}
    n_units = sum(units_by_tool.values())
    upper = n_units - sum(len(g.member_ids) - len(g.intra_tool_duplicates) - 1 for g in xmatched)
    lower = upper - sum(len(g.member_ids) - len(g.intra_tool_duplicates) - 1 for g in possible)
    add("consolidated_findings", [_c({"scenario": "possible_not_merged"}, upper), _c({"scenario": "possible_merged"}, lower)] if ok else [_u({}, no_ok)])
    pending = {g.consolidated_id for g in groups if g.state is CorrelationState.DISTINCT and g.criterion == "unresolved_links"}
    intra_pending = {g.consolidated_id for g in groups if g.scope == "intra_tool_duplicate" and rel.get(g.member_ids[0]) == POSSIBLY}
    decided = [g for g in groups if (g.state is CorrelationState.MATCHED and g.consolidated_id not in intra_pending) or (g.state is CorrelationState.DISTINCT and g.consolidated_id not in pending)]
    add("confirmed_unique_findings", [_c({}, len(decided))] if ok else [_u({}, no_ok)])
    add("possible_duplicates", [_c({"unit": "groups"}, len(possible)), _c({"unit": "findings"}, sum(len(g.member_ids) for g in possible))] if ok else [_u({}, no_ok)])
    add("unresolved_links", [_c({}, sum(1 for l in inp.links if l.group_id is None and l.a_tool.value in ok_names and l.b_tool.value in ok_names))] if ok else [_u({}, no_ok)])

    # ---- severidade ----
    sev_vals: list[MetricValue] = []
    for r in sec_records:
        if not r.status.is_ok:
            sev_vals.append(_na({"tool": r.analyzer.value}, f"estado {r.status.value}"))
            continue
        t = Tool(r.analyzer.value)
        cnt = Counter(f.severity for f in by_tool[t])
        for s in SEV_ORDER:
            sev_vals.append(_c({"tool": t.value, "severity": s.value}, cnt.get(s, 0), cnt.get(s, 0), len(by_tool[t])))
    add("severity_distribution_by_tool", sev_vals)
    add("severity_validity_coverage_by_tool", per_tool(lambda t, k: _ratio(k, sum(f.severity is not Severity.UNKNOWN for f in by_tool[t]), len(by_tool[t]), "ferramenta sem achados (N_t = 0)")))

    # ---- categoria ----
    cat_vals: list[MetricValue] = []
    for r in sec_records:
        if not r.status.is_ok:
            cat_vals.append(_na({"tool": r.analyzer.value}, f"estado {r.status.value}"))
            continue
        t = Tool(r.analyzer.value)
        cats = Counter(f.category for f in by_tool[t] if f.category)
        if not cats:
            cat_vals.append(_u({"tool": t.value}, "a ferramenta não informou categoria em nenhum achado" if by_tool[t] else "ferramenta sem achados"))
        else:
            with_cat = sum(cats.values())
            cat_vals += [_c({"tool": t.value, "category": c}, n, n, with_cat) for c, n in sorted(cats.items())]
    add("category_distribution_by_tool", cat_vals)
    add("category_coverage_by_tool", per_tool(lambda t, k: _ratio(k, sum(1 for f in by_tool[t] if f.category), len(by_tool[t]), "ferramenta sem achados (N_t = 0)")))

    # ---- arquivos ----
    files_vals = [_c({"scope": "all"}, len({f.file_path for f in findings if f.file_path}))] if ok else [_u({}, no_ok)]
    files_vals += [_c({"tool": t.value}, len({f.file_path for f in by_tool[t] if f.file_path})) for t in ok_tools]
    add("affected_files", files_vals)
    add("findings_without_file", [_c({}, sum(1 for f in findings if not f.file_path))] if ok else [_u({}, no_ok)])

    # ---- execução ----
    all_rec = inp.tools
    if all_rec:
        okc = sum(r.status.is_ok for r in all_rec)
        unv = sum(r.status is RunStatus.UNAVAILABLE for r in all_rec)
        fail = sum(r.status in (RunStatus.EXEC_ERROR, RunStatus.TIMEOUT, RunStatus.INVALID_REPORT) for r in all_rec)
        total = len(all_rec)
        ex_vals = [_c({"state": "ok"}, okc, okc, total), _c({"state": "unavailable"}, unv, unv, total), _c({"state": "failed"}, fail, fail, total), _c({"state": "attempted"}, total)]
    else:
        ex_vals = [_u({}, "nenhum analisador registrado")]
    add("tool_execution", ex_vals, [r.analyzer.value for r in all_rec])
    dur = [(_na({"tool": r.analyzer.value}, "ferramenta não executada (UNAVAILABLE)") if r.status is RunStatus.UNAVAILABLE else _c({"tool": r.analyzer.value}, r.duration_seconds)) for r in all_rec]
    ran = [r for r in all_rec if r.status is not RunStatus.UNAVAILABLE]
    dur.append(_c({"scope": "sum_of_tools"}, round(sum(r.duration_seconds for r in ran), 3)) if ran else _u({"scope": "sum_of_tools"}, "nenhuma ferramenta executada"))
    dur.append(_c({"scope": "wall_clock_run"}, round(inp.wall_clock_seconds, 3)) if inp.wall_clock_seconds is not None else _u({"scope": "wall_clock_run"}, "início/fim da execução indisponíveis"))
    add("durations", dur, [r.analyzer.value for r in all_rec])

    # ---- comparativas ----
    pairs = list(combinations(ok_tools, 2))
    pk = lambda a, b: {"tool_a": a.value, "tool_b": b.value}  # noqa: E731
    has = lambda g, a, b: a in g.tools and b in g.tools  # noqa: E731
    if len(ok_tools) < 2:
        for mid in ("shared_findings_by_tool_pair", "agreement_by_tool_pair", "possible_matches_by_tool_pair", "exclusive_findings_by_tool", "correlated_percentage_by_tool", "possibly_correlated_percentage_by_tool"):
            add(mid, [_u({}, one_ok if ok else no_ok)])
    else:
        add("shared_findings_by_tool_pair", [_c(pk(a, b), sum(has(g, a, b) for g in xmatched)) for a, b in pairs])
        ag = []
        for a, b in pairs:
            m = sum(has(g, a, b) for g in xmatched)
            ag.append(_ratio(pk(a, b), m, units_by_tool[a] + units_by_tool[b] - m, "ambas as ferramentas sem achados (união vazia)"))
        add("agreement_by_tool_pair", ag)
        add("possible_matches_by_tool_pair", [_c(pk(a, b), sum(has(g, a, b) for g in possible)) for a, b in pairs])
        ex = []
        for t in ok_tools:
            cnt = Counter(rel[f.finding_id] for f in by_tool[t])
            for cls in (SHARED, POSSIBLY, NO_EVIDENCE):
                ex.append(_c({"tool": t.value, "class": cls}, cnt.get(cls, 0), cnt.get(cls, 0), len(by_tool[t])) if by_tool[t] else _u({"tool": t.value, "class": cls}, "ferramenta sem achados (N_t = 0)"))
        add("exclusive_findings_by_tool", ex)
        for mid, cls in (("correlated_percentage_by_tool", SHARED), ("possibly_correlated_percentage_by_tool", POSSIBLY)):
            vals = [_ratio({"tool": t.value}, sum(rel[f.finding_id] == cls for f in by_tool[t]), len(by_tool[t]), "ferramenta sem achados (N_t = 0)") for t in ok_tools]
            num = sum(sum(rel[f.finding_id] == cls for f in by_tool[t]) for t in ok_tools)
            vals.append(_ratio({"scope": "all"}, num, len(findings), "nenhum achado bruto"))
            add(mid, vals)

    # ---- divergência de severidade / categoria (elegibilidade dinâmica por par) ----
    def sev_of(g, t):
        return g.severity_by_tool.get(t)

    div_vals, dist_vals, excl_vals = [], [], []
    tot_div = tot_el = 0
    for a, b in pairs:
        gs = [g for g in xmatched if has(g, a, b)]
        key = pk(a, b)
        if not gs:
            reason = "nenhum grupo confirmado (MATCHED) contém as duas ferramentas"
            div_vals.append(_u(key, reason)); dist_vals.append(_u(key, reason)); excl_vals.append(_u(key, reason))
            continue
        elig = [g for g in gs if sev_of(g, a) not in (None, Severity.UNKNOWN) and sev_of(g, b) not in (None, Severity.UNKNOWN)]
        missing = Counter()
        for g in gs:
            for t in (a, b):
                if sev_of(g, t) in (None, Severity.UNKNOWN):
                    missing[t.value] += 1
        excl_vals.append(_c(key, len(gs) - len(elig), len(gs) - len(elig), len(gs)))
        if not elig:
            why = f"0 de {len(gs)} grupos confirmados são elegíveis: severidade ausente/UNKNOWN em " + ", ".join(f"{t} ({n} grupos)" for t, n in sorted(missing.items()))
            div_vals.append(_u(key, why)); dist_vals.append(_u(key, why))
            continue
        dv = sum(sev_of(g, a) is not sev_of(g, b) for g in elig)
        dist = sum(abs(SEVERITY_RANK[sev_of(g, a)] - SEVERITY_RANK[sev_of(g, b)]) for g in elig)
        div_vals.append(_c(key, dv / len(elig), dv, len(elig)))
        dist_vals.append(_c(key, dist / len(elig), dist, len(elig)))
        tot_div += dv; tot_el += len(elig)
    if len(ok_tools) < 2:
        div_vals = dist_vals = excl_vals = [_u({}, one_ok if ok else no_ok)]
    add("severity_divergence_by_tool_pair", div_vals)
    add("severity_distance_by_tool_pair", dist_vals)
    overall = [_c({}, tot_div / tot_el, tot_div, tot_el)] if tot_el else [_u({}, "nenhum par de ferramentas com severidade válida e comparável em grupos confirmados")]
    add("severity_divergence_overall", overall)
    add("severity_comparison_exclusions", excl_vals)

    cat_div = []
    for a, b in pairs:
        gs = [g for g in xmatched if has(g, a, b)]
        key = pk(a, b)
        if not gs:
            cat_div.append(_u(key, "nenhum grupo confirmado (MATCHED) contém as duas ferramentas")); continue
        def cat(g, t):
            f = next((fby[m] for m in g.member_ids if fby[m].tool is t), None)
            return f.category if f else None
        with_cat = [g for g in gs if cat(g, a) and cat(g, b)]
        if not with_cat:
            miss = [t.value for t in (a, b) if not any(cat(g, t) for g in gs)]
            cat_div.append(_u(key, "categoria ausente em " + " e ".join(miss) + " (nenhum grupo com categorias nas duas ferramentas)" if miss else "nenhum grupo com categorias nas duas ferramentas")); continue
        comp = [(g, inp.metrics_cfg.resolve_category(a.value, cat(g, a)), inp.metrics_cfg.resolve_category(b.value, cat(g, b))) for g in with_cat]
        comp = [(g, ca, cb) for g, ca, cb in comp if ca and cb]
        if not comp:
            cat_div.append(_u(key, f"{len(with_cat)} grupo(s) com categorias nas duas ferramentas, mas sem equivalência explícita configurada entre os vocabulários de {a.value} e {b.value}")); continue
        dv = sum(ca != cb for _, ca, cb in comp)
        cat_div.append(_c(key, dv / len(comp), dv, len(comp)))
    add("category_divergence_by_tool_pair", cat_div if len(ok_tools) >= 2 else [_u({}, one_ok if ok else no_ok)])

    # ---- bruto x consolidado ----
    raw_n = len(findings)
    red = []
    if ok:
        for sc, v in (("possible_not_merged", upper), ("possible_merged", lower)):
            red.append(_c({"scenario": sc, "measure": "absolute"}, raw_n - v))
            red.append(_ratio({"scenario": sc, "measure": "ratio"}, raw_n - v, raw_n, "nenhum achado bruto (N_raw = 0)"))
    else:
        red = [_u({}, no_ok)]
    add("consolidation_reduction", red)

    # ---- diagnósticos de configuração (separados) ----
    tv = next((r for r in inp.tools if r.analyzer is AnalyzerId.TERRAFORM_VALIDATE), None)
    if tv is None:
        cd = [_na({}, "Terraform Validate não foi executado nesta execução")]
    elif not tv.status.is_ok:
        cd = [_na({}, f"Terraform Validate com estado {tv.status.value}")]
    else:
        e = sum(d.severity == "error" for d in inp.diagnostics); w = sum(d.severity == "warning" for d in inp.diagnostics)
        cd = [_c({"severity": "error"}, e), _c({"severity": "warning"}, w)]
    add("config_diagnostics", cd, ["terraform_validate"] if tv else [])

    st = inp.stats
    pv = [_c({"outcome": "strong_candidate"}, st.get("strong_links", 0)), _c({"outcome": "weak_candidate"}, st.get("weak_links", 0))]
    pv += [_c({"outcome": "no_evidence", "reason": k}, v) for k, v in sorted(st.get("pairs_without_evidence_by_reason", {}).items())]
    pv.append(_c({"outcome": "total_evaluated"}, st.get("pairs_evaluated", 0)))
    add("correlation_pairs_evaluated", pv)
    return out
