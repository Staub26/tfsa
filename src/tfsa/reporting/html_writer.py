"""Relatório HTML autocontido (sem recursos externos). Todo valor vem do ``ConsolidatedReport``; nada é recalculado
a não ser formatação. Os atributos ``data-*`` permitem verificar a consistência HTML x JSON (testes)."""
from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, PackageLoader

from tfsa.correlation.relations import NO_EVIDENCE, finding_relations
from tfsa.model.consolidated import CorrelationState
from tfsa.model.report import ConsolidatedReport, MetricStatus, MetricValue
from tfsa.model.severity import SEVERITY_RANK, Severity

SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
STATUS_PT = {"computed": "calculada", "undefined": "indefinida", "not_applicable": "não aplicável"}


def fmt_value(mv: MetricValue, unit: str) -> str:
    if mv.status is not MetricStatus.COMPUTED:
        return f"{STATUS_PT[mv.status.value]} — {mv.reason}"
    v = mv.value
    if "razão" in unit:
        return f"{v:.3f} ({v * 100:.1f}%)" + (f" = {mv.numerator}/{mv.denominator}" if mv.denominator is not None else "")
    if isinstance(v, float):
        return f"{v:.3f}"
    return str(v) + (f" de {mv.denominator}" if mv.denominator is not None else "")


def _lines(f) -> str:
    if f.start_line is None:
        return "linhas indisponíveis"
    return f"{f.start_line}" if f.end_line in (None, f.start_line) else f"{f.start_line}-{f.end_line}"


def _evidence(f) -> str:
    text = json.dumps(f.evidence, ensure_ascii=False, indent=1, default=str)
    return text if len(text) <= 2000 else text[:2000] + "\n… (truncado no HTML; íntegra em consolidated.json)"


def build_context(r: ConsolidatedReport) -> dict:
    fby = {f.finding_id: f for f in r.findings}
    rel = finding_relations(r.groups, r.links)
    metrics = {m.id: m for m in r.metrics}
    groups = []
    for g in r.groups:
        members = []
        for mid in g.member_ids:
            f = fby[mid]
            members.append({"f": f, "lines": _lines(f), "evidence": _evidence(f), "dup": mid in g.intra_tool_duplicates})
        sevs = sorted({m["f"].severity.value for m in members}, key=SEV_ORDER.index)
        first = members[0]["f"]
        groups.append({
            "g": g, "members": members, "tools": ",".join(t.value for t in g.tools), "sevs": ",".join(sevs),
            "file": first.file_path or "", "resource": next((m["f"].resource for m in members if m["f"].resource), None),
            "search": " ".join(f"{m['f'].rule_id} {m['f'].title or ''} {m['f'].file_path or ''} {m['f'].resource or ''}" for m in members).lower(),
        })
    exclusive = {}
    for f in r.findings:
        if rel[f.finding_id] == NO_EVIDENCE:
            exclusive.setdefault(f.tool.value, []).append(f)
    div_rows = []
    for g in r.groups:
        if g.state is CorrelationState.MATCHED and g.scope == "cross_tool":
            tools = sorted(g.severity_by_tool, key=lambda t: t.value)
            for i, a in enumerate(tools):
                for b in tools[i + 1:]:
                    sa, sb = g.severity_by_tool[a], g.severity_by_tool[b]
                    if Severity.UNKNOWN not in (sa, sb) and sa is not sb:
                        fa = next(fby[m] for m in g.member_ids if fby[m].tool is a)
                        div_rows.append({"g": g, "a": a.value, "b": b.value, "sa": sa.value, "sb": sb.value, "dist": abs(SEVERITY_RANK[sa] - SEVERITY_RANK[sb]), "file": fa.file_path, "title": fa.title})
    possible = [x for x in groups if x["g"].state is CorrelationState.POSSIBLE_MATCH]
    unresolved = [l for l in r.links if l.group_id is None]
    summary = []
    for mid, label in (("raw_findings_total", "Achados brutos (ferramentas OK)"), ("confirmed_unique_findings", "Achados únicos confirmados")):
        mv = metrics[mid].values[0]
        summary.append({"id": mid, "label": label, "mv": mv, "text": fmt_value(mv, metrics[mid].definition.unit)})
    return {
        "r": r, "metrics": r.metrics, "groups": groups, "exclusive": exclusive, "div_rows": div_rows, "possible": possible, "unresolved": unresolved,
        "summary": summary, "fmt": fmt_value, "sev_order": SEV_ORDER, "STATUS_PT": STATUS_PT, "rel_counts": {k: sum(1 for v in rel.values() if v == k) for k in set(rel.values())},
        "failed_checks": [c for c in r.integrity.checks if c.status == "failed"], "bad_tools": [t for t in r.tools if not t.status.is_ok],
        "sev_dist": [v for v in metrics["severity_distribution_by_tool"].values], "div_overall": metrics["severity_divergence_overall"].values[0],
        "div_pair": metrics["severity_divergence_by_tool_pair"],
    }


def write_html(report: ConsolidatedReport, path: Path) -> Path:
    env = Environment(loader=PackageLoader("tfsa.reporting", "templates"), autoescape=True, trim_blocks=True, lstrip_blocks=True)
    env.filters["tojson_attr"] = lambda v: json.dumps(v, ensure_ascii=False, sort_keys=True)
    path.write_text(env.get_template("report.html.j2").render(**build_context(report)), encoding="utf-8")
    return path
