"""Monta o ``ConsolidatedReport`` de UM alvo de uma execução (offline: não executa nenhuma ferramenta)."""
from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from tfsa import __version__
from tfsa.config import Settings
from tfsa.correlation import CRITERIA, correlate
from tfsa.integrity import AUTHENTICITY_NOTE, run_integrity
from tfsa.metrics.compute import MetricInputs, compute_metrics
from tfsa.model.report import ConsolidatedReport, Methodology, RunInfo
from tfsa.model.run import RunStatus
from tfsa.model.severity import SEVERITY_MAP
from tfsa.pipeline import LoadedRun, RunLoadError, load_run


class ReportError(Exception):
    pass


def _limitations(report_tools, metrics) -> list[str]:
    lim = [
        "Não há gabarito (ground truth): a correlação é heurística e determinística; precisão/revocação NÃO foram medidas.",
        "A confiança é uma ordinal heurística por critério, não uma probabilidade calibrada.",
        "Achados de uma mesma ferramenta são tratados como distintos (exceto duplicatas exatas); duas regras da mesma ferramenta podem descrever o mesmo problema.",
        "Texto semelhante isoladamente produz no máximo POSSIBLE_MATCH; a regra conservadora tende a gerar falsos negativos em MATCHED.",
        "Contagens de achados não equivalem a vulnerabilidades reais; ferramentas têm conjuntos de regras diferentes.",
        "Concordância entre ferramentas mede sobreposição, não correção.",
        "Não existe pontuação de segurança agregada: este relatório não afirma que a infraestrutura é segura ou insegura.",
    ]
    for r in report_tools:
        if r.status in (RunStatus.UNAVAILABLE, RunStatus.EXEC_ERROR, RunStatus.TIMEOUT, RunStatus.INVALID_REPORT):
            lim.append(f"{r.analyzer.value}: estado {r.status.value}; sem resultados nesta execução ({r.status_reason}).")
    for m in metrics:
        if m.id == "severity_validity_coverage_by_tool":
            for v in m.values:
                if v.status.value == "computed" and v.value == 0:
                    lim.append(f"{v.key['tool']} não informa severidade válida em nenhum achado: ele fica fora das métricas de divergência de severidade (nunca tratado como baixa).")
        if m.id == "category_divergence_by_tool_pair" and all(v.status.value != "computed" for v in m.values):
            lim.append("Divergência de categoria indefinida: faltam categorias nas duas fontes ou equivalência explícita entre vocabulários (metrics.category_equivalences).")
    return lim


def resolve_target(loaded: LoadedRun, label: str | None) -> str:
    if label is not None:
        try:
            loaded.target(label)
        except RunLoadError as exc:
            raise ReportError(str(exc)) from exc
        return label
    if len(loaded.targets) == 1:
        return next(iter(loaded.targets))
    raise ReportError(f"a execução tem {len(loaded.targets)} alvos; informe um: {sorted(loaded.targets)}")


def build_report(run_dir: str | Path, target_label: str | None = None, settings: Settings | None = None,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC), loaded: LoadedRun | None = None) -> ConsolidatedReport:
    settings = settings or Settings()
    try:
        loaded = loaded or load_run(run_dir, settings.max_report_bytes)
    except RunLoadError as exc:
        raise ReportError(str(exc)) from exc
    label = resolve_target(loaded, target_label)
    lt = loaded.target(label)
    findings = sorted((f for t in lt.tools for f in t.findings), key=lambda f: (f.tool.value, f.file_path or "", f.start_line or 0, f.rule_id, f.finding_id))
    diagnostics = sorted((d for t in lt.tools for d in t.diagnostics), key=lambda d: (d.file_path or "", d.start_line or 0, d.summary, d.diagnostic_id))
    res = correlate(findings, settings.correlation)
    m = loaded.manifest
    wall = (datetime.fromisoformat(m["finished_at"]) - datetime.fromisoformat(m["started_at"])).total_seconds()
    records = [t.record for t in lt.tools]
    metrics = compute_metrics(MetricInputs(records, findings, res.groups, res.links, diagnostics, res.stats, settings.metrics, wall))
    integrity = run_integrity(lt, findings, res.groups, res.links, diagnostics, metrics)
    return ConsolidatedReport(
        generated_at=clock(), framework_version=__version__,
        run=RunInfo(run_id=m["run_id"], framework_version_at_scan=m.get("framework_version"), started_at=m["started_at"], finished_at=m["finished_at"],
                    manifest_path="manifest.json", manifest_sha256=loaded.manifest_sha256, environment=m.get("environment", {}), analyzers_selected=m.get("analyzers_selected", [])),
        target=lt.target, tools=records, findings=findings, groups=res.groups, links=res.links, diagnostics=diagnostics, metrics=metrics, integrity=integrity,
        methodology=Methodology(
            correlation_config=settings.correlation.model_dump(),
            criteria=[{"name": c.name, "strength": c.strength, "tier": c.tier, "confidence": c.confidence, "description": c.description} for c in CRITERIA.values()],
            severity_mapping={t.value: {k: v.value for k, v in mp.items()} for t, mp in SEVERITY_MAP.items()},
            category_equivalences=settings.metrics.category_equivalences, correlation_stats=res.stats,
            limitations=_limitations(records, metrics), authenticity_note=AUTHENTICITY_NOTE))
