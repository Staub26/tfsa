"""Geração dos artefatos (JSON, HTML, CSV) e resumo textual para a CLI."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from tfsa.config import Settings
from tfsa.model.report import ConsolidatedReport, MetricStatus
from tfsa.orchestration.orchestrator import target_slug
from tfsa.pipeline import RunLoadError, load_run
from tfsa.reporting.builder import ReportError, build_report
from tfsa.reporting.csv_writer import write_csv
from tfsa.reporting.html_writer import write_html
from tfsa.reporting.json_writer import write_json

FORMATS = ("json", "html", "csv")


@dataclass
class Generated:
    label: str
    report: ConsolidatedReport
    files: list[Path] = field(default_factory=list)


def generate_reports(run_dir: Path, settings: Settings, *, target: str | None = None, formats=FORMATS, out: Path | None = None) -> list[Generated]:
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        raise ReportError(f"formato(s) desconhecido(s): {bad}; válidos: {list(FORMATS)}")
    try:
        loaded = load_run(run_dir, settings.max_report_bytes)
    except RunLoadError as exc:
        raise ReportError(str(exc)) from exc
    labels = [target] if target else sorted(loaded.targets)
    results = []
    for label in labels:
        rep = build_report(run_dir, label, settings, loaded=loaded, clock=lambda: datetime.now(UTC))
        d = (out or run_dir / "report") / target_slug(label)
        d.mkdir(parents=True, exist_ok=True)
        files = []
        if "json" in formats:
            files.append(write_json(rep, d / "consolidated.json"))
        if "html" in formats:
            files.append(write_html(rep, d / "report.html"))
        if "csv" in formats:
            files.append(write_csv(rep, d / "findings.csv"))
        results.append(Generated(label, rep, files))
    return results


def _mv(rep: ConsolidatedReport, mid: str):
    return next(m for m in rep.metrics if m.id == mid).values


def summarize(g: Generated) -> list[str]:
    r = g.report
    L = [f"== alvo {g.label} (execução {r.run.run_id}) =="]
    L.append("Ferramentas:")
    for t in r.tools:
        L.append(f"  {t.analyzer.value:<19}{t.status.value:<18}versão {t.version or '-':<9}achados={t.n_findings if t.n_findings is not None else '-'} diag={t.n_diagnostics if t.n_diagnostics is not None else '-'}  {t.duration_seconds}s" + (f"  [{t.status_reason}]" if t.status_reason else ""))
    raw = {v.key["tool"]: v for v in _mv(r, "raw_findings_by_tool")}
    L.append("Achados brutos: " + ", ".join(f"{k}={v.value if v.status is MetricStatus.COMPUTED else 'n/a'}" for k, v in raw.items()))
    for v in _mv(r, "consolidated_findings"):
        L.append(f"Consolidados [{v.key.get('scenario', '-')}]: {v.value if v.status is MetricStatus.COMPUTED else 'indefinido: ' + str(v.reason)}")
    st = {s: sum(1 for x in r.groups if x.state.value == s) for s in ("MATCHED", "POSSIBLE_MATCH", "DISTINCT")}
    L.append(f"Grupos: confirmados={st['MATCHED']} possíveis={st['POSSIBLE_MATCH']} distintos={st['DISTINCT']}  vínculos não resolvidos={sum(1 for l in r.links if l.group_id is None)}")
    sev = {}
    for v in _mv(r, "severity_distribution_by_tool"):
        if v.status is MetricStatus.COMPUTED:
            sev.setdefault(v.key["tool"], {})[v.key["severity"]] = v.value
    for t, d in sev.items():
        L.append(f"Severidade {t}: " + " ".join(f"{k}={n}" for k, n in d.items() if n))
    ov = _mv(r, "severity_divergence_overall")[0]
    L.append("Divergência de severidade: " + (f"{ov.numerator}/{ov.denominator}" if ov.status is MetricStatus.COMPUTED else f"indefinida ({ov.reason})"))
    L.append(f"Integridade: {r.integrity.overall}")
    for c in r.integrity.checks:
        if c.status in ("failed", "not_checked"):
            L.append(f"  [{c.status}] {c.id}: {c.notes or ''} {c.failures[0] if c.failures else ''}".rstrip())
    for t in r.tools:
        for i in t.issues:
            L.append(f"  aviso de qualidade ({t.analyzer.value}): {i}")
    L.append("Arquivos gerados: " + ", ".join(str(f) for f in g.files))
    return L
