"""CSV exploratório: um registro por achado bruto, com o grupo/estado de correlação."""
from __future__ import annotations

import csv
from pathlib import Path

from tfsa.correlation.relations import finding_relations
from tfsa.model.report import ConsolidatedReport

COLUMNS = ["finding_id", "tool", "tool_version", "rule_id", "title", "severity_original", "severity", "category", "file_path", "start_line", "end_line",
           "resource", "cwe", "group_id", "group_state", "group_tools", "group_criterion", "group_confidence", "relation", "source_report", "source_pointer"]


def _safe(v) -> str:
    """Mitiga injeção de fórmulas em planilhas: valores vindos das ferramentas nunca iniciam com = + - @."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def write_csv(report: ConsolidatedReport, path: Path) -> Path:
    gof = {m: g for g in report.groups for m in g.member_ids}
    rel = finding_relations(report.groups, report.links)
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(COLUMNS)
        for f in report.findings:
            g = gof[f.finding_id]
            w.writerow([_safe(x) for x in [
                f.finding_id, f.tool.value, f.tool_version, f.rule_id, f.title, f.severity_original, f.severity.value, f.category, f.file_path, f.start_line, f.end_line,
                f.resource, ";".join(f.cwe), g.consolidated_id, g.state.value, "+".join(t.value for t in g.tools), g.criterion, g.confidence, rel[f.finding_id],
                f.source_ref.report_file, f.source_ref.pointer]])
    return path
