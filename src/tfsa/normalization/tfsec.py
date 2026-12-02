"""Normalizador do JSON do tfsec (verificado com tfsec v1.28.14).

Só ``status == 0`` foi observado nos relatórios reais (todos os 86 achados);
registros com outro status são ignorados e contabilizados em ``skipped``, pois a
semântica dos demais valores não foi verificada.
"""
from __future__ import annotations

from typing import Any

from tfsa.model.finding import Finding, SourceRef, make_finding_id
from tfsa.model.severity import Tool, normalize_severity
from tfsa.normalization.common import (
    NormalizationContext,
    NormalizationResult,
    SkippedRecord,
    clean,
    prune,
    resolve_path,
    to_line,
)
from tfsa.normalization.loader import ReportParseError
from tfsa.normalization.sarif import is_sarif_document, normalize as normalize_sarif


def normalize(report: Any, ctx: NormalizationContext) -> NormalizationResult:
    if is_sarif_document(report):
        return normalize_sarif(report, ctx, tool=Tool.TFSEC)
    if not isinstance(report, dict) or "results" not in report:
        raise ReportParseError("unexpected_structure", "tfsec: objeto com chave 'results' esperado")
    results = report["results"]
    if results is None:  # tfsec emite null quando não há achados
        results = []
    if not isinstance(results, list):
        raise ReportParseError("unexpected_structure", "tfsec: 'results' deve ser lista ou null")

    out = NormalizationResult(tool=Tool.TFSEC)
    for i, rec in enumerate(results):
        pointer = f"/results/{i}"
        out.source_records += 1
        r = _record(rec, pointer, ctx, out.warnings)
        (out.skipped if isinstance(r, SkippedRecord) else out.findings).append(r)
    return out


def _record(rec: Any, pointer: str, ctx: NormalizationContext, warnings: list[str]):
    if not isinstance(rec, dict):
        return SkippedRecord(pointer, "registro não é objeto")
    if rec.get("status", 0) != 0:
        return SkippedRecord(pointer, f"status={rec.get('status')!r} diferente de 0 (semântica não verificada)")
    rule_id = clean(rec.get("rule_id"))
    if rule_id is None:
        return SkippedRecord(pointer, "rule_id ausente")

    loc = rec.get("location") if isinstance(rec.get("location"), dict) else {}
    path, original = resolve_path(loc.get("filename"), ctx, warnings, pointer)
    start, end = to_line(loc.get("start_line")), to_line(loc.get("end_line"))
    if start is not None and end is not None and end < start:
        warnings.append(f"{pointer}: intervalo de linhas inválido; linhas descartadas")
        start = end = None
    if start is None:
        end = None

    sev = normalize_severity(Tool.TFSEC, rec.get("severity"))
    resource = clean(rec.get("resource"))
    links = [x for x in (rec.get("links") or []) if isinstance(x, str) and x.strip()]
    return Finding(
        finding_id=make_finding_id(Tool.TFSEC, rule_id, path, start, resource, pointer),
        run_id=ctx.run_id,
        executed_at=ctx.executed_at,
        tool=Tool.TFSEC,
        tool_version=ctx.tool_version,
        rule_id=rule_id,
        rule_aliases=[a for a in [clean(rec.get("long_id"))] if a],
        title=clean(rec.get("rule_description")),
        description=clean(rec.get("description")),
        severity_original=sev.original,
        severity=sev.severity,
        severity_note=sev.note,
        category=None,  # tfsec não informa categoria; 'rule_service' fica em evidence
        file_path=path,
        file_path_original=original,
        start_line=start,
        end_line=end,
        resource=resource,
        remediation=clean(rec.get("resolution")),
        references=links,
        evidence=prune(
            {
                "impact": clean(rec.get("impact")),
                "rule_provider": clean(rec.get("rule_provider")),
                "rule_service": clean(rec.get("rule_service")),
                "warning": rec.get("warning"),
            }
        ),
        source_ref=SourceRef(report_file=ctx.report_file, pointer=pointer),
    )
