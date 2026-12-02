"""Normalizador do JSON do Terrascan (integração legada; projeto arquivado).

Validado com fixture sintética e com a execução real do Terrascan v1.19.9 sobre
TerraGoat ``terraform/azure`` (14 violações em ``results.violations[]``).
``file`` é relativo ao diretório analisado (``ctx.target_root``).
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
        return normalize_sarif(report, ctx, tool=Tool.TERRASCAN)
    if not isinstance(report, dict) or not isinstance(report.get("results"), dict):
        raise ReportParseError("unexpected_structure", "Terrascan: objeto com 'results' esperado")
    violations = report["results"].get("violations") or []
    if not isinstance(violations, list):
        raise ReportParseError("unexpected_structure", "Terrascan: 'violations' deve ser lista ou null")

    out = NormalizationResult(tool=Tool.TERRASCAN)
    for i, rec in enumerate(violations):
        pointer = f"/results/violations/{i}"
        out.source_records += 1
        r = _record(rec, pointer, ctx, out.warnings)
        (out.skipped if isinstance(r, SkippedRecord) else out.findings).append(r)
    return out


def _record(rec: Any, pointer: str, ctx: NormalizationContext, warnings: list[str]):
    if not isinstance(rec, dict):
        return SkippedRecord(pointer, "registro não é objeto")
    rule_id = clean(rec.get("rule_id"))
    if rule_id is None:
        return SkippedRecord(pointer, "rule_id ausente")

    # Caminhos relativos do Terrascan partem do diretório analisado.
    path, original = resolve_path(rec.get("file"), ctx, warnings, pointer, base_dir=ctx.target_root)
    start = to_line(rec.get("line"))
    sev = normalize_severity(Tool.TERRASCAN, rec.get("severity"))
    rtype, rname = clean(rec.get("resource_type")), clean(rec.get("resource_name"))
    resource = f"{rtype}.{rname}" if rtype and rname else None
    return Finding(
        finding_id=make_finding_id(Tool.TERRASCAN, rule_id, path, start, resource, pointer),
        run_id=ctx.run_id,
        executed_at=ctx.executed_at,
        tool=Tool.TERRASCAN,
        tool_version=ctx.tool_version,
        rule_id=rule_id,
        title=clean(rec.get("rule_name")),
        description=clean(rec.get("description")),
        severity_original=sev.original,
        severity=sev.severity,
        severity_note=sev.note,
        category=clean(rec.get("category")),
        file_path=path,
        file_path_original=original,
        start_line=start,
        resource=resource,
        evidence=prune(
            {
                "resource_type": rtype,
                "resource_name": rname,
                "module_name": clean(rec.get("module_name")),
                "plan_root": clean(rec.get("plan_root")),
            }
        ),
        source_ref=SourceRef(report_file=ctx.report_file, pointer=pointer),
    )
