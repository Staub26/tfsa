"""Normalizador do JSON do Checkov (verificado com Checkov 3.3.29).

A saída é um objeto (um framework) ou uma lista de objetos (um por ``check_type``,
ex.: ``terraform`` e ``secrets``). Só ``results.failed_checks`` gera achados.
Sem chave de API, ``severity``, ``description``, ``guideline`` e ``bc_category``
vêm nulos: permanecem nulos no modelo.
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
        return normalize_sarif(report, ctx, tool=Tool.CHECKOV)
    if isinstance(report, dict):
        blocks = [(None, report)]
    elif isinstance(report, list) and all(isinstance(b, dict) for b in report):
        blocks = [(i, b) for i, b in enumerate(report)]
    else:
        raise ReportParseError("unexpected_structure", "Checkov: esperado objeto ou lista de objetos")

    out = NormalizationResult(tool=Tool.CHECKOV)
    for idx, block in blocks:
        prefix = "" if idx is None else f"/{idx}"
        check_type = clean(block.get("check_type"))
        results = block.get("results")
        if not isinstance(results, dict):
            out.warnings.append(f"{prefix or '/'}: bloco sem 'results'")
            continue
        raw_failed = results.get("failed_checks")
        if raw_failed is not None and not isinstance(raw_failed, list):
            raise ReportParseError("unexpected_structure", "Checkov: 'failed_checks' deve ser lista ou null")
        failed = raw_failed or []
        for j, rec in enumerate(failed):
            pointer = f"{prefix}/results/failed_checks/{j}"
            out.source_records += 1
            f = _record(rec, pointer, check_type, ctx, out.warnings)
            if isinstance(f, SkippedRecord):
                out.skipped.append(f)
            else:
                out.findings.append(f)
    return out


def _record(rec: Any, pointer: str, check_type: str | None, ctx: NormalizationContext, warnings: list[str]):
    if not isinstance(rec, dict):
        return SkippedRecord(pointer, "registro não é objeto")
    rule_id = clean(rec.get("check_id"))
    if rule_id is None:
        return SkippedRecord(pointer, "check_id ausente")

    # file_abs_path é o campo mais confiável; file_path é relativo à raiz analisada ('/aks.tf').
    path, original = resolve_path(rec.get("file_abs_path") or rec.get("file_path"), ctx, warnings, pointer)
    if original is None:
        original = clean(rec.get("file_path"))

    rng = rec.get("file_line_range")
    start = end = None
    if isinstance(rng, list) and len(rng) == 2:
        start, end = to_line(rng[0]), to_line(rng[1])
        if start is None or end is None or end < start:
            warnings.append(f"{pointer}: file_line_range inválido {rng!r}; linhas descartadas")
            start = end = None
    elif rng is not None:
        warnings.append(f"{pointer}: file_line_range inesperado {rng!r}")

    sev = normalize_severity(Tool.CHECKOV, rec.get("severity"))
    raw_resource = clean(rec.get("resource"))
    # No framework 'secrets' o campo 'resource' é um hash, não um recurso Terraform.
    is_secret = check_type == "secrets"
    resource = None if is_secret else raw_resource

    guideline = clean(rec.get("guideline"))
    evidence = prune(
        {
            "check_type": check_type,
            "check_class": clean(rec.get("check_class")),
            "check_result": rec.get("check_result"),
            "code_block": rec.get("code_block"),
            "details": rec.get("details"),
            "secret_hash": raw_resource if is_secret else None,
        }
    )
    return Finding(
        finding_id=make_finding_id(Tool.CHECKOV, rule_id, path, start, resource, pointer),
        run_id=ctx.run_id,
        executed_at=ctx.executed_at,
        tool=Tool.CHECKOV,
        tool_version=ctx.tool_version,
        rule_id=rule_id,
        rule_aliases=[a for a in [clean(rec.get("bc_check_id"))] if a],
        title=clean(rec.get("check_name")),
        description=clean(rec.get("description")) or clean(rec.get("short_description")),
        severity_original=sev.original,
        severity=sev.severity,
        severity_note=sev.note,
        category=clean(rec.get("bc_category")),
        file_path=path,
        file_path_original=original,
        start_line=start,
        end_line=end,
        resource=resource,
        references=[guideline] if guideline else [],
        evidence=evidence,
        source_ref=SourceRef(report_file=ctx.report_file, pointer=pointer),
    )
