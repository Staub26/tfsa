"""Parser da saída de ``terraform validate -json``.

Produz ``ConfigDiagnostic`` (NÃO ``Finding``): erros de sintaxe/configuração não são
vulnerabilidades. Formato conforme a documentação oficial do Terraform; validado com
execução real sobre TerraGoat ``terraform/azure`` e fixtures sintéticas.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import SourceRef
from tfsa.normalization.common import NormalizationContext, SkippedRecord, clean, resolve_path, to_line
from tfsa.normalization.loader import ReportParseError


@dataclass
class ValidateResult:
    valid: bool | None
    diagnostics: list[ConfigDiagnostic] = field(default_factory=list)
    skipped: list[SkippedRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_records: int = 0


def parse_validate(report: Any, ctx: NormalizationContext) -> ValidateResult:
    if not isinstance(report, dict) or "diagnostics" not in report and "valid" not in report:
        raise ReportParseError("unexpected_structure", "terraform validate: objeto com 'valid'/'diagnostics' esperado")
    valid = report.get("valid") if isinstance(report.get("valid"), bool) else None
    diags = report.get("diagnostics") or []
    if not isinstance(diags, list):
        raise ReportParseError("unexpected_structure", "terraform validate: 'diagnostics' deve ser lista")

    out = ValidateResult(valid=valid)
    for i, d in enumerate(diags):
        pointer = f"/diagnostics/{i}"
        out.source_records += 1
        if not isinstance(d, dict) or not clean(d.get("summary")):
            out.warnings.append(f"{pointer}: diagnóstico sem 'summary'; ignorado")
            out.skipped.append(SkippedRecord(pointer, "diagnóstico sem 'summary'"))
            continue
        rng = d.get("range") if isinstance(d.get("range"), dict) else {}
        path, original = resolve_path(rng.get("filename"), ctx, out.warnings, pointer, base_dir=ctx.target_root)
        start = to_line((rng.get("start") or {}).get("line"))
        end = to_line((rng.get("end") or {}).get("line"))
        if start is None or (end is not None and end < start):
            end = None
        summary = clean(d.get("summary")) or ""
        raw = "\x1f".join([summary, path or "", str(start or ""), pointer])
        out.diagnostics.append(
            ConfigDiagnostic(
                diagnostic_id=f"tfvalidate-{hashlib.sha256(raw.encode()).hexdigest()[:12]}",
                run_id=ctx.run_id,
                severity=clean(d.get("severity")) or "unknown",
                summary=summary,
                detail=clean(d.get("detail")),
                file_path=path,
                file_path_original=original,
                start_line=start,
                end_line=end,
                source_ref=SourceRef(report_file=ctx.report_file, pointer=pointer),
            )
        )
    return out
