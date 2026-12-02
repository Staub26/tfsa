"""Normalizador do JSON do KICS (verificado com KICS 2.1.20).

Estrutura: ``queries[].files[]``; cada item de ``files`` é um achado. O KICS informa
uma única linha (``line``), portanto ``end_line`` fica nulo. ``resource`` é o endereço ``tipo.rótulo`` derivado do ``search_key``. ``file_name`` é relativo ao
diretório onde o KICS foi executado (``ctx.base_dir``). ``remediation`` é opcional.
"""
from __future__ import annotations

import re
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
    to_cwe,
    to_line,
)
from tfsa.normalization.loader import ReportParseError


_SK_BRACKET = re.compile(r"^([A-Za-z0-9_]+)\[([^\]]+)\](.*)$")
_SK_RESOURCE = re.compile(r"^resource\.([A-Za-z0-9_]+)\.([^.\s\[\]]+)(.*)$")


def parse_search_key(search_key: Any) -> tuple[str | None, str | None, list[str]]:
    """Extrai (tipo, rótulo, segmentos_do_atributo) do ``search_key`` do KICS.

    Formatos observados nos relatórios reais: ``tipo[rótulo].attr``, o mesmo entre aspas simples e
    ``resource.tipo.rótulo``. O ``resource_name`` do KICS NÃO é o rótulo: é o valor do atributo ``name``
    (com interpolação), por isso o endereço Terraform é derivado daqui.
    """
    sk = clean(search_key)
    if sk is None:
        return None, None, []
    sk = sk.strip("'\"")
    m = _SK_BRACKET.match(sk) or _SK_RESOURCE.match(sk)
    if not m:
        return None, None, []
    rest = m.group(3)
    segments = [re.sub(r"\[[^\]]*\]", "", seg) for seg in rest.split(".")]
    return m.group(1), m.group(2), [s for s in segments if s]


def derive_address(search_key: Any, resource_type: str | None) -> str | None:
    """``tipo.rótulo`` quando o ``search_key`` permite e o tipo é coerente com ``resource_type``; senão None."""
    rtype, label, _ = parse_search_key(search_key)
    if rtype is None or label is None:
        return None
    if resource_type and rtype != resource_type:
        return None
    return f"{rtype}.{label}"


def normalize(report: Any, ctx: NormalizationContext) -> NormalizationResult:
    from tfsa.normalization.sarif import is_sarif_document, normalize as normalize_sarif

    if is_sarif_document(report):
        return normalize_sarif(report, ctx, tool=Tool.KICS)
    if not isinstance(report, dict) or "queries" not in report:
        raise ReportParseError("unexpected_structure", "KICS: objeto com chave 'queries' esperado")
    queries = report["queries"] or []
    if not isinstance(queries, list):
        raise ReportParseError("unexpected_structure", "KICS: 'queries' deve ser lista ou null")

    out = NormalizationResult(tool=Tool.KICS)
    for qi, q in enumerate(queries):
        files = q.get("files") if isinstance(q, dict) else None
        if not isinstance(files, list) or not files:
            out.warnings.append(f"/queries/{qi}: query sem 'files'")
            continue
        for fi, rec in enumerate(files):
            pointer = f"/queries/{qi}/files/{fi}"
            out.source_records += 1
            r = _record(q, rec, pointer, ctx, out.warnings)
            (out.skipped if isinstance(r, SkippedRecord) else out.findings).append(r)
    return out


def _record(q: dict, rec: Any, pointer: str, ctx: NormalizationContext, warnings: list[str]):
    if not isinstance(rec, dict):
        return SkippedRecord(pointer, "registro não é objeto")
    rule_id = clean(q.get("query_id"))
    if rule_id is None:
        return SkippedRecord(pointer, "query_id ausente")

    path, original = resolve_path(rec.get("file_name"), ctx, warnings, pointer)
    start = to_line(rec.get("line"))

    sev = normalize_severity(Tool.KICS, q.get("severity"))
    rtype, rname = clean(rec.get("resource_type")), clean(rec.get("resource_name"))
    # Endereço Terraform (tipo.rótulo) derivado do search_key; resource_name (valor do atributo 'name') fica em evidence.
    resource = derive_address(rec.get("search_key"), rtype)
    url = clean(q.get("query_url"))
    return Finding(
        finding_id=make_finding_id(Tool.KICS, rule_id, path, start, resource, pointer),
        run_id=ctx.run_id,
        executed_at=ctx.executed_at,
        tool=Tool.KICS,
        tool_version=ctx.tool_version,
        rule_id=rule_id,
        title=clean(q.get("query_name")),
        description=clean(q.get("description")),
        severity_original=sev.original,
        severity=sev.severity,
        severity_note=sev.note,
        category=clean(q.get("category")),
        file_path=path,
        file_path_original=original,
        start_line=start,
        end_line=None,
        resource=resource,
        cwe=to_cwe(q.get("cwe")),
        remediation=clean(rec.get("remediation")),
        references=[url] if url else [],
        evidence=prune(
            {
                "issue_type": clean(rec.get("issue_type")),
                "search_key": clean(rec.get("search_key")),
                "search_line": rec.get("search_line"),
                "search_value": clean(rec.get("search_value")),
                "actual_value": rec.get("actual_value"),
                "expected_value": rec.get("expected_value"),
                "remediation_type": clean(rec.get("remediation_type")),
                "resource_type": rtype,
                "resource_name": rname,
                "platform": clean(q.get("platform")),
                "cloud_provider": clean(q.get("cloud_provider")),
            }
        ),
        tool_fingerprint=clean(rec.get("similarity_id")),
        source_ref=SourceRef(report_file=ctx.report_file, pointer=pointer),
    )
