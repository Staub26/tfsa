"""Normalizador modular de relatórios SARIF 2.1.0 para o modelo canônico ``Finding``.

Referência: OASIS SARIF v2.1.0 (https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).
Suporta Checkov, tfsec, KICS e Terrascan (múltiplos ``runs``, resolução de regras por ``ruleId`` e ``ruleIndex``
em ``tool.driver.rules``, metadados em ``properties`` e ``fingerprints``/``partialFingerprints``).

Política de severidade SARIF:
* Os níveis SARIF (``error``, ``warning``, ``note``, ``none``) NÃO são confundidos automaticamente com a
  severidade de segurança do achado.
* Quando há metadado explícito de severidade de segurança (``properties.severity``, ``properties.ProblemSeverity``,
  ``properties.security-severity`` numérico CVSS, ou tag de severidade em ``properties.tags``), ele é utilizado e
  documentado em ``severity_note``.
* Quando há apenas o nível SARIF (ou nada), ``severity`` recebe ``UNKNOWN`` e o nível original é preservado em
  ``severity_original`` e em ``evidence.sarif_level``.
"""
from __future__ import annotations

import re
from typing import Any

from tfsa.model.finding import Finding, SourceRef, make_finding_id
from tfsa.model.severity import SEVERITY_MAP, Severity, SeverityResult, Tool, normalize_severity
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
from tfsa.normalization.kics import derive_address
from tfsa.normalization.loader import ReportParseError

SARIF_LEVELS = frozenset({"error", "warning", "note", "none"})
_DRIVER_TO_TOOL: dict[str, Tool] = {
    "checkov": Tool.CHECKOV,
    "bridgecrew": Tool.CHECKOV,
    "tfsec": Tool.TFSEC,
    "kics": Tool.KICS,
    "terrascan": Tool.TERRASCAN,
}


def is_sarif_document(doc: Any) -> bool:
    """Identifica se um dicionário carregado é um documento SARIF (presença de ``runs`` e ``version``/``$schema``)."""
    if not isinstance(doc, dict) or "runs" not in doc:
        return False
    schema = str(doc.get("$schema") or "").lower()
    return "version" in doc or "sarif" in schema


def infer_tool_from_sarif(doc: dict[str, Any]) -> Tool | None:
    runs = doc.get("runs")
    if not isinstance(runs, list):
        return None
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None
        name = clean(driver.get("name")) if isinstance(driver, dict) else None
        if name:
            low = name.lower()
            for key, t in _DRIVER_TO_TOOL.items():
                if key in low:
                    return t
    return None


def _idx(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None


def resolve_rule(result: dict[str, Any], rules: list[Any], rules_by_id: dict[str, tuple[int, dict[str, Any]]]) -> tuple[str | None, int | None, dict[str, Any]]:
    """Resolve ``(rule_id, rule_index, rule_descriptor)`` por ``ruleIndex``, ``result.rule`` e ``ruleId``."""
    rule_ref = result.get("rule") if isinstance(result.get("rule"), dict) else {}
    r_idx = _idx(result.get("ruleIndex"))
    if r_idx is None:
        r_idx = _idx(rule_ref.get("index"))
    r_id = clean(result.get("ruleId")) or clean(rule_ref.get("id"))

    rule_obj: dict[str, Any] = {}
    if r_idx is not None and r_idx < len(rules) and isinstance(rules[r_idx], dict):
        rule_obj = rules[r_idx]
        if r_id is None:
            r_id = clean(rule_obj.get("id"))
    elif r_id is not None and r_id in rules_by_id:
        r_idx, rule_obj = rules_by_id[r_id]
    return r_id, r_idx, rule_obj


def _cvss_to_severity(score: float) -> Severity:
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def resolve_sarif_severity(tool: Tool, result: dict[str, Any], rule_obj: dict[str, Any]) -> tuple[SeverityResult, str | None]:
    """Determina ``(SeverityResult, sarif_level)``.

    1. Metadados explícitos de segurança em ``result.properties`` ou ``rule.properties`` (``severity``,
       ``ProblemSeverity``, ``security_severity``, ``security-severity`` numérico ou tag de severidade).
    2. Caso ausentes, preserva o nível SARIF (``error``/``warning``/``note``/``none``) em ``severity_original`` e
       retorna ``Severity.UNKNOWN`` com nota explicativa.
    """
    res_props = result.get("properties") if isinstance(result.get("properties"), dict) else {}
    rule_props = rule_obj.get("properties") if isinstance(rule_obj.get("properties"), dict) else {}
    def_cfg = rule_obj.get("defaultConfiguration") if isinstance(rule_obj.get("defaultConfiguration"), dict) else {}

    raw_level = clean(result.get("level")) or clean(def_cfg.get("level"))
    sarif_level = raw_level.lower() if raw_level and raw_level.lower() in SARIF_LEVELS else raw_level

    # 1a. Propriedade textual explícita de severidade
    for props, src in ((res_props, "result.properties"), (rule_props, "rule.properties")):
        for key in ("severity", "ProblemSeverity", "security_severity", "security_severity_label"):
            val = clean(props.get(key))
            if val is not None:
                sr = normalize_severity(tool, val)
                if sr.mapped:
                    note = sr.note or f"extraída de {src}.{key} no SARIF"
                    return SeverityResult(sr.severity, sr.original, True, note), sarif_level
                return SeverityResult(Severity.UNKNOWN, val, False, f"valor em {src}.{key} sem correspondência segura para {tool.value}"), sarif_level

    # 1b. Propriedade numérica CVSS 'security-severity' (0.0 a 10.0)
    for props, src in ((res_props, "result.properties"), (rule_props, "rule.properties")):
        raw_num = props.get("security-severity")
        if raw_num is not None and not isinstance(raw_num, bool):
            try:
                score = float(str(raw_num).strip())
                if 0.0 <= score <= 10.0:
                    orig = str(raw_num).strip()
                    return (
                        SeverityResult(_cvss_to_severity(score), orig, True, f"derivada de {src}.security-severity ({orig}) no SARIF"),
                        sarif_level,
                    )
            except ValueError:
                pass

    # 1c. Tag explícita da escala da ferramenta em properties.tags
    for props, src in ((res_props, "result.properties"), (rule_props, "rule.properties")):
        tags = props.get("tags")
        if isinstance(tags, list):
            for tag in tags:
                t_clean = clean(tag)
                if t_clean and t_clean.upper() in SEVERITY_MAP[tool]:
                    sr = normalize_severity(tool, t_clean)
                    return SeverityResult(sr.severity, sr.original, True, sr.note or f"extraída de {src}.tags no SARIF"), sarif_level

    # 2. Apenas nível SARIF ou ausente -> UNKNOWN (sem confundir level SARIF com severidade de segurança)
    if raw_level is not None:
        return (
            SeverityResult(
                Severity.UNKNOWN,
                raw_level,
                False,
                f"nível SARIF {raw_level!r} preservado; sem metadado explícito de severidade de segurança -> UNKNOWN",
            ),
            sarif_level,
        )
    return SeverityResult(Severity.UNKNOWN, None, False, "severidade e nível SARIF ausentes no relatório original"), None


def _extract_fingerprint(result: dict[str, Any]) -> str | None:
    for key in ("fingerprints", "partialFingerprints"):
        fp_map = result.get(key)
        if isinstance(fp_map, dict):
            for k in sorted(fp_map):
                val = clean(fp_map[k])
                if val:
                    return val
    return None


def _extract_resource(tool: Tool, result: dict[str, Any], res_props: dict[str, Any]) -> str | None:
    if tool is Tool.KICS and res_props.get("search_key"):
        addr = derive_address(res_props.get("search_key"), clean(res_props.get("resource_type")))
        if addr:
            return addr
    explicit = clean(res_props.get("resource"))
    if explicit:
        return None if res_props.get("check_type") == "secrets" else explicit
    rtype, rname = clean(res_props.get("resource_type")), clean(res_props.get("resource_name"))
    if rtype and rname and tool is not Tool.KICS:
        return f"{rtype}.{rname}"
    locs = result.get("locations")
    if isinstance(locs, list) and locs and isinstance(locs[0], dict):
        llocs = locs[0].get("logicalLocations")
        if isinstance(llocs, list):
            for ll in llocs:
                if isinstance(ll, dict):
                    cand = clean(ll.get("fullyQualifiedName")) or clean(ll.get("name"))
                    if cand and "." in cand and not cand.startswith("/") and " " not in cand:
                        return cand
    return None


def normalize(report: Any, ctx: NormalizationContext, *, tool: Tool | None = None) -> NormalizationResult:
    if not isinstance(report, dict):
        raise ReportParseError("unexpected_structure", "SARIF: esperado objeto JSON no topo")
    version = clean(report.get("version"))
    if version != "2.1.0":
        raise ReportParseError("unexpected_structure", f"SARIF: versão incompatível ou ausente: {version!r} (esperado '2.1.0')")
    runs = report.get("runs")
    if not isinstance(runs, list):
        raise ReportParseError("unexpected_structure", "SARIF: 'runs' deve ser uma lista")

    resolved_tool = tool or infer_tool_from_sarif(report)
    if resolved_tool is None:
        raise ReportParseError("unexpected_structure", "SARIF: não foi possível identificar a ferramenta de origem em tool.driver.name")

    out = NormalizationResult(tool=resolved_tool)
    schema_uri = clean(report.get("$schema"))

    for ri, run in enumerate(runs):
        run_ptr = f"/runs/{ri}"
        if not isinstance(run, dict):
            out.warnings.append(f"{run_ptr}: run não é objeto; ignorado")
            continue
        tool_block = run.get("tool") if isinstance(run.get("tool"), dict) else {}
        driver = tool_block.get("driver") if isinstance(tool_block.get("driver"), dict) else None
        if driver is None:
            out.warnings.append(f"{run_ptr}: run sem 'tool.driver'")
            driver = {}

        driver_name = clean(driver.get("name"))
        driver_version = clean(driver.get("semanticVersion")) or clean(driver.get("version"))
        raw_rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
        rules_by_id: dict[str, tuple[int, dict[str, Any]]] = {}
        for idx, r_item in enumerate(raw_rules):
            if isinstance(r_item, dict):
                rid = clean(r_item.get("id"))
                if rid and rid not in rules_by_id:
                    rules_by_id[rid] = (idx, r_item)

        results = run.get("results")
        if results is None:
            continue
        if not isinstance(results, list):
            raise ReportParseError("unexpected_structure", f"SARIF: '{run_ptr}/results' deve ser lista ou null")

        for j, rec in enumerate(results):
            pointer = f"{run_ptr}/results/{j}"
            out.source_records += 1
            f = _record(
                rec,
                pointer,
                resolved_tool,
                driver_name,
                driver_version,
                schema_uri,
                raw_rules,
                rules_by_id,
                ctx,
                out.warnings,
            )
            if isinstance(f, SkippedRecord):
                out.skipped.append(f)
            else:
                out.findings.append(f)
    return out


def _record(
    rec: Any,
    pointer: str,
    tool: Tool,
    driver_name: str | None,
    driver_version: str | None,
    schema_uri: str | None,
    rules: list[Any],
    rules_by_id: dict[str, tuple[int, dict[str, Any]]],
    ctx: NormalizationContext,
    warnings: list[str],
) -> Finding | SkippedRecord:
    if not isinstance(rec, dict):
        return SkippedRecord(pointer, "registro não é objeto")

    rule_id, rule_idx, rule_obj = resolve_rule(rec, rules, rules_by_id)
    if rule_id is None:
        return SkippedRecord(pointer, "ruleId ausente (e não resolvível via ruleIndex)")

    res_props = rec.get("properties") if isinstance(rec.get("properties"), dict) else {}
    rule_props = rule_obj.get("properties") if isinstance(rule_obj.get("properties"), dict) else {}

    # Localização física (primeira localização quando houver múltiplas)
    locs = rec.get("locations") if isinstance(rec.get("locations"), list) else []
    phys = (locs[0].get("physicalLocation") if locs and isinstance(locs[0], dict) and isinstance(locs[0].get("physicalLocation"), dict) else {})
    art = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), dict) else {}
    reg = phys.get("region") if isinstance(phys.get("region"), dict) else {}

    raw_uri = clean(art.get("uri"))
    uri_for_norm = re.sub(r"^file://", "", raw_uri) if raw_uri else None
    base_override = ctx.target_root if tool is Tool.TERRASCAN else None
    path, _ = resolve_path(uri_for_norm, ctx, warnings, pointer, base_dir=base_override)
    original_path = raw_uri

    start, end = to_line(reg.get("startLine")), to_line(reg.get("endLine"))
    if start is not None and end is not None and end < start:
        warnings.append(f"{pointer}: intervalo de linhas inválido ({start}..{end}); linhas descartadas")
        start = end = None
    if start is None:
        end = None

    sev, sarif_level = resolve_sarif_severity(tool, rec, rule_obj)
    resource = _extract_resource(tool, rec, res_props)

    short_desc = clean((rule_obj.get("shortDescription") or {}).get("text")) if isinstance(rule_obj.get("shortDescription"), dict) else None
    full_desc = clean((rule_obj.get("fullDescription") or {}).get("text")) if isinstance(rule_obj.get("fullDescription"), dict) else None
    rule_name = clean(rule_obj.get("name"))
    msg_obj = rec.get("message") if isinstance(rec.get("message"), dict) else {}
    msg_text = clean(msg_obj.get("text")) or clean(msg_obj.get("markdown"))

    title = short_desc or rule_name or clean(res_props.get("title"))
    description = full_desc or (msg_text if msg_text != title else None)

    help_obj = rule_obj.get("help") if isinstance(rule_obj.get("help"), dict) else {}
    remediation = clean(res_props.get("remediation")) or clean(help_obj.get("text")) or clean(help_obj.get("markdown"))

    refs: list[str] = []
    help_uri = clean(rule_obj.get("helpUri"))
    if help_uri:
        refs.append(help_uri)
    for extra_ref in (res_props.get("references") or []) if isinstance(res_props.get("references"), list) else []:
        c_ref = clean(extra_ref)
        if c_ref and c_ref not in refs:
            refs.append(c_ref)
    for tag in (rule_props.get("tags") or []) if isinstance(rule_props.get("tags"), list) else []:
        c_tag = clean(tag)
        if c_tag and c_tag.startswith(("http://", "https://")) and c_tag not in refs:
            refs.append(c_tag)

    aliases: list[str] = []
    for k in ("bc_check_id", "long_id"):
        v = clean(res_props.get(k)) or clean(rule_props.get(k))
        if v and v != rule_id and v not in aliases:
            aliases.append(v)
    for raw_alias in (rule_props.get("aliases") or []) if isinstance(rule_props.get("aliases"), list) else []:
        ca = clean(raw_alias)
        if ca and ca != rule_id and ca not in aliases:
            aliases.append(ca)
    if rule_name and rule_name != rule_id and rule_name != title and " " not in rule_name and rule_name not in aliases:
        aliases.append(rule_name)

    cwe_sources: list[Any] = []
    for p in (res_props, rule_props):
        if "cwe" in p:
            cwe_sources.extend(p["cwe"] if isinstance(p["cwe"], list) else [p["cwe"]])
        if isinstance(p.get("tags"), list):
            cwe_sources.extend(p["tags"])
    cwe = to_cwe(cwe_sources)

    category = clean(res_props.get("category")) or clean(rule_props.get("category"))
    fp = _extract_fingerprint(rec)
    snippet = clean((reg.get("snippet") or {}).get("text")) if isinstance(reg.get("snippet"), dict) else None

    evidence = prune(
        {
            "format": "sarif",
            "sarif_schema": schema_uri,
            "sarif_driver": driver_name,
            "sarif_level": sarif_level,
            "sarif_rule_index": rule_idx,
            "message_text": msg_text,
            "rule_full_description": full_desc,
            "snippet": snippet,
            "uri_base_id": clean(art.get("uriBaseId")),
            "locations_count": len(locs) if len(locs) > 1 else None,
            "fingerprints": rec.get("fingerprints") if isinstance(rec.get("fingerprints"), dict) else None,
            "partial_fingerprints": rec.get("partialFingerprints") if isinstance(rec.get("partialFingerprints"), dict) else None,
            "result_properties": prune(res_props) if res_props else None,
            "rule_properties": prune(rule_props) if rule_props else None,
        }
    )

    return Finding(
        finding_id=make_finding_id(tool, rule_id, path, start, resource, pointer),
        run_id=ctx.run_id,
        executed_at=ctx.executed_at,
        tool=tool,
        tool_version=ctx.tool_version or driver_version,
        rule_id=rule_id,
        rule_aliases=aliases,
        title=title,
        description=description,
        severity_original=sev.original,
        severity=sev.severity,
        severity_note=sev.note,
        category=category,
        file_path=path,
        file_path_original=original_path,
        start_line=start,
        end_line=end,
        resource=resource,
        cwe=cwe,
        remediation=remediation,
        references=refs,
        evidence=evidence,
        tool_fingerprint=fp,
        source_ref=SourceRef(report_file=ctx.report_file, pointer=pointer),
    )
