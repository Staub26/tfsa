"""Fidelidade de cada achado normalizado ao REGISTRO ORIGINAL (resolvido por JSON Pointer) e totais declarados."""
from __future__ import annotations

from typing import Any

from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.severity import Tool
from tfsa.normalization.kics import derive_address
from tfsa.normalization.pointer import resolve_pointer


def _norm(v: Any) -> Any:
    return v.strip() if isinstance(v, str) else v


def _clean_opt(v: Any) -> str | None:
    if isinstance(v, str):
        s = v.strip()
        return s or None
    return None


def _cmp(out: list[str], field: str, source: Any, normalized: Any) -> None:
    if _norm(source) != _norm(normalized):
        out.append(f"{field}: origem={source!r} normalizado={normalized!r}")


def source_mismatches(f: Finding, doc: Any) -> list[str]:
    """Divergências entre ``f`` e o registro apontado por ``f.source_ref.pointer`` (lista vazia = fiel)."""
    out: list[str] = []
    try:
        rec = resolve_pointer(doc, f.source_ref.pointer)
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        return [f"ponteiro não resolve no relatório original: {f.source_ref.pointer} ({type(exc).__name__})"]
    if not isinstance(rec, dict):
        return [f"registro apontado não é objeto: {f.source_ref.pointer}"]
    if f.source_ref.pointer.startswith("/runs/"):
        from tfsa.normalization.sarif import resolve_rule, resolve_sarif_severity

        run_ptr = f.source_ref.pointer.rsplit("/results/", 1)[0]
        run_obj = resolve_pointer(doc, run_ptr) if "/results/" in f.source_ref.pointer else {}
        driver = ((run_obj.get("tool") or {}).get("driver") or {}) if isinstance(run_obj, dict) else {}
        raw_rules = driver.get("rules") if isinstance(driver.get("rules"), list) else []
        rules_by_id = {r.get("id").strip(): (i, r) for i, r in enumerate(raw_rules) if isinstance(r, dict) and isinstance(r.get("id"), str) and r.get("id").strip()}
        rid, _, rule_obj = resolve_rule(rec, raw_rules, rules_by_id)
        _cmp(out, "rule_id", rid, f.rule_id)
        sev, _ = resolve_sarif_severity(f.tool, rec, rule_obj)
        _cmp(out, "severity_original", sev.original, f.severity_original)
        locs = rec.get("locations") if isinstance(rec.get("locations"), list) else []
        phys = (locs[0].get("physicalLocation") if locs and isinstance(locs[0], dict) and isinstance(locs[0].get("physicalLocation"), dict) else {})
        art = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), dict) else {}
        reg = phys.get("region") if isinstance(phys.get("region"), dict) else {}
        _cmp(out, "file_path_original", _clean_opt(art.get("uri")), f.file_path_original)
        if f.start_line is not None:
            _cmp(out, "linha", reg.get("startLine"), f.start_line)
        return out
    if f.tool is Tool.CHECKOV:
        _cmp(out, "rule_id", rec.get("check_id"), f.rule_id)
        _cmp(out, "severity_original", rec.get("severity"), f.severity_original)
        _cmp(out, "file_path_original", rec.get("file_abs_path") or rec.get("file_path"), f.file_path_original)
        if f.start_line is not None:
            _cmp(out, "linhas", rec.get("file_line_range"), [f.start_line, f.end_line])
        if f.evidence.get("check_type") != "secrets":
            _cmp(out, "resource", rec.get("resource"), f.resource)
    elif f.tool is Tool.TFSEC:
        loc = rec.get("location") or {}
        _cmp(out, "rule_id", rec.get("rule_id"), f.rule_id)
        _cmp(out, "severity_original", rec.get("severity"), f.severity_original)
        _cmp(out, "file_path_original", loc.get("filename"), f.file_path_original)
        if f.start_line is not None:
            _cmp(out, "linhas", [loc.get("start_line"), loc.get("end_line")], [f.start_line, f.end_line])
        _cmp(out, "resource", rec.get("resource"), f.resource)
    elif f.tool is Tool.KICS:
        try:
            q = resolve_pointer(doc, f.source_ref.pointer.rsplit("/files/", 1)[0])
        except (KeyError, IndexError, ValueError, TypeError):
            return [f"query de origem não resolve: {f.source_ref.pointer}"]
        _cmp(out, "rule_id", q.get("query_id"), f.rule_id)
        _cmp(out, "severity_original", q.get("severity"), f.severity_original)
        _cmp(out, "file_path_original", rec.get("file_name"), f.file_path_original)
        _cmp(out, "linha", rec.get("line"), f.start_line)
        _cmp(out, "fingerprint", rec.get("similarity_id"), f.tool_fingerprint)
        _cmp(out, "resource(derivado de search_key)", derive_address(rec.get("search_key"), rec.get("resource_type")), f.resource)
    elif f.tool is Tool.TERRASCAN:
        _cmp(out, "rule_id", rec.get("rule_id"), f.rule_id)
        _cmp(out, "title", _clean_opt(rec.get("rule_name")), f.title)
        _cmp(out, "severity_original", rec.get("severity"), f.severity_original)
        _cmp(out, "category", _clean_opt(rec.get("category")), f.category)
        _cmp(out, "file_path_original", rec.get("file"), f.file_path_original)
        _cmp(out, "linha", rec.get("line"), f.start_line)
        rtype, rname = _clean_opt(rec.get("resource_type")), _clean_opt(rec.get("resource_name"))
        _cmp(out, "resource", f"{rtype}.{rname}" if rtype and rname else None, f.resource)
    return out


def diagnostic_mismatches(d: ConfigDiagnostic, doc: Any) -> list[str]:
    out: list[str] = []
    try:
        rec = resolve_pointer(doc, d.source_ref.pointer)
    except (KeyError, IndexError, ValueError, TypeError) as exc:
        return [f"ponteiro não resolve: {d.source_ref.pointer} ({type(exc).__name__})"]
    if not isinstance(rec, dict):
        return [f"registro apontado não é objeto: {d.source_ref.pointer}"]
    _cmp(out, "summary", rec.get("summary"), d.summary)
    _cmp(out, "detail", _clean_opt(rec.get("detail")), d.detail)
    _cmp(out, "severity", rec.get("severity"), d.severity)
    rng = rec.get("range") if isinstance(rec.get("range"), dict) else {}
    _cmp(out, "file_path_original", rng.get("filename"), d.file_path_original)
    _cmp(out, "linha", (rng.get("start") or {}).get("line"), d.start_line)
    if d.end_line is not None:
        _cmp(out, "linha_fim", (rng.get("end") or {}).get("line"), d.end_line)
    return out


def declared_total(tool: Tool, doc: Any) -> int | None:
    """Total de registros que a PRÓPRIA ferramenta declara no relatório (None = não declara/não verificável)."""
    try:
        if isinstance(doc, dict) and "runs" in doc and isinstance(doc["runs"], list):
            return sum(len(r.get("results") or []) for r in doc["runs"] if isinstance(r, dict))
        if tool is Tool.CHECKOV:
            blocks = doc if isinstance(doc, list) else [doc]
            return sum(int(b["summary"]["failed"]) for b in blocks if isinstance(b.get("summary"), dict))
        if tool is Tool.KICS:
            return int(doc["total_counter"])
        if tool is Tool.TFSEC:
            return len(doc.get("results") or [])
        if tool is Tool.TERRASCAN:
            val = doc["results"]["scan_summary"]["violated_policies"]
            return val if isinstance(val, int) and not isinstance(val, bool) else None
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    return None
