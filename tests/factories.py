"""Fábrica de achados SINTÉTICOS para testes de correlação/métricas (não são saídas reais de ferramentas)."""
from __future__ import annotations

import itertools

from tfsa.model.finding import Finding, SourceRef, make_finding_id
from tfsa.model.severity import Severity, Tool

_n = itertools.count(1)


def mkf(tool, rule, *, file="a.tf", res="azurerm_storage_account.a", start=10, end=None, title=None, desc=None, sev="HIGH", cat=None,
        evidence=None, aliases=(), other_ids=(), cwe=(), fp=None, ptr=None) -> Finding:
    tool = Tool(tool)
    ptr = ptr or f"/syn/{next(_n)}"
    end = end if end is not None else (start if tool is Tool.KICS else start)
    return Finding(
        finding_id=make_finding_id(tool, rule, file, start, res, ptr), tool=tool, rule_id=rule, rule_aliases=list(aliases), other_ids=list(other_ids),
        title=title, description=desc, severity_original=sev, severity=Severity(sev) if sev else Severity.UNKNOWN, category=cat,
        file_path=file, file_path_original=file, start_line=start, end_line=end if start is not None else None, resource=res, cwe=list(cwe),
        evidence=evidence or {}, tool_fingerprint=fp, source_ref=SourceRef(report_file="syn.json", pointer=ptr))


def ckv(rule, keys=(), **kw):
    kw.setdefault("start", 1)
    kw.setdefault("end", 30)  # Checkov reporta o bloco inteiro do recurso
    return mkf("checkov", rule, evidence={"check_result": {"evaluated_keys": list(keys)}} if keys else {}, **kw)


def kics(rule, attr=None, label="a", rtype="azurerm_storage_account", **kw):
    sk = f"{rtype}[{label}]" + (f".{attr}" if attr else "")
    return mkf("kics", rule, evidence={"search_key": sk}, **kw)


def tfsec(rule, **kw):
    kw.setdefault("start", 1)
    kw.setdefault("end", 30)
    return mkf("tfsec", rule, **kw)
