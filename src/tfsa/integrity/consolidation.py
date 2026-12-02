"""Consistência da consolidação: partição, vínculos, grupos e separação entre segurança e diagnósticos."""
from __future__ import annotations

from collections import Counter

from tfsa.model.consolidated import ConsolidatedFinding, CorrelationState, PairLink
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding


def partition_failures(findings: list[Finding], groups: list[ConsolidatedFinding]) -> list[str]:
    ids = [f.finding_id for f in findings]
    fails: list[str] = []
    if len(ids) != len(set(ids)):
        fails.append("finding_id duplicado entre os achados normalizados")
    seen = Counter(m for g in groups for m in g.member_ids)
    fails += [f"achado em {n} grupos: {m}" for m, n in seen.items() if n > 1]
    idset = set(ids)
    fails += [f"achado sem grupo (descartado): {i}" for i in ids if i not in seen]
    fails += [f"grupo referencia achado inexistente: {m}" for m in seen if m not in idset]
    return fails


def group_failures(findings: list[Finding], groups: list[ConsolidatedFinding], links: list[PairLink]) -> list[str]:
    fby = {f.finding_id: f for f in findings}
    fails: list[str] = []
    gids = {g.consolidated_id for g in groups}
    if len(gids) != len(groups):
        fails.append("consolidated_id duplicado")
    for g in groups:
        members = [fby[m] for m in g.member_ids if m in fby]
        if {f.tool for f in members} != set(g.tools):
            fails.append(f"{g.consolidated_id}: 'tools' difere das ferramentas dos membros")
        if g.state is CorrelationState.MATCHED and g.scope == "cross_tool":
            dup = set(g.intra_tool_duplicates)
            per = Counter(f.tool for f in members if f.finding_id not in dup)
            if any(n > 1 for n in per.values()):
                fails.append(f"{g.consolidated_id}: MATCHED com mais de uma unidade por ferramenta")
            for t, sev in g.severity_by_tool.items():
                if members and sev not in [f.severity for f in members if f.tool is t]:
                    fails.append(f"{g.consolidated_id}: severity_by_tool[{t.value}] não corresponde a nenhum membro")
        if g.state is CorrelationState.DISTINCT and len(g.member_ids) != 1:
            fails.append(f"{g.consolidated_id}: DISTINCT com mais de um membro")
        fails += [f"{g.consolidated_id}: duplicata fora dos membros" for m in g.intra_tool_duplicates if m not in g.member_ids]
    for l in links:
        if l.a_id not in fby or l.b_id not in fby:
            fails.append(f"{l.link_id}: vínculo referencia achado inexistente")
        elif fby[l.a_id].tool is not l.a_tool or fby[l.b_id].tool is not l.b_tool:
            fails.append(f"{l.link_id}: ferramentas do vínculo não correspondem aos achados")
        if l.group_id is not None and l.group_id not in gids:
            fails.append(f"{l.link_id}: group_id inexistente")
    return fails


def separation_failures(findings: list[Finding], diagnostics: list[ConfigDiagnostic]) -> list[str]:
    fails: list[str] = []
    if any(f.tool.value == "terraform_validate" for f in findings):
        fails.append("achado de segurança originado de terraform_validate")
    dids = [d.diagnostic_id for d in diagnostics]
    if len(dids) != len(set(dids)):
        fails.append("diagnostic_id duplicado entre os diagnósticos de configuração")
    return fails
