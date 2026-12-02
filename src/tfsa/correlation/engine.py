"""Motor de correlação: particiona os achados em grupos consolidados, sem descartar nenhum registro.

Todo ``finding_id`` aparece em exatamente UM grupo (invariante verificada em integrity/):
  * MATCHED       : >= 2 ferramentas, no máximo 1 unidade por ferramenta; arestas CONFIRMADAS (evidência forte,
                    única e recíproca) e grupo internamente consistente; ou duplicatas exatas de UMA ferramenta.
  * POSSIBLE_MATCH: pares (ou trios consistentes) com indícios, formados somente por MELHOR VÍNCULO MÚTUO E ÚNICO.
                    Nunca por fecho transitivo de vínculos fracos (evita encadear problemas independentes).
  * DISTINCT      : unidade isolada. Pode ter vínculos NÃO resolvidos (ambíguos/não mútuos), listados em ``links``.
Achados de uma MESMA ferramenta só são colapsados quando são duplicatas exatas (regra, local, recurso, título,
descrição, severidade, fingerprint e categoria); caso contrário permanecem distintos.
"""
from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from dataclasses import dataclass, field

from tfsa.config import CorrelationConfig
from tfsa.correlation.rules import CRITERIA, NO_EVIDENCE, STRONG, WEAK, PairEval, Unit, evaluate_pair, make_unit
from tfsa.model.consolidated import ConsolidatedFinding, CorrelationState, PairLink, Signal
from tfsa.model.finding import Finding
from tfsa.model.severity import Severity, Tool

Edge = tuple[int, int]


@dataclass
class CorrelationResult:
    groups: list[ConsolidatedFinding]
    links: list[PairLink]
    units: list[Unit]
    stats: dict[str, object] = field(default_factory=dict)


def _hash(prefix: str, parts: list[str]) -> str:
    return f"{prefix}-{hashlib.sha256(chr(31).join(parts).encode()).hexdigest()[:12]}"


def _dup_key(f: Finding) -> tuple:
    return (f.tool, f.rule_id, f.file_path, f.start_line, f.end_line, f.resource, f.title, f.description, f.severity_original, f.tool_fingerprint, f.category)


def build_units(findings: list[Finding], cfg: CorrelationConfig) -> list[Unit]:
    ordered = sorted(findings, key=lambda f: (f.tool.value, f.file_path or "", f.start_line or 0, f.rule_id, f.finding_id))
    buckets: dict[tuple, list[Finding]] = {}
    for f in ordered:
        buckets.setdefault(_dup_key(f), []).append(f)
    units = [make_unit(i, members, cfg) for i, members in enumerate(buckets.values())]
    # tokens ubíquos por (arquivo, recurso): não discriminam entre problemas daquele recurso
    per_res: dict[tuple, list[Unit]] = defaultdict(list)
    for u in units:
        if u.file is not None and u.resource is not None:
            per_res[(u.file, u.resource)].append(u)
    for us in per_res.values():
        if len(us) >= cfg.context_df_min_units and max(Counter(u.tool for u in us).values()) >= 2:
            df = Counter(t for u in us for t in u.tokens)
            common = frozenset(t for t, n in df.items() if n / len(us) >= cfg.context_df_ratio)
            for u in us:
                u.extra_ctx = common
    return units


class _Merger:
    """União gulosa de arestas em grupos com <= 1 unidade por ferramenta e consistência entre todos os pares."""

    def __init__(self, units: list[Unit], known: set[Edge]):
        self.units, self.known = units, known
        self.members: dict[int, set[int]] = {}
        self.edges: dict[int, list[Edge]] = {}
        self.root: dict[int, int] = {}
        self.blocked: list[Edge] = []

    def _lead(self, i: int) -> int:
        while self.root.get(i, i) != i:
            self.root[i] = self.root.get(self.root[i], self.root[i])
            i = self.root[i]
        return i

    def add(self, e: Edge) -> bool:
        i, j = e
        for k in (i, j):
            self.members.setdefault(k, {k})
            self.edges.setdefault(k, [])
        gi, gj = self._lead(i), self._lead(j)
        if gi == gj:
            self.edges[gi].append(e)
            return True
        mi, mj = self.members[gi], self.members[gj]
        if {self.units[k].tool for k in mi} & {self.units[k].tool for k in mj}:
            self.blocked.append(e)
            return False
        if not all((min(x, y), max(x, y)) in self.known for x in mi for y in mj):
            self.blocked.append(e)
            return False
        self.root[gj] = gi
        self.members[gi] = mi | mj
        self.edges[gi] = self.edges[gi] + self.edges[gj] + [e]
        del self.members[gj], self.edges[gj]
        return True

    def groups(self) -> list[tuple[list[int], list[Edge]]]:
        return [(sorted(m), self.edges[r]) for r, m in sorted(self.members.items()) if len(m) >= 2 and self.root.get(r, r) == r]


def correlate(findings: list[Finding], cfg: CorrelationConfig | None = None) -> CorrelationResult:
    cfg = cfg or CorrelationConfig()
    units = build_units(findings, cfg)
    by_file: dict[str | None, list[Unit]] = defaultdict(list)
    for u in units:
        by_file[u.file].append(u)

    evals: dict[Edge, PairEval] = {}
    none_reasons: Counter[str] = Counter()
    pairs_evaluated = 0
    for us in by_file.values():
        for x in range(len(us)):
            for y in range(x + 1, len(us)):
                a, b = us[x], us[y]
                if a.tool == b.tool:
                    continue
                pairs_evaluated += 1
                ev = evaluate_pair(a, b, cfg)
                if ev.strength == "NONE":
                    none_reasons[ev.criterion] += 1
                else:
                    evals[(min(a.index, b.index), max(a.index, b.index))] = ev

    def tool_of(i: int) -> Tool:
        return units[i].tool

    # ---- fase 1: arestas CONFIRMADAS (forte, única no topo, recíproca) ----
    strong: dict[tuple[int, Tool], list[tuple[int, int]]] = defaultdict(list)
    for (i, j), ev in evals.items():
        if ev.strength == STRONG:
            strong[(i, tool_of(j))].append((ev.tier, j))
            strong[(j, tool_of(i))].append((ev.tier, i))

    def top(i: int, tool: Tool) -> list[int]:
        c = strong.get((i, tool), [])
        if not c:
            return []
        m = max(t for t, _ in c)
        return [j for t, j in c if t == m]

    notes: dict[Edge, str] = {}
    confirmed: list[Edge] = []
    for (i, j), ev in sorted(evals.items()):
        if ev.strength != STRONG:
            continue
        ti, tj = top(i, tool_of(j)), top(j, tool_of(i))
        if ti == [j] and tj == [i]:
            confirmed.append((i, j))
        else:
            kind = "ambiguous_candidates" if max(len(ti), len(tj)) > 1 else "not_best_candidate"
            notes[(i, j)] = f"{kind}: {tool_of(i).value}#{i} tem {len(ti)} candidato(s) de topo em {tool_of(j).value}; {tool_of(j).value}#{j} tem {len(tj)} em {tool_of(i).value}"
    confirmed.sort(key=lambda e: (-evals[e].tier, -evals[e].confidence, e))
    mm = _Merger(units, set(evals))
    for e in confirmed:
        if not mm.add(e):
            notes[e] = "inconsistent_group: fusão bloqueada (ferramenta repetida ou par sem evidência entre membros)"
    matched_groups = mm.groups()
    in_matched = {k for idxs, _ in matched_groups for k in idxs}
    used_edges: dict[Edge, str] = {}  # aresta -> id do grupo

    groups: list[ConsolidatedFinding] = []

    def member_ids(idxs) -> list[str]:
        return sorted(f.finding_id for k in idxs for f in units[k].members)

    def dups(idxs) -> list[str]:
        return sorted(f.finding_id for k in idxs for f in units[k].members[1:])

    def sev_by_tool(idxs) -> dict[Tool, Severity]:
        d: dict[Tool, Severity] = {}
        for k in idxs:
            d.setdefault(units[k].tool, units[k].rep.severity)
        return d

    def conf_of(e: Edge, state: CorrelationState) -> float:
        c = evals[e].confidence
        return c if state is CorrelationState.MATCHED or e not in notes else min(c, 0.5)

    def crit_of(e: Edge, state: CorrelationState) -> str:
        return evals[e].criterion + (":" + notes[e].split(":")[0] if state is not CorrelationState.MATCHED and e in notes else "")

    def label(i: int) -> str:
        return f"{units[i].tool.value}#{units[i].rep.rule_id}"

    def build(idxs: list[int], edges: list[Edge], state: CorrelationState) -> ConsolidatedFinding:
        gid = _hash("cf", member_ids(idxs))
        weakest = min(edges, key=lambda e: (conf_of(e, state), e))
        crits = sorted({crit_of(e, state) for e in edges})
        signals: list[Signal] = []
        for e in sorted(edges):
            pre = f"{tool_of(e[0]).value}~{tool_of(e[1]).value}:" if len(edges) > 1 else ""
            signals += [Signal(name=pre + s.name, outcome=s.outcome, detail=s.detail) for s in evals[e].signals]
        what = {CorrelationState.MATCHED: "confirmado", CorrelationState.POSSIBLE_MATCH: "possível (não confirmado)"}[state]
        for e in edges:
            used_edges[e] = gid
        return ConsolidatedFinding(
            consolidated_id=gid, state=state, member_ids=member_ids(idxs),
            tools=sorted({tool_of(k) for k in idxs}, key=lambda t: t.value),
            criterion=crits[0] if len(crits) == 1 else "multi:" + "+".join(crits),
            confidence=conf_of(weakest, state), signals=signals,
            justification=f"Vínculo {what}: " + " | ".join(f"{label(e[0])} ~ {label(e[1])}: {CRITERIA[evals[e].criterion].description}" for e in sorted(edges)),
            severity_by_tool=sev_by_tool(idxs) if state is CorrelationState.MATCHED else {}, intra_tool_duplicates=dups(idxs))

    for idxs, edges in matched_groups:
        groups.append(build(idxs, edges, CorrelationState.MATCHED))

    # ---- fase 2: POSSIBLE_MATCH por melhor vínculo MÚTUO e ÚNICO entre unidades ainda livres ----
    free = {e: ev for e, ev in evals.items() if e[0] not in in_matched and e[1] not in in_matched}
    best: dict[tuple[int, Tool], list[int]] = {}
    cand: dict[tuple[int, Tool], list[tuple[tuple[float, int], int]]] = defaultdict(list)
    for (i, j), ev in free.items():
        rank = (conf_of((i, j), CorrelationState.POSSIBLE_MATCH), ev.tier)
        cand[(i, tool_of(j))].append((rank, j))
        cand[(j, tool_of(i))].append((rank, i))
    for key, c in cand.items():
        m = max(r for r, _ in c)
        best[key] = [j for r, j in c if r == m]
    mutual = sorted(
        (e for e in free if best.get((e[0], tool_of(e[1]))) == [e[1]] and best.get((e[1], tool_of(e[0]))) == [e[0]]),
        key=lambda e: (-conf_of(e, CorrelationState.POSSIBLE_MATCH), -evals[e].tier, e))
    pm = _Merger(units, set(free))
    for e in mutual:
        pm.add(e)
    possible_groups = pm.groups()
    in_possible = {k for idxs, _ in possible_groups for k in idxs}
    for idxs, edges in possible_groups:
        groups.append(build(idxs, edges, CorrelationState.POSSIBLE_MATCH))

    # ---- vínculos (listagem completa de tudo que não é DISTINCT) ----
    group_of_edge = used_edges
    links: list[PairLink] = []
    unresolved_by_unit: Counter[int] = Counter()
    for e, ev in sorted(evals.items()):
        a, b = units[e[0]].rep, units[e[1]].rep
        gid = group_of_edge.get(e)
        if gid is not None:
            state = CorrelationState.MATCHED if e in set(confirmed) and e not in {x for x in notes if notes[x].startswith("inconsistent")} and gid in {g.consolidated_id for g in groups if g.state is CorrelationState.MATCHED} else CorrelationState.POSSIBLE_MATCH
            note = notes.get(e)
        else:
            state = CorrelationState.POSSIBLE_MATCH
            if e[0] in in_matched or e[1] in in_matched:
                note = notes.get(e, "cross_group: vínculo com membro de grupo já confirmado; não usado")
            else:
                note = notes.get(e) or "not_mutual_best_or_ambiguous: sem melhor vínculo mútuo único; não agrupado"
            unresolved_by_unit[e[0]] += 1
            unresolved_by_unit[e[1]] += 1
        links.append(PairLink(
            link_id=_hash("lk", [a.finding_id, b.finding_id]), a_id=a.finding_id, b_id=b.finding_id, a_tool=a.tool, b_tool=b.tool,
            state=state, criterion=crit_of(e, state), confidence=conf_of(e, state), signals=ev.signals, group_id=gid, note=note))

    # ---- singletons (DISTINCT) e duplicatas exatas de uma ferramenta ----
    for u in units:
        if u.index in in_matched or u.index in in_possible:
            continue
        gid = _hash("cf", member_ids([u.index]))
        if len(u.members) > 1:
            groups.append(ConsolidatedFinding(
                consolidated_id=gid, state=CorrelationState.MATCHED, member_ids=member_ids([u.index]), tools=[u.tool],
                criterion="intra_tool_exact_duplicate", confidence=1.0, scope="intra_tool_duplicate",
                justification=f"{len(u.members)} registros idênticos de {u.tool.value} (regra, local, recurso, título, descrição, severidade, categoria e fingerprint)",
                severity_by_tool={u.tool: u.rep.severity}, intra_tool_duplicates=dups([u.index])))
            continue
        n = unresolved_by_unit.get(u.index, 0)
        if u.file is None:
            why = "arquivo indisponível: não comparável com outras ferramentas"
        elif n:
            why = f"{n} vínculo(s) fraco(s)/ambíguo(s) com achados de outras ferramentas, não resolvido(s) (ver links); mantido separado"
        else:
            why = "sem evidência de equivalência com achados de outras ferramentas"
        groups.append(ConsolidatedFinding(
            consolidated_id=gid, state=CorrelationState.DISTINCT, member_ids=member_ids([u.index]), tools=[u.tool],
            criterion=NO_EVIDENCE if not n else "unresolved_links", confidence=None, justification=why, severity_by_tool={u.tool: u.rep.severity}))

    groups.sort(key=lambda g: g.consolidated_id)
    links.sort(key=lambda l: l.link_id)
    stats = {
        "units": len(units), "findings": len(findings), "pairs_evaluated": pairs_evaluated,
        "pairs_without_evidence_by_reason": dict(sorted(none_reasons.items())),
        "findings_without_file": len(by_file.get(None, [])),
        "strong_links": sum(1 for e in evals.values() if e.strength == STRONG), "weak_links": sum(1 for e in evals.values() if e.strength == WEAK),
        "confirmed_edges_used": sum(len(ed) for _, ed in matched_groups),
        "strong_links_demoted_ambiguous_or_not_best": sum(1 for v in notes.values() if not v.startswith("inconsistent")),
        "blocked_inconsistent": len(mm.blocked), "unresolved_links": sum(1 for l in links if l.group_id is None),
    }
    return CorrelationResult(groups, links, units, stats)
