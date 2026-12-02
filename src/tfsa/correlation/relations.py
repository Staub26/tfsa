"""Relação de cada achado bruto com as demais ferramentas (usada por métricas, CSV e HTML)."""
from __future__ import annotations

from tfsa.model.consolidated import ConsolidatedFinding, CorrelationState, PairLink

SHARED = "shared_confirmed"  # em grupo MATCHED com >= 2 ferramentas
POSSIBLY = "possibly_shared"  # em grupo POSSIBLE_MATCH ou com vínculos não resolvidos
NO_EVIDENCE = "no_counterpart_evidence"  # nenhum vínculo com outras ferramentas (ausência de evidência != exclusividade provada)


def finding_relations(groups: list[ConsolidatedFinding], links: list[PairLink]) -> dict[str, str]:
    linked = {x for l in links for x in (l.a_id, l.b_id)}
    out: dict[str, str] = {}
    for g in groups:
        for m in g.member_ids:
            if g.state is CorrelationState.MATCHED and g.scope == "cross_tool":
                out[m] = SHARED
            elif g.state is CorrelationState.POSSIBLE_MATCH:
                out[m] = POSSIBLY
            else:  # DISTINCT ou duplicata exata de uma ferramenta: depende de vínculos pendentes (do representante)
                rep_ids = {m} | set(g.member_ids)
                out[m] = POSSIBLY if rep_ids & linked else NO_EVIDENCE
    return out
