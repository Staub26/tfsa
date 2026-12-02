"""Regras determinísticas de avaliação de um par de achados de ferramentas diferentes.

Sinais (todos registrados, inclusive os indisponíveis):
  same_file, same_resource, identifier_overlap, shared_attribute, location, topic_overlap, cwe_overlap
Contradições posicionais (arquivo/recurso diferentes; linhas disjuntas; atributos disjuntos) impedem os
critérios fortes. Identificadores de regra diferentes e textos semelhantes NUNCA são prova isolada:
identificador diferente é "inconclusivo", não "diferente"; texto sozinho gera no máximo POSSIBLE_MATCH.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from tfsa.config import CorrelationConfig
from tfsa.correlation.attributes import AttrPath, attribute_paths
from tfsa.correlation.text import context_tokens, tokens
from tfsa.model.consolidated import Signal
from tfsa.model.finding import Finding
from tfsa.model.severity import Tool

STRONG, WEAK, NONE = "STRONG", "WEAK", "NONE"


@dataclass(frozen=True)
class Criterion:
    name: str
    strength: str  # STRONG (pode confirmar) | WEAK (no máximo POSSIBLE_MATCH)
    tier: int  # maior = evidência mais forte; usado na decisão de ambiguidade
    confidence: float  # ordinal heurística, NÃO probabilidade calibrada
    description: str


CRITERIA: dict[str, Criterion] = {c.name: c for c in [
    Criterion("identifier_match", STRONG, 4, 0.95, "Mesmo identificador de regra/alias/fingerprint, mesmo arquivo, recurso compatível e sem linhas disjuntas."),
    Criterion("attribute_match", STRONG, 3, 0.90, "Mesmo arquivo e recurso, mesmo caminho de atributo Terraform nas duas fontes, sem linhas disjuntas."),
    Criterion("rule_title_match", STRONG, 3, 0.85, "Mesmo arquivo e recurso e MESMO título de regra normalizado (identidade do nome da regra, não semelhança), sem conflitos."),
    Criterion("location_and_topic", STRONG, 2, 0.80, "Mesmo arquivo e recurso, intervalos de linhas ESTREITOS que se sobrepõem, e >= N radicais informativos em comum."),
    Criterion("topic_same_resource", WEAK, 1, 0.50, "Mesmo recurso e >= N radicais informativos em comum, sem confirmação por atributo/localização estreita."),
    Criterion("narrow_location_only", WEAK, 1, 0.40, "Mesmo recurso e intervalos estreitos sobrepostos, sem evidência temática."),
    Criterion("unresolved_resource_location_and_topic", WEAK, 1, 0.40, "Recurso indisponível em um dos lados; localização estreita sobreposta e evidência temática."),
    Criterion("topic_with_conflict", WEAK, 0, 0.30, "Mesmo recurso e evidência temática, MAS linhas disjuntas ou atributos diferentes."),
]}
NO_EVIDENCE = "no_supporting_evidence"


@dataclass
class Unit:
    """Achado (ou conjunto de duplicatas exatas de uma ferramenta) com perfil de correlação pré-computado."""

    index: int
    members: list[Finding]  # members[0] é o representante
    file: str | None
    resource: str | None
    start: int | None
    end: int | None
    ids: frozenset[str]
    attrs: frozenset[AttrPath]
    tokens: frozenset[str]
    cwe: frozenset[str]
    ctx: frozenset[str] = field(default_factory=frozenset)
    title_key: str | None = None
    extra_ctx: frozenset[str] = field(default_factory=frozenset)  # tokens ubíquos no recurso (preenchido pelo motor)

    @property
    def rep(self) -> Finding:
        return self.members[0]

    @property
    def tool(self):
        return self.rep.tool


def title_key(title: str | None, cfg: CorrelationConfig) -> str | None:
    words = re.findall(r"[a-z0-9]+", (title or "").lower())
    return " ".join(words) if len(words) >= cfg.min_title_words else None


def _camel_split(text: str) -> str:
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)


def make_unit(index: int, members: list[Finding], cfg: CorrelationConfig) -> Unit:
    f = members[0]
    attrs = attribute_paths(f)
    attr_text = " ".join(" ".join(p) for p in sorted(attrs))
    parts = [f.title, f.description, " ".join(f.rule_aliases), attr_text]
    if f.tool is Tool.TERRASCAN:
        parts = [_camel_split(x) if x else x for x in parts]
    text = " ".join(x for x in parts if x)
    ids = {f.rule_id, *f.rule_aliases, *f.other_ids}
    if f.tool_fingerprint:
        ids.add(f.tool_fingerprint)
    tkey = title_key(f.title, cfg)
    if tkey is None and f.tool is Tool.TERRASCAN and f.description:
        tkey = title_key(f.description, cfg)
    return Unit(
        index=index, members=members, file=f.file_path, resource=f.resource,
        start=f.start_line, end=f.end_line if f.end_line is not None else f.start_line,
        ids=frozenset(i.lower() for i in ids), attrs=attrs, tokens=tokens(text, cfg), cwe=frozenset(f.cwe),
        ctx=context_tokens(f.resource, cfg), title_key=tkey,
    )


@dataclass
class PairEval:
    strength: str  # STRONG | WEAK | NONE
    criterion: str
    signals: list[Signal]

    @property
    def tier(self) -> int:
        return CRITERIA[self.criterion].tier if self.criterion in CRITERIA else -1

    @property
    def confidence(self) -> float:
        return CRITERIA[self.criterion].confidence if self.criterion in CRITERIA else 0.0


def _is_block_header(u: Unit) -> bool:
    """Terrascan informa apenas a linha de abertura do bloco 'resource' (end_line=None), não a linha do atributo."""
    return u.tool is Tool.TERRASCAN and u.rep.end_line is None


def line_relation(a: Unit, b: Unit) -> str | None:
    if a.start is None or b.start is None:
        return None
    if (_is_block_header(a) or _is_block_header(b)) and a.resource and a.resource == b.resource:
        if _is_block_header(a) and _is_block_header(b):
            return "contains" if a.start == b.start else "disjoint"
        ts, oth = (a, b) if _is_block_header(a) else (b, a)
        if ts.start <= oth.start:
            return "contains"
    a1, a2, b1, b2 = a.start, a.end or a.start, b.start, b.end or b.start
    if a1 == b1 and a2 == b2:
        return "equal"
    if a2 < b1 or b2 < a1:
        return "disjoint"
    if (a1 <= b1 and b2 <= a2) or (b1 <= a1 and a2 <= b2):
        return "contains"
    return "overlap"


def _span(u: Unit) -> int:
    return (u.end or u.start) - u.start + 1


def _pe(criterion: str, sig: list[Signal]) -> PairEval:
    """Constrói o resultado a partir de CRITERIA: a tabela documentada é a ÚNICA fonte de força/nível/confiança."""
    return PairEval(CRITERIA[criterion].strength, criterion, sig)


def evaluate_pair(a: Unit, b: Unit, cfg: CorrelationConfig) -> PairEval:
    sig: list[Signal] = []
    if a.file is None or b.file is None:
        sig.append(Signal(name="same_file", outcome=None, detail="arquivo indisponível em pelo menos um achado"))
        return PairEval(NONE, "file_unavailable", sig)
    if a.file != b.file:
        sig.append(Signal(name="same_file", outcome=False, detail=f"{a.file} != {b.file}"))
        return PairEval(NONE, "file_mismatch", sig)
    sig.append(Signal(name="same_file", outcome=True, detail=a.file))

    if a.resource is None or b.resource is None:
        same_res: bool | None = None
        sig.append(Signal(name="same_resource", outcome=None, detail="recurso indisponível em pelo menos um achado"))
    else:
        same_res = a.resource == b.resource
        sig.append(Signal(name="same_resource", outcome=same_res, detail=a.resource if same_res else f"{a.resource} != {b.resource}"))
    if same_res is False:
        return PairEval(NONE, "resource_mismatch", sig)

    shared_ids = sorted(a.ids & b.ids)
    sig.append(Signal(name="identifier_overlap", outcome=True if shared_ids else None,
                      detail=", ".join(shared_ids) if shared_ids else "identificadores diferentes (inconclusivo; não é prova de problemas distintos)"))

    shared_attrs = sorted(a.attrs & b.attrs)
    if not a.attrs or not b.attrs:
        attr_outcome, attr_detail = None, "atributo indisponível em pelo menos uma ferramenta"
    elif shared_attrs:
        attr_outcome, attr_detail = True, ", ".join(".".join(p) for p in shared_attrs)
    else:
        attr_outcome = False
        attr_detail = "atributos diferentes: " + "; ".join(".".join(p) for p in sorted(a.attrs)) + " x " + "; ".join(".".join(p) for p in sorted(b.attrs))
    sig.append(Signal(name="shared_attribute", outcome=attr_outcome, detail=attr_detail))

    rel = line_relation(a, b)
    narrow = (
        rel in ("equal", "contains", "overlap")
        and not _is_block_header(a)
        and not _is_block_header(b)
        and max(_span(a), _span(b)) <= cfg.narrow_span_max_lines
    )
    loc_detail = {None: "linhas indisponíveis", "disjoint": "linhas disjuntas"}.get(rel, f"{rel}; intervalos {a.start}-{a.end} e {b.start}-{b.end}")
    if rel in ("equal", "contains", "overlap"):
        loc_detail += "; estreito" if narrow else "; bloco amplo (pouco específico)"
    sig.append(Signal(name="location", outcome=(narrow if rel not in (None, "disjoint") and narrow else (False if rel == "disjoint" else None)), detail=loc_detail))

    same_title = a.title_key is not None and a.title_key == b.title_key
    sig.append(Signal(name="rule_title", outcome=True if same_title else None,
                      detail=a.title_key if same_title else "títulos de regra diferentes (inconclusivo)"))

    shared_tok = sorted((a.tokens & b.tokens) - a.ctx - b.ctx - a.extra_ctx - b.extra_ctx)
    topic = len(shared_tok) >= cfg.topic_min_shared_tokens
    sig.append(Signal(name="topic_overlap", outcome=True if topic else None,
                      detail=(", ".join(shared_tok) if shared_tok else "nenhum radical informativo em comum") + f" (mínimo {cfg.topic_min_shared_tokens})"))

    shared_cwe = sorted(a.cwe & b.cwe)
    sig.append(Signal(name="cwe_overlap", outcome=True if shared_cwe else None,
                      detail=", ".join(shared_cwe) if shared_cwe else "CWE indisponível em pelo menos uma ferramenta ou sem interseção"))

    conflict = rel == "disjoint" or attr_outcome is False
    if shared_ids and not (rel == "disjoint"):
        return _pe("identifier_match", sig)
    if same_res is True and attr_outcome is True and rel != "disjoint":
        return _pe("attribute_match", sig)
    if same_res is True and same_title and not conflict:
        return _pe("rule_title_match", sig)
    if same_res is True and not conflict and narrow and topic:
        return _pe("location_and_topic", sig)
    if same_res is True and conflict and topic:
        return _pe("topic_with_conflict", sig)
    if same_res is True and topic:
        return _pe("topic_same_resource", sig)
    if same_res is True and not conflict and narrow:
        return _pe("narrow_location_only", sig)
    if same_res is None and narrow and topic and attr_outcome is not False:
        return _pe("unresolved_resource_location_and_topic", sig)
    return PairEval(NONE, NO_EVIDENCE, sig)
