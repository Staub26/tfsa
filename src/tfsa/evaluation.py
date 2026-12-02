"""Avaliação empírica da correlação contra amostra rotulada manualmente (ground truth).

Calcula Verdadeiros Positivos (TP), Falsos Positivos (FP), Falsos Negativos (FN),
Verdadeiros Negativos (TN), Precisão, Revocação e F1-score, mantendo casos rotulados
como ``UNCERTAIN`` fora dos denominadores principais e nunca convertendo denominadores
zero em ``0.0`` (retornando ``None`` / ``"N/A"``).
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tfsa.correlation.engine import CorrelationResult
from tfsa.model.consolidated import ConsolidatedFinding, CorrelationState
from tfsa.model.finding import Finding


class GroundTruthDecision(StrEnum):
    SAME_ISSUE = "SAME_ISSUE"
    DIFFERENT_ISSUE = "DIFFERENT_ISSUE"
    UNCERTAIN = "UNCERTAIN"


class FindingSelector(BaseModel):
    """Identifica de forma determinística um achado dentro de um alvo."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    tool: str
    rule_id: str
    file_path: str
    start_line: int | None = None
    resource: str | None = None
    finding_id: str | None = None
    title: str | None = None
    description: str | None = None
    category: str | None = None
    severity: str | None = None


class GroundTruthCase(BaseModel):
    """Par de achados de ferramentas distintas avaliado manualmente no gabarito (ground truth)."""

    model_config = ConfigDict(extra="forbid")

    case_id: str
    target: str
    finding_a: FindingSelector
    finding_b: FindingSelector
    tools: list[str] = Field(default_factory=list)
    rule_ids: dict[str, str] = Field(default_factory=dict)
    finding_ids: list[str] = Field(default_factory=list)
    file_path: str = ""
    resources: list[str] = Field(default_factory=list)
    descriptions_and_evidence: dict[str, Any] = Field(default_factory=dict)
    decision: GroundTruthDecision
    expected_group: str = Field(
        description="Resultado esperado do agrupamento: MERGED (mesmo grupo), SEPARATE (grupos distintos) ou UNCERTAIN"
    )
    canonical_category: str | None = None
    justification: str = Field(
        min_length=10,
        description="Justificativa técnica objetiva baseada em recurso, atributo, condição de segurança, evidência e localização",
    )

    @model_validator(mode="after")
    def _populate_summary_fields(self) -> GroundTruthCase:
        if not self.tools:
            self.tools = sorted({self.finding_a.tool, self.finding_b.tool})
        if not self.rule_ids:
            self.rule_ids = {
                self.finding_a.tool: self.finding_a.rule_id,
                self.finding_b.tool: self.finding_b.rule_id,
            }
        if not self.finding_ids:
            self.finding_ids = [
                fid for fid in (self.finding_a.finding_id, self.finding_b.finding_id) if fid
            ]
        if not self.file_path:
            self.file_path = self.finding_a.file_path or self.finding_b.file_path
        if not self.resources:
            self.resources = sorted(
                {r for r in (self.finding_a.resource, self.finding_b.resource) if r}
            )
        if not self.descriptions_and_evidence:
            self.descriptions_and_evidence = {
                self.finding_a.tool: {
                    "rule_id": self.finding_a.rule_id,
                    "start_line": self.finding_a.start_line,
                    "resource": self.finding_a.resource,
                    "title": self.finding_a.title,
                    "description": self.finding_a.description,
                    "category": self.finding_a.category,
                    "severity": self.finding_a.severity,
                },
                self.finding_b.tool: {
                    "rule_id": self.finding_b.rule_id,
                    "start_line": self.finding_b.start_line,
                    "resource": self.finding_b.resource,
                    "title": self.finding_b.title,
                    "description": self.finding_b.description,
                    "category": self.finding_b.category,
                    "severity": self.finding_b.severity,
                },
            }
        return self

    @property
    def tool_pair(self) -> tuple[str, str]:
        a, b = sorted((self.finding_a.tool, self.finding_b.tool))
        return (a, b)

    @property
    def tool_pair_key(self) -> str:
        a, b = self.tool_pair
        return f"{a}__{b}"


@dataclass(frozen=True)
class ConfusionMatrixMetrics:
    """Métricas de avaliação calculadas sobre um subconjunto de casos do gabarito."""

    n_total: int
    n_evaluated: int
    n_uncertain: int
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float | None
    recall: float | None
    f1: float | None

    @property
    def precision_display(self) -> str:
        return f"{self.precision:.4f}" if self.precision is not None else "N/A"

    @property
    def recall_display(self) -> str:
        return f"{self.recall:.4f}" if self.recall is not None else "N/A"

    @property
    def f1_display(self) -> str:
        return f"{self.f1:.4f}" if self.f1 is not None else "N/A"

    def to_dict(self) -> dict[str, Any]:
        return {
            "n_total": self.n_total,
            "n_evaluated": self.n_evaluated,
            "n_uncertain": self.n_uncertain,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": self.precision,
            "recall": self.recall,
            "f1": self.f1,
            "precision_display": self.precision_display,
            "recall_display": self.recall_display,
            "f1_display": self.f1_display,
        }


@dataclass(frozen=True)
class CaseEvaluationOutcome:
    """Resultado individual da avaliação de um caso do gabarito."""

    case: GroundTruthCase
    finding_id_a: str
    finding_id_b: str
    correlated_strict: bool
    correlated_relaxed: bool
    framework_relationship: str  # "MATCHED", "POSSIBLE_MATCH", "DISTINCT"
    criterion: str | None
    link_note: str | None
    strict_classification: str  # "TP", "FP", "FN", "TN", "UNCERTAIN"
    relaxed_classification: str  # "TP", "FP", "FN", "TN", "UNCERTAIN"


@dataclass(frozen=True)
class EvaluationReport:
    """Relatório completo de avaliação estratificada contra o gabarito manual."""

    mode: str  # "strict" ou "relaxed"
    overall: ConfusionMatrixMetrics
    by_target: dict[str, ConfusionMatrixMetrics]
    by_tool: dict[str, ConfusionMatrixMetrics]
    by_tool_pair: dict[str, ConfusionMatrixMetrics]
    by_category: dict[str, ConfusionMatrixMetrics]
    by_severity: dict[str, ConfusionMatrixMetrics]
    outcomes: list[CaseEvaluationOutcome]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "overall": self.overall.to_dict(),
            "by_target": {k: v.to_dict() for k, v in sorted(self.by_target.items())},
            "by_tool": {k: v.to_dict() for k, v in sorted(self.by_tool.items())},
            "by_tool_pair": {k: v.to_dict() for k, v in sorted(self.by_tool_pair.items())},
            "by_category": {k: v.to_dict() for k, v in sorted(self.by_category.items())},
            "by_severity": {k: v.to_dict() for k, v in sorted(self.by_severity.items())},
            "outcomes": [
                {
                    "case_id": o.case.case_id,
                    "target": o.case.target,
                    "tool_pair": o.case.tool_pair_key,
                    "decision": o.case.decision.value,
                    "finding_id_a": o.finding_id_a,
                    "finding_id_b": o.finding_id_b,
                    "framework_relationship": o.framework_relationship,
                    "criterion": o.criterion,
                    "link_note": o.link_note,
                    "strict_classification": o.strict_classification,
                    "relaxed_classification": o.relaxed_classification,
                }
                for o in self.outcomes
            ],
        }


def compute_confusion_metrics(
    classifications: list[str],
) -> ConfusionMatrixMetrics:
    """Calcula TP, FP, FN, TN, Precisão, Revocação e F1 a partir de rótulos de resultado.

    Se ``TP + FP == 0``, ``precision`` é ``None`` (exibido como ``"N/A"``).
    Se ``TP + FN == 0``, ``recall`` é ``None`` (exibido como ``"N/A"``).
    Se ``precision`` ou ``recall`` for ``None`` ou sua soma for zero, ``f1`` é ``None``.
    Casos ``UNCERTAIN`` são contabilizados em ``n_uncertain`` e excluídos de ``n_evaluated``.
    """
    tp = sum(1 for c in classifications if c == "TP")
    fp = sum(1 for c in classifications if c == "FP")
    fn = sum(1 for c in classifications if c == "FN")
    tn = sum(1 for c in classifications if c == "TN")
    n_uncertain = sum(1 for c in classifications if c == "UNCERTAIN")
    n_total = len(classifications)
    n_evaluated = tp + fp + fn + tn

    precision: float | None = tp / (tp + fp) if (tp + fp) > 0 else None
    recall: float | None = tp / (tp + fn) if (tp + fn) > 0 else None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1: float | None = 2.0 * precision * recall / (precision + recall)
    else:
        f1 = None

    return ConfusionMatrixMetrics(
        n_total=n_total,
        n_evaluated=n_evaluated,
        n_uncertain=n_uncertain,
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def resolve_selector(selector: FindingSelector, findings: list[Finding]) -> Finding:
    """Localiza o ``Finding`` correspondente ao ``FindingSelector`` na lista de achados do alvo."""
    if selector.finding_id:
        for f in findings:
            if f.finding_id == selector.finding_id:
                return f
    candidates = [
        f
        for f in findings
        if f.tool.value == selector.tool
        and f.rule_id == selector.rule_id
        and (f.file_path or "") == selector.file_path
        and (selector.start_line is None or f.start_line == selector.start_line)
        and (selector.resource is None or f.resource == selector.resource)
    ]
    if not candidates:
        raise KeyError(
            f"Achado não encontrado para seletor: tool={selector.tool}, rule_id={selector.rule_id}, "
            f"file_path={selector.file_path}, start_line={selector.start_line}, resource={selector.resource}"
        )
    return candidates[0]


def _classify_pair(decision: GroundTruthDecision, correlated: bool) -> str:
    if decision is GroundTruthDecision.UNCERTAIN:
        return "UNCERTAIN"
    if decision is GroundTruthDecision.SAME_ISSUE:
        return "TP" if correlated else "FN"
    return "FP" if correlated else "TN"


def evaluate_ground_truth(
    cases: list[GroundTruthCase],
    target_data: dict[str, tuple[list[Finding], CorrelationResult]],
    *,
    mode: str = "strict",
) -> EvaluationReport:
    """Avalia o resultado da correlação em múltiplos alvos contra uma lista de ``GroundTruthCase``.

    Parameters
    ----------
    cases:
        Casos rotulados manualmente (``SAME_ISSUE``, ``DIFFERENT_ISSUE``, ``UNCERTAIN``).
    target_data:
        Mapeamento ``{target_label: (findings, correlation_result)}``.
    mode:
        ``"strict"`` (cenário ``possible_not_merged``) considera correlacionados apenas achados
        agrupados no mesmo ``ConsolidatedFinding`` com ``state == MATCHED``.
        ``"relaxed"`` (cenário ``possible_merged``) considera correlacionados achados agrupados
        no mesmo ``ConsolidatedFinding`` com ``state in (MATCHED, POSSIBLE_MATCH)``.
    """
    if mode not in ("strict", "relaxed"):
        raise ValueError(f"Modo inválido: {mode!r}; use 'strict' ou 'relaxed'")

    group_by_finding: dict[str, dict[str, ConsolidatedFinding]] = {}
    link_by_pair: dict[str, dict[tuple[str, str], tuple[str, str, str | None]]] = {}

    for target, (_findings, corr) in target_data.items():
        gf: dict[str, ConsolidatedFinding] = {}
        for g in corr.groups:
            for fid in g.member_ids:
                gf[fid] = g
        group_by_finding[target] = gf

        lp: dict[tuple[str, str], tuple[str, str, str | None]] = {}
        for lnk in corr.links:
            pair_key = (lnk.a_id, lnk.b_id) if lnk.a_id <= lnk.b_id else (lnk.b_id, lnk.a_id)
            lp[pair_key] = (lnk.state.value, lnk.criterion, lnk.note)
        link_by_pair[target] = lp

    outcomes: list[CaseEvaluationOutcome] = []
    for case in cases:
        if case.target not in target_data:
            raise KeyError(f"Alvo {case.target!r} do caso {case.case_id!r} não está presente em target_data")
        findings, _corr = target_data[case.target]
        fa = resolve_selector(case.finding_a, findings)
        fb = resolve_selector(case.finding_b, findings)
        gf = group_by_finding[case.target]
        lp = link_by_pair[case.target]

        ga = gf.get(fa.finding_id)
        gb = gf.get(fb.finding_id)
        same_group = ga is not None and gb is not None and ga.consolidated_id == gb.consolidated_id
        pkey = (fa.finding_id, fb.finding_id) if fa.finding_id <= fb.finding_id else (fb.finding_id, fa.finding_id)
        link_info = lp.get(pkey)

        correlated_strict = bool(same_group and ga is not None and ga.state is CorrelationState.MATCHED)
        correlated_relaxed = bool(
            same_group and ga is not None and ga.state in (CorrelationState.MATCHED, CorrelationState.POSSIBLE_MATCH)
        )

        if correlated_strict:
            rel = CorrelationState.MATCHED.value
        elif correlated_relaxed:
            rel = CorrelationState.POSSIBLE_MATCH.value
        else:
            rel = CorrelationState.DISTINCT.value

        criterion = link_info[1] if link_info is not None else (ga.criterion if same_group and ga is not None else None)
        link_note = link_info[2] if link_info is not None else None
        strict_cls = _classify_pair(case.decision, correlated_strict)
        relaxed_cls = _classify_pair(case.decision, correlated_relaxed)

        outcomes.append(
            CaseEvaluationOutcome(
                case=case,
                finding_id_a=fa.finding_id,
                finding_id_b=fb.finding_id,
                correlated_strict=correlated_strict,
                correlated_relaxed=correlated_relaxed,
                framework_relationship=rel,
                criterion=criterion,
                link_note=link_note,
                strict_classification=strict_cls,
                relaxed_classification=relaxed_cls,
            )
        )

    def _cls(o: CaseEvaluationOutcome) -> str:
        return o.strict_classification if mode == "strict" else o.relaxed_classification

    overall = compute_confusion_metrics([_cls(o) for o in outcomes])

    targets = sorted({o.case.target for o in outcomes})
    by_target = {
        t: compute_confusion_metrics([_cls(o) for o in outcomes if o.case.target == t])
        for t in targets
    }

    tools = sorted({t for o in outcomes for t in o.case.tool_pair})
    by_tool = {
        t: compute_confusion_metrics([_cls(o) for o in outcomes if t in o.case.tool_pair])
        for t in tools
    }

    tool_pairs = sorted({o.case.tool_pair_key for o in outcomes})
    by_tool_pair = {
        tp_key: compute_confusion_metrics([_cls(o) for o in outcomes if o.case.tool_pair_key == tp_key])
        for tp_key in tool_pairs
    }

    categories = sorted({o.case.canonical_category or "uncategorized" for o in outcomes})
    by_category = {
        cat: compute_confusion_metrics(
            [_cls(o) for o in outcomes if (o.case.canonical_category or "uncategorized") == cat]
        )
        for cat in categories
    }

    finding_sev: dict[tuple[str, str], str] = {
        (t, f.finding_id): f.severity.value for t, (fl, _) in target_data.items() for f in fl
    }
    severities = sorted(
        {
            s
            for o in outcomes
            for s in (
                finding_sev.get((o.case.target, o.finding_id_a), "UNKNOWN"),
                finding_sev.get((o.case.target, o.finding_id_b), "UNKNOWN"),
            )
        }
    )
    by_severity = {
        sev: compute_confusion_metrics(
            [
                _cls(o)
                for o in outcomes
                if sev
                in (
                    finding_sev.get((o.case.target, o.finding_id_a), "UNKNOWN"),
                    finding_sev.get((o.case.target, o.finding_id_b), "UNKNOWN"),
                )
            ]
        )
        for sev in severities
    }

    return EvaluationReport(
        mode=mode,
        overall=overall,
        by_target=by_target,
        by_tool=by_tool,
        by_tool_pair=by_tool_pair,
        by_category=by_category,
        by_severity=by_severity,
        outcomes=outcomes,
    )


def save_ground_truth_json(cases: list[GroundTruthCase], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "description": (
            "Amostra rotulada manualmente (ground truth) para avaliação empírica de Precisão, "
            "Revocação e F1-score da correlação entre Checkov, tfsec, KICS e Terrascan nos alvos "
            "terraform/azure, terraform/aws e terraform/gcp do TerraGoat."
        ),
        "n_cases": len(cases),
        "decision_counts": {
            d.value: sum(1 for c in cases if c.decision is d) for d in GroundTruthDecision
        },
        "cases": [c.model_dump(mode="json") for c in cases],
    }
    p.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def load_ground_truth_json(path: str | Path) -> list[GroundTruthCase]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    raw_cases = data["cases"] if isinstance(data, dict) and "cases" in data else data
    return [GroundTruthCase.model_validate(item) for item in raw_cases]


def save_ground_truth_csv(cases: list[GroundTruthCase], path: str | Path) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "case_id",
        "target",
        "tools",
        "rule_ids",
        "finding_ids",
        "file_path",
        "resources",
        "tool_a",
        "rule_id_a",
        "finding_id_a",
        "start_line_a",
        "resource_a",
        "description_a",
        "tool_b",
        "rule_id_b",
        "finding_id_b",
        "start_line_b",
        "resource_b",
        "description_b",
        "decision",
        "expected_group",
        "canonical_category",
        "justification",
    ]
    with p.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for c in cases:
            writer.writerow(
                {
                    "case_id": c.case_id,
                    "target": c.target,
                    "tools": ",".join(c.tools),
                    "rule_ids": json.dumps(c.rule_ids, ensure_ascii=False),
                    "finding_ids": ",".join(c.finding_ids),
                    "file_path": c.file_path,
                    "resources": ",".join(c.resources),
                    "tool_a": c.finding_a.tool,
                    "rule_id_a": c.finding_a.rule_id,
                    "finding_id_a": c.finding_a.finding_id or "",
                    "start_line_a": c.finding_a.start_line if c.finding_a.start_line is not None else "",
                    "resource_a": c.finding_a.resource or "",
                    "description_a": c.finding_a.description or c.finding_a.title or "",
                    "tool_b": c.finding_b.tool,
                    "rule_id_b": c.finding_b.rule_id,
                    "finding_id_b": c.finding_b.finding_id or "",
                    "start_line_b": c.finding_b.start_line if c.finding_b.start_line is not None else "",
                    "resource_b": c.finding_b.resource or "",
                    "description_b": c.finding_b.description or c.finding_b.title or "",
                    "decision": c.decision.value,
                    "expected_group": c.expected_group,
                    "canonical_category": c.canonical_category or "",
                    "justification": c.justification,
                }
            )
    return p
