"""Achado consolidado: grupo de ``Finding`` com estado de correlação e justificativa.

Apenas o esquema é definido aqui; o motor de correlação é implementado na Etapa 4.
"""
from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tfsa.model.severity import Severity, Tool


class CorrelationState(StrEnum):
    MATCHED = "MATCHED"
    POSSIBLE_MATCH = "POSSIBLE_MATCH"
    DISTINCT = "DISTINCT"


class Signal(BaseModel):
    """Um sinal avaliado pela correlação (confirma, contradiz ou indisponível)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    outcome: bool | None = Field(None, description="True=confirma, False=contradiz, None=dado indisponível")
    detail: str | None = None


class ConsolidatedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    consolidated_id: str = Field(..., pattern=r"^cf-[0-9a-f]{12}$")
    state: CorrelationState
    member_ids: list[str] = Field(..., min_length=1, description="finding_id de todos os registros de origem")
    tools: list[Tool] = Field(..., min_length=1)
    criterion: str = Field(..., description="Regra determinística que produziu o agrupamento")
    confidence: float | None = Field(None, ge=0.0, le=1.0)
    signals: list[Signal] = Field(default_factory=list)
    justification: str
    severity_by_tool: dict[Tool, Severity] = Field(default_factory=dict)
    scope: Literal["cross_tool", "intra_tool_duplicate"] = Field(
        "cross_tool", description="intra_tool_duplicate: duplicatas exatas de UMA ferramenta (1 ferramenta, >= 2 registros)"
    )
    intra_tool_duplicates: list[str] = Field(default_factory=list, description="finding_id dos registros colapsados como duplicata exata")

    @model_validator(mode="after")
    def _invariants(self) -> ConsolidatedFinding:
        if len(set(self.member_ids)) != len(self.member_ids):
            raise ValueError("member_ids duplicados")
        if len(set(self.tools)) != len(self.tools):
            raise ValueError("tools duplicadas")
        if self.scope == "intra_tool_duplicate":
            if self.state is not CorrelationState.MATCHED or len(self.tools) != 1 or len(self.member_ids) < 2:
                raise ValueError("intra_tool_duplicate exige MATCHED, 1 ferramenta e >= 2 registros")
            return self
        if self.state is CorrelationState.DISTINCT:
            if len(self.member_ids) != 1:
                raise ValueError("DISTINCT deve conter exatamente um registro")
        else:
            if len(self.member_ids) < 2 or len(self.tools) < 2:
                raise ValueError(f"{self.state} exige >= 2 registros de >= 2 ferramentas distintas")
            if self.confidence is None:
                raise ValueError(f"{self.state} exige confiança explícita")
        return self


class PairLink(BaseModel):
    """Evidência entre dois achados de ferramentas diferentes (somente vínculos não-DISTINCT são listados)."""

    model_config = ConfigDict(extra="forbid")

    link_id: str = Field(..., pattern=r"^lk-[0-9a-f]{12}$")
    a_id: str
    b_id: str
    a_tool: Tool
    b_tool: Tool
    state: CorrelationState
    criterion: str
    confidence: float = Field(..., ge=0.0, le=1.0, description="Ordinal heurística; NÃO é probabilidade calibrada")
    signals: list[Signal] = Field(default_factory=list)
    group_id: str | None = Field(None, description="Grupo consolidado em que o vínculo foi usado/está contido, se houver")
    note: str | None = None

    @model_validator(mode="after")
    def _pair(self) -> PairLink:
        if self.state is CorrelationState.DISTINCT:
            raise ValueError("PairLink não representa DISTINCT")
        if self.a_tool == self.b_tool:
            raise ValueError("vínculo exige ferramentas diferentes")
        return self
