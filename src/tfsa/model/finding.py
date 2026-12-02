"""Modelo canônico de um achado normalizado (um registro por achado de ferramenta).

O estado de correlação e a lista de ferramentas ficam em ``ConsolidatedFinding``
(ver consolidated.py): o ``Finding`` é o registro de origem, nunca é alterado
nem descartado pela correlação.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from tfsa.model.severity import Severity, Tool


class SourceRef(BaseModel):
    """Referência rastreável ao registro no relatório original."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    report_file: str | None = Field(None, description="Caminho do relatório original preservado")
    pointer: str = Field(..., description="JSON Pointer (RFC 6901) do registro dentro do relatório")


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str = Field(..., pattern=r"^(checkov|tfsec|kics|terrascan)-[0-9a-f]{12}$")
    run_id: str | None = None
    executed_at: datetime | None = None

    tool: Tool
    tool_version: str | None = None
    rule_id: str = Field(..., min_length=1)
    rule_aliases: list[str] = Field(default_factory=list)
    title: str | None = None
    description: str | None = None

    severity_original: str | None = None
    severity: Severity
    severity_note: str | None = None

    category: str | None = None

    file_path: str | None = Field(None, description="Caminho normalizado, relativo ao diretório analisado quando possível")
    file_path_original: str | None = None
    start_line: int | None = Field(None, ge=1)
    end_line: int | None = Field(None, ge=1)
    resource: str | None = Field(None, description="Endereço Terraform tipo.nome, quando a ferramenta o informa")

    cwe: list[str] = Field(default_factory=list)
    other_ids: list[str] = Field(default_factory=list)
    remediation: str | None = None
    references: list[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    tool_fingerprint: str | None = None

    source_ref: SourceRef

    @field_validator("cwe")
    @classmethod
    def _cwe_format(cls, v: list[str]) -> list[str]:
        for item in v:
            if not re.fullmatch(r"CWE-\d+", item):
                raise ValueError(f"CWE inválido: {item!r}")
        return v

    @model_validator(mode="after")
    def _invariants(self) -> Finding:
        if self.end_line is not None and self.start_line is None:
            raise ValueError("end_line exige start_line")
        if self.end_line is not None and self.start_line is not None and self.end_line < self.start_line:
            raise ValueError("end_line < start_line")
        if self.severity_original is None and self.severity is not Severity.UNKNOWN:
            raise ValueError("severidade original ausente exige severity=UNKNOWN")
        return self


def make_finding_id(
    tool: Tool,
    rule_id: str,
    file_path: str | None,
    start_line: int | None,
    resource: str | None,
    pointer: str,
) -> str:
    """ID determinístico (reprodutível entre execuções sobre o mesmo relatório)."""
    raw = "\x1f".join([tool.value, rule_id, file_path or "", str(start_line or ""), resource or "", pointer])
    return f"{tool.value}-{hashlib.sha256(raw.encode()).hexdigest()[:12]}"
