"""Diagnóstico de configuração (Terraform Validate), separado dos achados de segurança."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tfsa.model.finding import SourceRef


class ConfigDiagnostic(BaseModel):
    model_config = ConfigDict(extra="forbid")

    diagnostic_id: str = Field(..., pattern=r"^tfvalidate-[0-9a-f]{12}$")
    run_id: str | None = None
    severity: str = Field(..., description="Valor original do Terraform: 'error' ou 'warning'")
    summary: str
    detail: str | None = None
    file_path: str | None = None
    file_path_original: str | None = None
    start_line: int | None = Field(None, ge=1)
    end_line: int | None = Field(None, ge=1)
    source_ref: SourceRef

    @model_validator(mode="after")
    def _lines(self) -> ConfigDiagnostic:
        if self.end_line is not None and (self.start_line is None or self.end_line < self.start_line):
            raise ValueError("intervalo de linhas inválido")
        return self
