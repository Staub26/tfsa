"""Modelo de execução: estados, passos de processo e registro por (alvo, analisador)."""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class AnalyzerId(StrEnum):
    CHECKOV = "checkov"
    TFSEC = "tfsec"
    KICS = "kics"
    TERRASCAN = "terrascan"
    TERRAFORM_VALIDATE = "terraform_validate"

    @property
    def is_security_tool(self) -> bool:
        """Terraform Validate gera diagnósticos de configuração, não achados de segurança."""
        return self is not AnalyzerId.TERRAFORM_VALIDATE


class RunStatus(StrEnum):
    UNAVAILABLE = "UNAVAILABLE"  # executável ausente ou pré-requisito faltando; nada foi executado
    EXEC_ERROR = "EXEC_ERROR"  # processo falhou, foi morto, ou o resultado é inconclusivo
    TIMEOUT = "TIMEOUT"  # excedeu o tempo limite configurado
    INVALID_REPORT = "INVALID_REPORT"  # processo concluiu, mas o relatório falta/é inválido/inutilizável
    OK_WITH_FINDINGS = "OK_WITH_FINDINGS"
    OK_NO_FINDINGS = "OK_NO_FINDINGS"

    @property
    def is_ok(self) -> bool:
        return self in (RunStatus.OK_WITH_FINDINGS, RunStatus.OK_NO_FINDINGS)


class StepRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    command: list[str]
    cwd: str | None = None
    started_at: datetime
    duration_seconds: float
    exit_code: int | None = None
    timed_out: bool = False
    spawn_error: str | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    stdout_file: str | None = None
    stderr_file: str | None = None


class ReportFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., description="Relativo ao diretório da execução")
    sha256: str
    size_bytes: int


class ToolRunRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    analyzer: AnalyzerId
    target: str
    status: RunStatus
    status_reason: str | None = None
    version: str | None = None
    version_raw: str | None = None
    executable: str | None = None
    steps: list[StepRecord] = Field(default_factory=list)
    report_files: list[ReportFile] = Field(default_factory=list)
    n_source_records: int | None = None
    n_findings: int | None = None
    n_diagnostics: int | None = None
    n_skipped: int | None = None
    issues: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    started_at: datetime
    finished_at: datetime
    duration_seconds: float
