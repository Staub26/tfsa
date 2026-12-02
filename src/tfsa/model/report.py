"""Modelo do relatório consolidado (JSON auditável). Esquema em docs/schema/consolidated_report.schema.json."""
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from tfsa.model.consolidated import ConsolidatedFinding, PairLink
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.run import ToolRunRecord

SCHEMA_VERSION = "1.0"


class MetricStatus(StrEnum):
    COMPUTED = "computed"
    UNDEFINED = "undefined"  # os dados disponíveis não permitem calcular (denominador zero, severidade/categoria ausente...)
    NOT_APPLICABLE = "not_applicable"  # a ferramenta/etapa não foi executada com sucesso


class MetricValue(BaseModel):
    """Um valor de métrica. ``value`` é None se e somente se ``status != computed``: nunca se usa 0 para 'sem dados'."""

    model_config = ConfigDict(extra="forbid")

    key: dict[str, str] = Field(default_factory=dict)
    value: float | int | None = None
    numerator: float | int | None = None
    denominator: float | int | None = None
    status: MetricStatus
    reason: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> MetricValue:
        if self.status is MetricStatus.COMPUTED:
            if self.value is None:
                raise ValueError("métrica 'computed' exige value")
        else:
            if self.value is not None or self.numerator is not None:
                raise ValueError("métrica não calculada não pode ter value/numerator (nunca usar 0 para ausência)")
            if not self.reason:
                raise ValueError("métrica não calculada exige 'reason'")
        return self


class MetricDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    formula: str
    numerator: str
    denominator: str
    unit: str
    inclusion: str
    exclusion: str
    undefined_when: str
    limitations: str


class Metric(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str
    definition: MetricDefinition
    tools_considered: list[str] = Field(default_factory=list)
    values: list[MetricValue]


class IntegrityCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    description: str
    status: str = Field(..., pattern=r"^(passed|failed|not_applicable|not_checked)$")
    n_checked: int = 0
    n_failed: int = 0
    failures: list[str] = Field(default_factory=list, description="No máximo 20 exemplos")
    notes: str | None = None


class IntegrityReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    overall: str = Field(..., pattern=r"^(passed|passed_with_unchecked|failed)$")
    checks: list[IntegrityCheck]
    authenticity_note: str


class TargetInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str
    path: str
    git_commit: str | None = None
    git_dirty: bool | None = None
    terraform_files: list[dict[str, Any]] = Field(default_factory=list)


class RunInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    run_id: str
    framework_version_at_scan: str | None = None
    started_at: datetime
    finished_at: datetime
    manifest_path: str
    manifest_sha256: str
    environment: dict[str, str] = Field(default_factory=dict)
    analyzers_selected: list[str] = Field(default_factory=list)


class Methodology(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_config: dict[str, Any]
    criteria: list[dict[str, Any]]
    severity_mapping: dict[str, dict[str, str]]
    category_equivalences: dict[str, dict[str, str]]
    correlation_stats: dict[str, Any]
    limitations: list[str]
    authenticity_note: str


class ConsolidatedReport(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: str = SCHEMA_VERSION
    generated_at: datetime
    framework_version: str
    run: RunInfo
    target: TargetInfo
    tools: list[ToolRunRecord]
    findings: list[Finding]
    groups: list[ConsolidatedFinding]
    links: list[PairLink]
    diagnostics: list[ConfigDiagnostic]
    metrics: list[Metric]
    integrity: IntegrityReport
    methodology: Methodology
