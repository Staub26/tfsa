"""Escala canônica de severidade e mapeamento explícito por ferramenta.

Regras (ver docs/severity-mapping.md):
* A severidade original é sempre preservada no achado; aqui só se calcula a normalizada.
* Ausência de severidade ou valor sem correspondência segura => UNKNOWN (nunca LOW/INFO).
* Mesmo nome de severidade em ferramentas diferentes NÃO implica impacto equivalente.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


# Ordem de gravidade para ordenação (UNKNOWN fica fora da escala ordinal).
SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
    Severity.UNKNOWN: 0,
}


class Tool(StrEnum):
    CHECKOV = "checkov"
    TFSEC = "tfsec"
    KICS = "kics"
    TERRASCAN = "terrascan"


# Mapeamento explícito (chaves em maiúsculas). Valores ausentes aqui => UNKNOWN.
SEVERITY_MAP: dict[Tool, dict[str, Severity]] = {
    Tool.CHECKOV: {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "INFO": Severity.INFO,
    },
    Tool.TFSEC: {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    },
    Tool.KICS: {
        "CRITICAL": Severity.CRITICAL,
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
        "INFO": Severity.INFO,
        # Decisão metodológica documentada: TRACE é o nível mais baixo do KICS.
        "TRACE": Severity.INFO,
    },
    Tool.TERRASCAN: {
        "HIGH": Severity.HIGH,
        "MEDIUM": Severity.MEDIUM,
        "LOW": Severity.LOW,
    },
}

_NOTES: dict[tuple[Tool, str], str] = {
    (Tool.KICS, "TRACE"): "KICS TRACE mapeado para INFO por decisão metodológica do projeto",
}


@dataclass(frozen=True)
class SeverityResult:
    severity: Severity
    original: str | None
    mapped: bool
    note: str | None = None


def normalize_severity(tool: Tool, raw: object) -> SeverityResult:
    """Converte a severidade original de ``tool`` para a escala canônica."""
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return SeverityResult(Severity.UNKNOWN, None, False, "severidade ausente no relatório original")
    original = str(raw).strip()
    key = original.upper()
    target = SEVERITY_MAP[tool].get(key)
    if target is None:
        return SeverityResult(Severity.UNKNOWN, original, False, f"valor sem correspondência segura para {tool.value}")
    return SeverityResult(target, original, True, _NOTES.get((tool, key)))
