"""Configuração central (validada). Nada de valores fixos espalhados pelo código."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from tfsa.model.run import AnalyzerId


class ConfigError(Exception):
    pass


class AnalyzerConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    executable: str | None = Field(None, description="Nome ou caminho do executável; padrão: nome da ferramenta no PATH")
    timeout_seconds: float = Field(300.0, gt=0)
    version_timeout_seconds: float = Field(30.0, gt=0)
    extra_args: list[str] = Field(default_factory=list)
    options: dict[str, Any] = Field(default_factory=dict)


DEFAULT_GENERIC_TOKENS = [
    "ensure", "ensures", "enabled", "enable", "disabled", "disable", "configured", "configuration", "configure",
    "setting", "settings", "default", "should", "using", "used", "use", "allow", "allows", "allowed",
    "azure", "azurerm", "resource", "resources", "also",
]


class CorrelationConfig(BaseModel):
    """Parâmetros da correlação. São escolhas metodológicas do projeto, não verdades validadas."""

    model_config = ConfigDict(extra="forbid")

    topic_min_shared_tokens: int = Field(2, ge=1, description="Tokens informativos compartilhados para haver evidência temática")
    stem_prefix_len: int = Field(5, ge=3, description="Radical por prefixo: tokens maiores são truncados a N caracteres")
    min_token_length: int = Field(3, ge=2)
    narrow_span_max_lines: int = Field(5, ge=1, description="Intervalo 'estreito' (específico a um atributo/bloco curto)")
    context_df_min_units: int = Field(4, ge=2, description="Recurso com pelo menos N achados: ativa o filtro de tokens ubíquos")
    context_df_ratio: float = Field(0.5, gt=0, le=1, description="Token presente em >= esta fração dos achados do recurso vira contexto")
    min_title_words: int = Field(3, ge=1, description="Palavras mínimas para que a igualdade de título de regra seja evidência")
    generic_tokens: list[str] = Field(default_factory=lambda: list(DEFAULT_GENERIC_TOKENS))
    extra_stopwords: list[str] = Field(default_factory=list)


_CAT_SEP_RE = re.compile(r"[\s_\-/&]+")

DEFAULT_CATEGORY_EQUIVALENCES: dict[str, dict[str, str]] = {
    "kics": {
        "Observability": "observability_and_logging",
        "Access Control": "access_control_and_iam",
        "Encryption": "encryption_and_data_protection",
        "Networking and Firewall": "network_and_infrastructure_security",
        "Backup": "backup_and_resilience",
        "Availability": "backup_and_resilience",
        "Best Practices": "configuration_and_best_practices",
        "Insecure Configurations": "configuration_and_best_practices",
        "Insecure Defaults": "configuration_and_best_practices",
        "Resource Management": "configuration_and_best_practices",
        "Secret Management": "secrets_management",
        "Passwords and Secrets": "secrets_management",
    },
    "terrascan": {
        "Logging and Monitoring": "observability_and_logging",
        "Identity and Access Management": "access_control_and_iam",
        "Data Protection": "encryption_and_data_protection",
        "Infrastructure Security": "network_and_infrastructure_security",
        "Resilience": "backup_and_resilience",
        "Security Best Practices": "configuration_and_best_practices",
        "Compliance Validation": "configuration_and_best_practices",
        "Configuration and Vulnerability Management": "configuration_and_best_practices",
    },
    "checkov": {
        "LOGGING": "observability_and_logging",
        "IAM": "access_control_and_iam",
        "ENCRYPTION": "encryption_and_data_protection",
        "NETWORKING": "network_and_infrastructure_security",
        "BACKUP_AND_RECOVERY": "backup_and_resilience",
        "GENERAL_SECURITY": "configuration_and_best_practices",
        "CONVENTION": "configuration_and_best_practices",
        "SECRETS": "secrets_management",
    },
}


def normalize_category_key(raw: str | None) -> str | None:
    """Normaliza chave de categoria (minúsculas, espaços e separadores ``_ - / &`` colapsados)."""
    if not isinstance(raw, str):
        return None
    cleaned = _CAT_SEP_RE.sub(" ", raw.strip().lower()).strip()
    return cleaned or None


class MetricsConfig(BaseModel):
    """Política de comparabilidade de categorias.

    Categorias de ferramentas diferentes só são comparáveis se houver mapeamento explícito para um rótulo
    canônico comum: ``category_equivalences: {ferramenta: {categoria_original: rótulo_canônico}}``.
    Sem mapeamento, a divergência de categoria é indefinida (nunca zero).
    """

    model_config = ConfigDict(extra="forbid")

    category_equivalences: dict[str, dict[str, str]] = Field(default_factory=dict)

    def resolve_category(self, tool: str, raw_category: str | None) -> str | None:
        """Resolve ``raw_category`` da ferramenta ``tool`` para o rótulo canônico (insensível a caixa/separadores)."""
        norm_cat = normalize_category_key(raw_category)
        if norm_cat is None:
            return None
        tool_map = self.category_equivalences.get(tool.strip().lower()) or self.category_equivalences.get(tool) or {}
        for orig_key, canonical in tool_map.items():
            if normalize_category_key(orig_key) == norm_cat:
                c = canonical.strip() if isinstance(canonical, str) else ""
                return c or None
        return None


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    repo_path: Path | None = Field(None, description="Clone local do TerraGoat")
    targets: list[str] = Field(default_factory=lambda: ["terraform/azure"], description="Diretórios Terraform, relativos a repo_path")
    output_dir: Path = Path("reports")
    max_output_bytes: int = Field(5_000_000, gt=0, description="Limite de stdout/stderr lido por processo")
    max_report_bytes: int = Field(100_000_000, gt=0, description="Limite de tamanho de relatório carregado")
    analyzers: dict[AnalyzerId, AnalyzerConfig] = Field(default_factory=dict)
    correlation: CorrelationConfig = Field(default_factory=CorrelationConfig)
    metrics: MetricsConfig = Field(default_factory=MetricsConfig)

    def analyzer(self, analyzer_id: AnalyzerId) -> AnalyzerConfig:
        return self.analyzers.get(analyzer_id) or AnalyzerConfig()


def load_settings(path: str | Path | None = None, overrides: dict[str, Any] | None = None) -> Settings:
    data: dict[str, Any] = {}
    if path is not None:
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"arquivo de configuração não encontrado: {p}")
        try:
            loaded = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"YAML inválido em {p}: {exc}") from exc
        if not isinstance(loaded, dict):
            raise ConfigError(f"{p}: o conteúdo deve ser um mapeamento")
        data = loaded
    data.update({k: v for k, v in (overrides or {}).items() if v is not None})
    try:
        return Settings.model_validate(data)
    except Exception as exc:  # pydantic.ValidationError
        raise ConfigError(f"configuração inválida: {exc}") from exc
