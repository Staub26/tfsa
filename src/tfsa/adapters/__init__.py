"""Adaptadores: um por ferramenta, todos com a mesma interface (ver base.py)."""
from __future__ import annotations

from tfsa.adapters.base import Adapter
from tfsa.adapters.checkov import CheckovAdapter
from tfsa.adapters.kics import KicsAdapter
from tfsa.adapters.terraform_validate import TerraformValidateAdapter
from tfsa.adapters.terrascan import TerrascanAdapter
from tfsa.adapters.tfsec import TfsecAdapter
from tfsa.config import Settings
from tfsa.model.run import AnalyzerId

ADAPTER_CLASSES: dict[AnalyzerId, type[Adapter]] = {
    AnalyzerId.CHECKOV: CheckovAdapter,
    AnalyzerId.TFSEC: TfsecAdapter,
    AnalyzerId.KICS: KicsAdapter,
    AnalyzerId.TERRASCAN: TerrascanAdapter,
    AnalyzerId.TERRAFORM_VALIDATE: TerraformValidateAdapter,
}


def build_adapters(settings: Settings, **kwargs) -> dict[AnalyzerId, Adapter]:
    return {
        aid: cls(settings.analyzer(aid), max_output_bytes=settings.max_output_bytes, max_report_bytes=settings.max_report_bytes, **kwargs)
        for aid, cls in ADAPTER_CLASSES.items()
    }
