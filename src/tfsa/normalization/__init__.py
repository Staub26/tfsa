"""Normalizadores: relatório original (dict) -> modelo canônico."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tfsa.model.severity import Tool
from tfsa.normalization import checkov, kics, sarif, terrascan, tfsec
from tfsa.normalization.common import NormalizationContext, NormalizationResult

NORMALIZERS: dict[Tool, Callable[[Any, NormalizationContext], NormalizationResult]] = {
    Tool.CHECKOV: checkov.normalize,
    Tool.TFSEC: tfsec.normalize,
    Tool.KICS: kics.normalize,
    Tool.TERRASCAN: terrascan.normalize,
}

__all__ = ["NORMALIZERS", "NormalizationContext", "NormalizationResult", "sarif"]
