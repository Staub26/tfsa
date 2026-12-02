"""Adaptador do tfsec (verificado com v1.28.14; em modo de manutenção, migrando para o Trivy).

Convenção: 0 = sem achados; 1 = achados OU erro (ambíguo). Verificado: diretório inexistente e HCL
inválido => código 1 e NENHUM relatório. Por isso: relatório válido decide; sem relatório, código 1 => EXEC_ERROR.
``--no-module-downloads`` mantém a análise estática, sem rede.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from tfsa.adapters.base import Adapter, ParsedReport, Step
from tfsa.adapters.runner import ProcessResult
from tfsa.model.run import AnalyzerId
from tfsa.normalization.common import NormalizationContext
from tfsa.normalization.tfsec import normalize


class TfsecAdapter(Adapter):
    analyzer = AnalyzerId.TFSEC
    default_executable = "tfsec"
    report_name = "tfsec.json"
    result_exit_codes = frozenset({0})
    found_exit_codes = frozenset({1})
    ambiguous_exit_codes = frozenset({1})

    def build_steps(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> list[Step]:
        args = [executable, str(target), "--format", "json", "--out", str(raw_dir / self.report_name), "--no-color", "--no-module-downloads", *self.config.extra_args]
        return [Step("scan", args, out_dir, self.config.timeout_seconds)]

    def parse(self, report: Any, ctx: NormalizationContext, process: ProcessResult) -> ParsedReport:
        return ParsedReport.from_normalization(normalize(report, ctx))
