"""Adaptador do Terrascan v1.19.x (integração LEGADA: repositório arquivado).

Códigos (docs oficiais): 0 sem violações/erros; 1 entrada inválida; 3 violações; 4 erros sem violações;
5 erros e violações. O relatório é o stdout (``-o json``), preservado em raw/terrascan.json.
Comportamento observado em campo: em ambiente sem acesso a ``registry.terraform.io`` o Terrascan entra
em retry para resolver providers até o timeout (=> TIMEOUT); com acesso à rede (execução real sobre
TerraGoat ``terraform/azure``), concluiu com código 3 e 14 violações em ``results.violations[]``.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from tfsa.adapters.base import Adapter, ParsedReport, Step
from tfsa.adapters.runner import ProcessResult
from tfsa.model.run import AnalyzerId
from tfsa.normalization.common import NormalizationContext
from tfsa.normalization.terrascan import normalize


class TerrascanAdapter(Adapter):
    analyzer = AnalyzerId.TERRASCAN
    default_executable = "terrascan"
    version_args = ["version"]
    report_name = "terrascan.json"
    report_from_stdout = True
    result_exit_codes = frozenset({0, 3, 4, 5})
    found_exit_codes = frozenset({3, 5})

    def build_steps(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> list[Step]:
        args = [executable, "scan", "-i", "terraform", "-d", str(target), "-o", "json", *self.config.extra_args]
        return [Step("scan", args, out_dir, self.config.timeout_seconds)]

    def parse(self, report: Any, ctx: NormalizationContext, process: ProcessResult) -> ParsedReport:
        res = normalize(report, ctx)
        issues: list[str] = []
        inconclusive = False
        if process.returncode == 4:
            issues.append("Terrascan: scan com erros e sem violações (código 4)")
            inconclusive = True
        elif process.returncode == 5:
            issues.append("Terrascan: scan com erros e violações (código 5); resultados podem estar incompletos")
        return ParsedReport.from_normalization(res, issues, inconclusive)
