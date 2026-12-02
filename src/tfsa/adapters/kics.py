"""Adaptador do KICS (verificado com 2.1.20).

Códigos: 0 = sem resultados; 20/30/40/50 = resultados (INFO/LOW/MEDIUM/HIGH, docs oficiais);
126 = erro do motor (verificado: caminho/queries inexistentes). O código 60 (CRITICAL) não foi
verificado: com relatório válido, apenas gera aviso. As queries NÃO vêm no binário: exigem
``options.queries_path`` ou a variável KICS_QUERIES_PATH; sem isso o estado é UNAVAILABLE.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, ClassVar

from tfsa.adapters.base import Adapter, ParsedReport, Step
from tfsa.adapters.runner import ProcessResult
from tfsa.model.run import AnalyzerId
from tfsa.normalization.common import NormalizationContext
from tfsa.normalization.kics import normalize


def _n(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


class KicsAdapter(Adapter):
    analyzer = AnalyzerId.KICS
    default_executable = "kics"
    version_args: ClassVar[list[str]] = ["version"]
    report_name = "results.json"
    result_exit_codes = frozenset({0, 20, 30, 40, 50})
    found_exit_codes = frozenset({20, 30, 40, 50})

    def queries_path(self) -> str | None:
        return self.config.options.get("queries_path") or os.environ.get("KICS_QUERIES_PATH")

    def prerequisites(self) -> str | None:
        q = self.queries_path()
        if not q:
            return "caminho das queries do KICS não configurado (options.queries_path ou KICS_QUERIES_PATH)"
        if not Path(q).is_dir():
            return f"diretório de queries do KICS não existe: {q}"
        return None

    def build_steps(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> list[Step]:
        args = [
            executable, "scan", "-p", str(target), "-q", str(self.queries_path()),
            "-o", str(raw_dir), "--output-name", "results", "--report-formats", "json", "--no-progress",
            *self.config.extra_args,
        ]
        return [Step("scan", args, out_dir, self.config.timeout_seconds)]

    def parse(self, report: Any, ctx: NormalizationContext, process: ProcessResult) -> ParsedReport:
        res = normalize(report, ctx)
        issues: list[str] = []
        failed, qfail = _n(report.get("files_failed_to_scan")), _n(report.get("queries_failed_to_execute"))
        if failed:
            issues.append(f"KICS: {failed} arquivo(s) não analisado(s)")
        if qfail:
            issues.append(f"KICS: {qfail} query(ies) falharam ao executar")
        parsed_files = _n(report.get("files_parsed"))
        if parsed_files == 0:
            issues.append("KICS: nenhum arquivo foi interpretado (files_parsed=0)")
        return ParsedReport.from_normalization(res, issues, inconclusive=parsed_files == 0 and not res.findings)
