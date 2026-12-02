"""Adaptador do Checkov (verificado com 3.3.29).

Convenção de saída: 0 = sem checks falhos; 1 = checks falhos; 2 = crash (``--no-fail-on-crash``).
Verificado experimentalmente: diretório inexistente => código 0 SEM relatório (=> INVALID_REPORT);
HCL inválido => código 0 e relatório com ``parsing_errors`` e nada avaliado (=> inconclusivo).
``--skip-download`` evita acesso à Prisma Cloud; chaves BC_*/PRISMA_* são removidas do ambiente.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

from tfsa.adapters.base import Adapter, ParsedReport, Step
from tfsa.adapters.runner import ProcessResult
from tfsa.model.run import AnalyzerId
from tfsa.normalization.checkov import normalize
from tfsa.normalization.common import NormalizationContext


def _int(v: Any) -> int:
    return v if isinstance(v, int) and not isinstance(v, bool) else 0


class CheckovAdapter(Adapter):
    analyzer = AnalyzerId.CHECKOV
    default_executable = "checkov"
    version_args: ClassVar[list[str]] = ["--version"]
    report_name = "results_json.json"
    result_exit_codes = frozenset({0, 1})
    found_exit_codes = frozenset({1})

    def build_steps(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> list[Step]:
        args = [executable, "-d", str(target), "-o", "json", "--output-file-path", str(raw_dir), "--quiet", "--skip-download", *self.config.extra_args]
        return [Step("scan", args, out_dir, self.config.timeout_seconds)]

    def parse(self, report: Any, ctx: NormalizationContext, process: ProcessResult) -> ParsedReport:
        res = normalize(report, ctx)
        blocks = report if isinstance(report, list) else [report]
        parsing = passed = 0
        issues: list[str] = []
        for b in blocks:
            s = b.get("summary") if isinstance(b, dict) else None
            if isinstance(s, dict):
                n = _int(s.get("parsing_errors"))
                parsing += n
                passed += _int(s.get("passed"))
                if n:
                    issues.append(f"Checkov[{b.get('check_type')}]: {n} arquivo(s) com erro de parsing")
        return ParsedReport.from_normalization(res, issues, inconclusive=bool(parsing and not passed and not res.findings))
