"""Adaptador do Terraform Validate.

Fluxo (sem provisionar nada; ``plan``/``apply``/``destroy`` são recusados pelo runner):
  1. copia o alvo para um diretório de trabalho ISOLADO (o clone não é modificado; sem .git/.terraform/state);
  2. ``terraform init -backend=false -input=false -no-color`` (baixa providers; precisa de rede);
  3. ``terraform validate -json -no-color``; o stdout JSON é o relatório.
Se o ``init`` falhar (p.ex. download de providers bloqueado) o ``validate`` NÃO é executado e o estado é
EXEC_ERROR (ou TIMEOUT), com a causa registrada. Resultados viram ``ConfigDiagnostic``, nunca ``Finding``.
Código de saída: 0 = válido; 1 = inválido OU erro. A documentação da HashiCorp manda tratar stdout não-JSON
como erro genérico; relatório JSON válido prevalece sobre o código.
"""
from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from tfsa.adapters.base import Adapter, ExecOutcome, ParsedReport, Step
from tfsa.adapters.runner import ProcessResult
from tfsa.model.run import AnalyzerId, RunStatus
from tfsa.normalization.common import NormalizationContext
from tfsa.normalization.terraform_validate import parse_validate

from tfsa.adapters.base import extract_version


def _int_or_none(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


class TerraformValidateAdapter(Adapter):
    analyzer = AnalyzerId.TERRAFORM_VALIDATE
    default_executable = "terraform"
    version_args = ["version", "-json"]
    report_name = "terraform_validate.json"
    report_from_stdout = True
    result_exit_codes = frozenset({0})
    found_exit_codes = frozenset({1})
    ambiguous_exit_codes = frozenset({1})

    def parse_version(self, res: ProcessResult) -> str | None:
        try:
            v = json.loads(res.stdout_text).get("terraform_version")
            if isinstance(v, str) and v:
                return v
        except (json.JSONDecodeError, AttributeError):
            pass
        return extract_version(res.stdout_text)

    def build_steps(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> list[Step]:
        wd = out_dir / "workdir"
        init_timeout = float(self.config.options.get("init_timeout_seconds") or 600)
        return [
            Step("init", [executable, "init", "-backend=false", "-input=false", "-no-color"], wd, init_timeout),
            Step("validate", [executable, "validate", "-json", "-no-color", *self.config.extra_args], wd, self.config.timeout_seconds),
        ]

    def execute(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> ExecOutcome:
        workdir = out_dir / "workdir"
        try:
            shutil.copytree(
                target, workdir,
                ignore=shutil.ignore_patterns(".git", ".terraform", "*.tfstate", "*.tfstate.*", "crash.log"),
            )
        except OSError as exc:
            return ExecOutcome([], None, RunStatus.EXEC_ERROR, f"falha ao preparar diretório de trabalho isolado: {exc}")
        try:
            init_step, validate_step = self.build_steps(executable, target, raw_dir, out_dir)
            done: list[tuple[Step, ProcessResult]] = []
            init = self.runner(init_step.args, cwd=init_step.cwd, timeout=init_step.timeout, max_output_bytes=self.max_output_bytes)
            done.append((init_step, init))
            if init.spawn_error or init.timed_out or init.returncode != 0:
                tail = next((ln for ln in reversed((init.stderr_text or init.stdout_text).splitlines()) if ln.strip()), "")[:200]
                if init.timed_out:
                    status, why = RunStatus.TIMEOUT, f"terraform init excedeu {init_step.timeout}s"
                else:
                    status = RunStatus.EXEC_ERROR
                    why = f"terraform init -backend=false falhou ({init.spawn_error or 'código ' + str(init.returncode)})"
                reason = f"{why}; validate não executado (causa comum: providers não puderam ser baixados). Última linha: {tail!r}"
                return ExecOutcome(done, None, status, reason)
            val = self.runner(validate_step.args, cwd=validate_step.cwd, timeout=validate_step.timeout, max_output_bytes=self.max_output_bytes)
            done.append((validate_step, val))
            return ExecOutcome(done, val)
        finally:
            if not self.config.options.get("keep_workdir", False):
                shutil.rmtree(workdir, ignore_errors=True)

    def parse(self, report: Any, ctx: NormalizationContext, process: ProcessResult) -> ParsedReport:
        # nomes de arquivo do 'validate' são relativos ao diretório de trabalho, espelho do alvo
        ctx = NormalizationContext(**{**ctx.__dict__, "base_dir": ctx.target_root})
        res = parse_validate(report, ctx)
        issues: list[str] = []
        errs = sum(1 for d in res.diagnostics if d.severity == "error")
        warns = sum(1 for d in res.diagnostics if d.severity == "warning")
        if res.valid is False and not res.diagnostics:
            issues.append("valid=false sem nenhum diagnóstico")
        ec = _int_or_none(report.get("error_count"))
        if ec is not None and ec != errs:
            issues.append(f"error_count={ec} difere dos diagnósticos de erro ({errs})")
        wc = _int_or_none(report.get("warning_count"))
        if wc is not None and wc != warns:
            issues.append(f"warning_count={wc} difere dos diagnósticos de aviso ({warns})")
        return ParsedReport(
            diagnostics=res.diagnostics, skipped=res.skipped, warnings=res.warnings, source_records=res.source_records,
            issues=issues, inconclusive=res.valid is False and not res.diagnostics,
        )

    def exit_code_notes(self, rc: int | None, n_items: int) -> list[str]:
        # 0 com avisos é legítimo; só sinalizamos códigos fora de {0,1}
        return [] if rc in (0, 1) else [f"código de saída inesperado ({rc}) com relatório válido; relatório prevaleceu"]
