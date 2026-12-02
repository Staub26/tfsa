"""Interface comum dos adaptadores e lógica de classificação de estado.

Política de classificação (docs/execution.md):
 1. executável/pré-requisito ausente            -> UNAVAILABLE
 2. falha ao iniciar / morto por sinal          -> EXEC_ERROR
 3. tempo limite excedido                       -> TIMEOUT
 4. relatório válido: tem PRECEDÊNCIA sobre o código de saída
      * sem registros e análise inconclusiva    -> EXEC_ERROR
      * sem registros normalizáveis             -> INVALID_REPORT
      * com registros / sem registros           -> OK_WITH_FINDINGS / OK_NO_FINDINGS
      * código de saída incoerente              -> apenas aviso
 5. sem relatório utilizável: o código decide
      * código que indica "execução concluída"  -> INVALID_REPORT
      * qualquer outro                          -> EXEC_ERROR
O código de saída nunca é usado isoladamente.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import shutil
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, ClassVar

from pydantic import ValidationError

from tfsa.adapters.runner import ProcessResult, run_process
from tfsa.config import AnalyzerConfig
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.run import AnalyzerId, ReportFile, RunStatus, StepRecord, ToolRunRecord
from tfsa.normalization.common import NormalizationContext, NormalizationResult, SkippedRecord
from tfsa.normalization.loader import ReportParseError, load_json_report

log = logging.getLogger("tfsa.adapters")
_VERSION_RE = re.compile(r"v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)")
MAX_RECORD_WARNINGS = 25


def extract_version(text: str) -> str | None:
    m = _VERSION_RE.search(text or "")
    return m.group(1) if m else None


@dataclass(frozen=True)
class Availability:
    available: bool
    executable: str | None
    reason: str | None = None


@dataclass(frozen=True)
class VersionInfo:
    version: str | None
    raw: str | None
    error: str | None = None


@dataclass
class Step:
    name: str
    args: list[str]
    cwd: Path
    timeout: float


@dataclass
class ExecOutcome:
    steps: list[tuple[Step, ProcessResult]]
    main: ProcessResult | None
    early_status: RunStatus | None = None
    early_reason: str | None = None


@dataclass
class ParsedReport:
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[ConfigDiagnostic] = field(default_factory=list)
    skipped: list[SkippedRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_records: int = 0
    issues: list[str] = field(default_factory=list)  # problemas de qualidade da análise
    inconclusive: bool = False  # "sem achados" não pode ser lido como "sem problemas"

    @classmethod
    def from_normalization(cls, res: NormalizationResult, issues: list[str] | None = None, inconclusive: bool = False):
        return cls(res.findings, [], res.skipped, res.warnings, res.source_records, issues or [], inconclusive)


@dataclass
class AdapterResult:
    record: ToolRunRecord
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[ConfigDiagnostic] = field(default_factory=list)
    skipped: list[SkippedRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class _Verdict:
    status: RunStatus
    reason: str | None
    outcome: ExecOutcome | None
    parsed: ParsedReport | None = None
    notes: list[str] = field(default_factory=list)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


_sha256 = sha256_file


class Adapter(ABC):
    analyzer: ClassVar[AnalyzerId]
    default_executable: ClassVar[str]
    version_args: ClassVar[list[str]] = ["--version"]
    report_name: ClassVar[str]  # nome do relatório principal dentro de raw/
    report_from_stdout: ClassVar[bool] = False
    result_exit_codes: ClassVar[frozenset[int]] = frozenset({0})  # "execução concluída" (com ou sem resultados)
    found_exit_codes: ClassVar[frozenset[int]] = frozenset()  # indicam "há resultados"
    ambiguous_exit_codes: ClassVar[frozenset[int]] = frozenset()  # tanto resultados quanto erro

    def __init__(
        self,
        config: AnalyzerConfig,
        *,
        max_output_bytes: int = 5_000_000,
        max_report_bytes: int = 100_000_000,
        runner: Callable[..., ProcessResult] = run_process,
        which: Callable[[str], str | None] = shutil.which,
    ):
        self.config = config
        self.max_output_bytes = max_output_bytes
        self.max_report_bytes = max_report_bytes
        self.runner = runner
        self.which = which

    # ---- disponibilidade e versão -------------------------------------------------
    def prerequisites(self) -> str | None:
        """Motivo pelo qual a ferramenta não pode rodar apesar de o executável existir (ou None)."""
        return None

    def check_available(self) -> Availability:
        name = self.config.executable or self.default_executable
        resolved = self.which(name)
        if resolved is None:
            return Availability(False, None, f"executável '{name}' não encontrado")
        reason = self.prerequisites()
        return Availability(False, resolved, reason) if reason else Availability(True, resolved)

    def parse_version(self, res: ProcessResult) -> str | None:
        return extract_version(res.stdout_text) or extract_version(res.stderr_text)

    def get_version(self, executable: str) -> VersionInfo:
        res = self.runner(
            [executable, *self.version_args],
            cwd=Path.cwd(),
            timeout=self.config.version_timeout_seconds,
            max_output_bytes=self.max_output_bytes,
        )
        raw = (res.stdout_text.strip() or res.stderr_text.strip())[:200] or None
        if res.spawn_error or res.timed_out or res.returncode != 0:
            why = res.spawn_error or ("timeout" if res.timed_out else f"código de saída {res.returncode}")
            return VersionInfo(None, raw, f"falha ao obter versão: {why}")
        version = self.parse_version(res)
        return VersionInfo(version, raw, None if version else "versão não reconhecida na saída")

    # ---- execução ----------------------------------------------------------------
    @abstractmethod
    def build_steps(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> list[Step]:
        """Comandos (listas de argumentos) a executar; o último é a análise."""

    def execute(self, executable: str, target: Path, raw_dir: Path, out_dir: Path) -> ExecOutcome:
        done: list[tuple[Step, ProcessResult]] = []
        for step in self.build_steps(executable, target, raw_dir, out_dir):
            res = self.runner(step.args, cwd=step.cwd, timeout=step.timeout, max_output_bytes=self.max_output_bytes)
            done.append((step, res))
        return ExecOutcome(done, done[-1][1] if done else None)

    def locate_report(self, raw_dir: Path, main: ProcessResult) -> Path | None:
        """Identifica o relatório produzido. Para ferramentas que escrevem em stdout, preserva o stdout bruto."""
        path = raw_dir / self.report_name
        if self.report_from_stdout:
            if not main.stdout:
                return None
            path.write_bytes(main.stdout)
        return path if path.is_file() else None

    @abstractmethod
    def parse(self, report: Any, ctx: NormalizationContext, process: ProcessResult) -> ParsedReport:
        """Converte o relatório (já carregado) para o modelo canônico."""

    def exit_code_notes(self, rc: int | None, n_items: int) -> list[str]:
        known = self.result_exit_codes | self.ambiguous_exit_codes | self.found_exit_codes
        if rc not in known:
            return [f"código de saída inesperado ({rc}) com relatório válido; relatório prevaleceu"]
        if rc == 0 and n_items > 0:
            return [f"código de saída 0, mas o relatório contém {n_items} registro(s)"]
        if rc in self.found_exit_codes and n_items == 0:
            return [f"código de saída {rc} indica resultados, mas o relatório não contém registros"]
        return []

    # ---- orquestração de um (alvo, analisador) -----------------------------------------
    def run(
        self,
        target: Path,
        out_dir: Path,
        run_dir: Path,
        *,
        target_label: str,
        run_id: str | None = None,
        executed_at: datetime | None = None,
    ) -> AdapterResult:
        started = _utcnow()
        t0 = time.monotonic()
        target = target.resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "raw").mkdir(exist_ok=True)
        avail = self.check_available()
        version = VersionInfo(None, None)
        if avail.available:
            version = self.get_version(avail.executable)  # type: ignore[arg-type]
            verdict = self._analyse(avail.executable, version, target, out_dir, run_dir, run_id, executed_at or started)  # type: ignore[arg-type]
        else:
            verdict = _Verdict(RunStatus.UNAVAILABLE, avail.reason, None)
        return self._finish(verdict, avail, version, target_label, out_dir, run_dir, started, t0=t0)

    def _analyse(self, exe, version, target, out_dir, run_dir, run_id, executed_at) -> _Verdict:
        raw_dir = out_dir / "raw"
        outcome = self.execute(exe, target, raw_dir, out_dir)
        self._write_logs(outcome, out_dir / "logs")
        if outcome.early_status is not None:
            return _Verdict(outcome.early_status, outcome.early_reason, outcome)
        main = outcome.main
        if main is None:
            return _Verdict(RunStatus.EXEC_ERROR, "nenhum comando foi executado", outcome)
        if main.spawn_error:
            return _Verdict(RunStatus.EXEC_ERROR, f"falha ao iniciar o processo: {main.spawn_error}", outcome)
        if main.timed_out:
            t = next((s.timeout for s, r in outcome.steps if r is main), None)
            return _Verdict(RunStatus.TIMEOUT, f"tempo limite excedido ({t}s); processo encerrado", outcome)
        rc = main.returncode
        if rc is not None and rc < 0:
            return _Verdict(RunStatus.EXEC_ERROR, f"processo encerrado pelo sinal {-rc}", outcome)

        problem: str | None = None
        parsed: ParsedReport | None = None
        report_path: Path | None = None
        try:
            if self.report_from_stdout and main.stdout_truncated:
                (raw_dir / self.report_name).write_bytes(main.stdout)
                raise ReportParseError("too_large", f"stdout excedeu max_output_bytes ({self.max_output_bytes}); relatório truncado")
            report_path = self.locate_report(raw_dir, main)
            if report_path is None:
                raise ReportParseError("missing", f"relatório '{self.report_name}' não foi produzido")
            doc = load_json_report(report_path, self.max_report_bytes)
            ctx = NormalizationContext(
                target_root=str(target),
                base_dir=str(out_dir),
                report_file=report_path.relative_to(run_dir).as_posix(),
                tool_version=version.version,
                run_id=run_id,
                executed_at=executed_at,
            )
            parsed = self.parse(doc, ctx, main)
        except ReportParseError as exc:
            problem = f"{exc.reason}: {exc}"
        except ValidationError as exc:
            problem = f"falha ao validar registros normalizados ({exc.error_count()} erro(s))"

        if parsed is None:
            if rc in self.result_exit_codes:
                return _Verdict(RunStatus.INVALID_REPORT, f"{problem}; código de saída {rc} indica execução concluída", outcome)
            return _Verdict(RunStatus.EXEC_ERROR, f"código de saída {rc} e relatório inutilizável ({problem})", outcome)

        n_items = len(parsed.findings) + len(parsed.diagnostics)
        notes = self.exit_code_notes(rc, n_items)
        if n_items == 0 and parsed.inconclusive:
            return _Verdict(RunStatus.EXEC_ERROR, "análise inconclusiva: " + "; ".join(parsed.issues), outcome, parsed, notes)
        if n_items == 0 and parsed.skipped:
            reasons = sorted({s.reason for s in parsed.skipped})
            return _Verdict(RunStatus.INVALID_REPORT, f"{len(parsed.skipped)} registro(s) sem normalização possível: {reasons}", outcome, parsed, notes)
        status = RunStatus.OK_WITH_FINDINGS if n_items else RunStatus.OK_NO_FINDINGS
        return _Verdict(status, None, outcome, parsed, notes)

    # ---- persistência ----------------------------------------------------------------
    def _write_logs(self, outcome: ExecOutcome, logs_dir: Path) -> None:
        logs_dir.mkdir(parents=True, exist_ok=True)
        for step, res in outcome.steps:
            (logs_dir / f"{step.name}.stdout.txt").write_bytes(res.stdout)
            (logs_dir / f"{step.name}.stderr.txt").write_bytes(res.stderr)

    def _finish(
        self, v: _Verdict, avail: Availability, version: VersionInfo, label: str, out_dir: Path, run_dir: Path, started: datetime, *, t0: float | None = None
    ) -> AdapterResult:
        steps: list[StepRecord] = []
        if v.outcome:
            for step, res in v.outcome.steps:
                steps.append(
                    StepRecord(
                        name=step.name,
                        command=res.args,
                        cwd=res.cwd,
                        started_at=res.started_at,
                        duration_seconds=round(res.duration_seconds, 3),
                        exit_code=res.returncode,
                        timed_out=res.timed_out,
                        spawn_error=res.spawn_error,
                        stdout_truncated=res.stdout_truncated,
                        stderr_truncated=res.stderr_truncated,
                        stdout_file=(out_dir / "logs" / f"{step.name}.stdout.txt").relative_to(run_dir).as_posix(),
                        stderr_file=(out_dir / "logs" / f"{step.name}.stderr.txt").relative_to(run_dir).as_posix(),
                    )
                )
        reports = [
            ReportFile(path=p.relative_to(run_dir).as_posix(), sha256=_sha256(p), size_bytes=p.stat().st_size)
            for p in sorted((out_dir / "raw").rglob("*"))
            if p.is_file()
        ]
        p = v.parsed
        all_warnings = (p.warnings if p else []) + v.notes
        if version.error and avail.available:
            all_warnings.append(version.error)
        shown = all_warnings[:MAX_RECORD_WARNINGS]
        if len(all_warnings) > MAX_RECORD_WARNINGS:
            shown.append(f"... e mais {len(all_warnings) - MAX_RECORD_WARNINGS} aviso(s); ver normalized.json")
        finished = _utcnow()
        record = ToolRunRecord(
            analyzer=self.analyzer,
            target=label,
            status=v.status,
            status_reason=v.reason,
            version=version.version,
            version_raw=version.raw,
            executable=avail.executable,
            steps=steps,
            report_files=reports,
            n_source_records=p.source_records if p else None,
            n_findings=len(p.findings) if p else None,
            n_diagnostics=len(p.diagnostics) if p else None,
            n_skipped=len(p.skipped) if p else None,
            issues=p.issues if p else [],
            warnings=shown,
            started_at=started,
            finished_at=finished,
            duration_seconds=round(time.monotonic() - t0, 3) if t0 is not None else round((finished - started).total_seconds(), 3),
        )
        result = AdapterResult(
            record, p.findings if p else [], p.diagnostics if p else [], p.skipped if p else [], all_warnings
        )
        write_result_files(result, out_dir)
        log.info("%s [%s]: %s", self.analyzer.value, label, v.status.value)
        return result


def write_result_files(result: AdapterResult, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "record.json").write_text(result.record.model_dump_json(indent=2), encoding="utf-8")
    normalized = {
        "analyzer": result.record.analyzer.value,
        "target": result.record.target,
        "status": result.record.status.value,
        "findings": [f.model_dump(mode="json") for f in result.findings],
        "diagnostics": [d.model_dump(mode="json") for d in result.diagnostics],
        "skipped": [{"pointer": s.pointer, "reason": s.reason} for s in result.skipped],
        "warnings": result.warnings,
    }
    (out_dir / "normalized.json").write_text(json.dumps(normalized, indent=2, ensure_ascii=False), encoding="utf-8")
