"""Carrega uma execução (diretório de run) e re-normaliza os relatórios BRUTOS preservados.

Os achados do relatório vêm da re-normalização dos arquivos em ``raw/`` (verificados por hash), não de
``normalized.json``; este último é comparado como verificação de integridade (reprodutibilidade).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from tfsa.adapters import ADAPTER_CLASSES
from tfsa.adapters.base import sha256_file
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.report import TargetInfo
from tfsa.model.run import AnalyzerId, ToolRunRecord
from tfsa.model.severity import Tool
from tfsa.normalization import NORMALIZERS
from tfsa.normalization.common import NormalizationContext, SkippedRecord
from tfsa.normalization.loader import ReportParseError, load_json_report
from tfsa.normalization.terraform_validate import parse_validate
from tfsa.orchestration.orchestrator import target_slug


class RunLoadError(Exception):
    pass


@dataclass
class LoadedTool:
    record: ToolRunRecord
    out_dir: Path
    raw_report_path: Path | None = None
    raw_doc: Any = None
    findings: list[Finding] = field(default_factory=list)
    diagnostics: list[ConfigDiagnostic] = field(default_factory=list)
    skipped: list[SkippedRecord] = field(default_factory=list)
    source_records: int | None = None
    normalized_json: dict | None = None
    load_error: str | None = None


@dataclass
class LoadedTarget:
    """Visão de UM alvo da execução (as correlações e métricas nunca misturam alvos)."""

    run_dir: Path
    target: TargetInfo
    tools: list[LoadedTool]


@dataclass
class LoadedRun:
    run_dir: Path
    manifest: dict
    manifest_sha256: str
    targets: dict[str, TargetInfo]
    tools: dict[str, list[LoadedTool]]

    def target(self, label: str) -> LoadedTarget:
        if label not in self.targets:
            raise RunLoadError(f"alvo desconhecido: {label!r}; disponíveis: {sorted(self.targets)}")
        return LoadedTarget(self.run_dir, self.targets[label], self.tools[label])


def load_run(run_dir: str | Path, max_report_bytes: int = 100_000_000) -> LoadedRun:
    run_dir = Path(run_dir)
    mpath = run_dir / "manifest.json"
    if not mpath.is_file():
        raise RunLoadError(f"manifest.json não encontrado em {run_dir}")
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
        runs = manifest["runs"]
        targets = {
            t["label"]: TargetInfo(**{k: t.get(k) for k in ("label", "path", "git_commit", "git_dirty") if k in t}, terraform_files=t.get("terraform_files", []))
            for t in manifest.get("targets", [])
        }
        started = datetime.fromisoformat(manifest["started_at"])
    except (json.JSONDecodeError, KeyError, ValueError, TypeError, ValidationError) as exc:
        raise RunLoadError(f"manifest.json inválido: {exc}") from exc
    tools: dict[str, list[LoadedTool]] = {label: [] for label in targets}
    for raw in runs:
        try:
            rec = ToolRunRecord.model_validate(raw)
        except ValidationError as exc:
            raise RunLoadError(f"registro de execução inválido no manifesto: {exc.error_count()} erro(s)") from exc
        if rec.target not in targets:
            raise RunLoadError(f"registro referencia alvo desconhecido: {rec.target}")
        out_dir = run_dir / target_slug(rec.target) / rec.analyzer.value
        lt = LoadedTool(record=rec, out_dir=out_dir)
        nj = out_dir / "normalized.json"
        if nj.is_file():
            try:
                lt.normalized_json = json.loads(nj.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                lt.load_error = "normalized.json inválido"
        if rec.status.is_ok:
            _load_tool(lt, run_dir, targets[rec.target], manifest["run_id"], started, max_report_bytes)
        tools[rec.target].append(lt)
    return LoadedRun(run_dir, manifest, sha256_file(mpath), targets, tools)


def _load_tool(lt: LoadedTool, run_dir: Path, target: TargetInfo, run_id: str, started: datetime, max_bytes: int) -> None:
    rec = lt.record
    name = ADAPTER_CLASSES[rec.analyzer].report_name
    rf = next((f for f in rec.report_files if f.path.endswith("/raw/" + name)), None)
    if rf is None:
        lt.load_error = f"relatório '{name}' não registrado no manifesto"
        return
    lt.raw_report_path = run_dir / rf.path
    try:
        lt.raw_doc = load_json_report(lt.raw_report_path, max_bytes)
    except ReportParseError as exc:
        lt.load_error = f"relatório bruto ilegível ({exc.reason}): {exc}"
        return
    base = rec.steps[-1].cwd if rec.steps and rec.steps[-1].cwd else str(lt.out_dir)
    ctx = NormalizationContext(target_root=target.path, base_dir=base, report_file=rf.path, tool_version=rec.version, run_id=run_id, executed_at=started)
    try:
        if rec.analyzer is AnalyzerId.TERRAFORM_VALIDATE:
            ctx.base_dir = target.path
            res = parse_validate(lt.raw_doc, ctx)
            lt.diagnostics, lt.skipped, lt.source_records = res.diagnostics, res.skipped, res.source_records
        else:
            res = NORMALIZERS[Tool(rec.analyzer.value)](lt.raw_doc, ctx)
            lt.findings, lt.skipped, lt.source_records = res.findings, res.skipped, res.source_records
    except (ReportParseError, ValidationError) as exc:
        lt.load_error = f"falha ao normalizar o relatório bruto: {exc}"
