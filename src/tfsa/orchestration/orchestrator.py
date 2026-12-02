"""Orquestrador: coordena adaptadores, diretórios de execução e metadados.

Sem regras específicas de ferramenta (ficam nos adaptadores). A falha, indisponibilidade ou
exceção de um adaptador nunca interrompe os demais.
"""
from __future__ import annotations

import logging
import platform
import re
import secrets
import sys
import traceback
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from tfsa import __version__
from tfsa.adapters import Adapter, build_adapters
from tfsa.adapters.base import AdapterResult, sha256_file as _sha256, write_result_files
from tfsa.adapters.runner import run_process
from tfsa.config import ConfigError, Settings
from tfsa.model.diagnostic import ConfigDiagnostic
from tfsa.model.finding import Finding
from tfsa.model.run import AnalyzerId, RunStatus, ToolRunRecord

log = logging.getLogger("tfsa.orchestrator")


def target_slug(label: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", label).strip("_") or "target"


class TargetError(ConfigError):
    pass


class RunDirExistsError(ConfigError):
    pass


@dataclass(frozen=True)
class Target:
    path: Path
    label: str
    slug: str


@dataclass(frozen=True)
class ToolStatus:
    analyzer: AnalyzerId
    enabled: bool
    available: bool
    executable: str | None
    version: str | None
    reason: str | None


@dataclass
class RunResult:
    run_id: str
    run_dir: Path
    manifest_path: Path
    started_at: datetime
    finished_at: datetime
    results: list[AdapterResult] = field(default_factory=list)

    @property
    def records(self) -> list[ToolRunRecord]:
        return [r.record for r in self.results]

    @property
    def findings(self) -> list[Finding]:
        return [f for r in self.results for f in r.findings]

    @property
    def diagnostics(self) -> list[ConfigDiagnostic]:
        return [d for r in self.results for d in r.diagnostics]

    def status_counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for rec in self.records:
            out[rec.status.value] = out.get(rec.status.value, 0) + 1
        return out


class Orchestrator:
    def __init__(
        self,
        settings: Settings,
        adapters: dict[AnalyzerId, Adapter] | None = None,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        self.settings = settings
        self.adapters = adapters if adapters is not None else build_adapters(settings)
        self.clock = clock

    # ---- detecção -------------------------------------------------------------------
    def detect_tools(self) -> list[ToolStatus]:
        out: list[ToolStatus] = []
        for aid in AnalyzerId:
            cfg = self.settings.analyzer(aid)
            ad = self.adapters[aid]
            av = ad.check_available()
            version = ad.get_version(av.executable).version if av.available and av.executable else None
            out.append(ToolStatus(aid, cfg.enabled, av.available, av.executable, version, av.reason))
        return out

    # ---- alvos ------------------------------------------------------------------------
    def resolve_targets(self, targets: Sequence[str | Path] | None = None) -> list[Target]:
        raw = list(targets) if targets else list(self.settings.targets)
        if not raw:
            raise TargetError("nenhum diretório alvo definido")
        repo = self.settings.repo_path.resolve() if self.settings.repo_path else None
        out: list[Target] = []
        for item in raw:
            p = Path(item)
            if not p.is_absolute():
                base = repo if (repo and not targets) or (repo and (repo / p).exists()) else Path.cwd()
                p = base / p
            p = p.resolve()
            if not p.is_dir():
                raise TargetError(f"alvo não é um diretório existente: {p}")
            if not any(".terraform" not in f.parts for f in p.rglob("*.tf")):
                raise TargetError(f"alvo não contém arquivos .tf: {p}")
            try:
                label = p.relative_to(repo).as_posix() if repo else p.as_posix()
            except ValueError:
                label = p.as_posix()
            out.append(Target(p, label, target_slug(label)))
        slugs = [t.slug for t in out]
        if len(slugs) != len(set(slugs)):
            raise TargetError("alvos duplicados")
        return out

    def _select(self, analyzers: Sequence[AnalyzerId | str] | None) -> list[AnalyzerId]:
        if analyzers:
            try:
                return list(dict.fromkeys(AnalyzerId(a) for a in analyzers))
            except ValueError as exc:
                raise ConfigError(f"ferramenta desconhecida: {exc}") from exc
        return [a for a in AnalyzerId if self.settings.analyzer(a).enabled]

    # ---- execução ---------------------------------------------------------------------
    def run(
        self,
        *,
        analyzers: Sequence[AnalyzerId | str] | None = None,
        targets: Sequence[str | Path] | None = None,
        run_id: str | None = None,
    ) -> RunResult:
        selected = self._select(analyzers)
        resolved = self.resolve_targets(targets)
        started = self.clock()
        run_id = run_id or f"{started.strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", run_id):
            raise ConfigError(f"run_id inválido: {run_id!r}")
        run_dir = (self.settings.output_dir / run_id).resolve()
        if run_dir.exists():
            raise RunDirExistsError(f"diretório de execução já existe: {run_dir}")
        run_dir.mkdir(parents=True)

        results: list[AdapterResult] = []
        for t in resolved:
            for aid in selected:
                out_dir = run_dir / t.slug / aid.value
                try:
                    res = self.adapters[aid].run(t.path, out_dir, run_dir, target_label=t.label, run_id=run_id, executed_at=started)
                except Exception as exc:  # noqa: BLE001 - isolar falhas de um adaptador
                    log.exception("falha interna no adaptador %s", aid.value)
                    res = self._crash_result(aid, t, out_dir, run_dir, exc)
                results.append(res)
        finished = self.clock()
        manifest = self._write_manifest(run_id, run_dir, started, finished, resolved, selected, results)
        return RunResult(run_id, run_dir, manifest, started, finished, results)

    def _crash_result(self, aid: AnalyzerId, t: Target, out_dir: Path, run_dir: Path, exc: Exception) -> AdapterResult:
        now = self.clock()
        (out_dir / "logs").mkdir(parents=True, exist_ok=True)
        (out_dir / "logs" / "internal_error.txt").write_text(traceback.format_exc(), encoding="utf-8")
        rec = ToolRunRecord(
            analyzer=aid, target=t.label, status=RunStatus.EXEC_ERROR,
            status_reason=f"erro interno do adaptador: {type(exc).__name__}: {exc}",
            started_at=now, finished_at=now, duration_seconds=0.0,
        )
        res = AdapterResult(rec)
        write_result_files(res, out_dir)
        return res

    # ---- manifesto ----------------------------------------------------------------------
    def _git(self, path: Path, *args: str) -> str | None:
        r = run_process(["git", "-C", str(path), *args], timeout=15, max_output_bytes=200_000)
        return r.stdout_text.strip() if r.returncode == 0 and not r.spawn_error else None

    def _write_manifest(self, run_id, run_dir, started, finished, targets, selected, results) -> Path:
        import json

        tgt: list[dict[str, Any]] = []
        for t in targets:
            commit = self._git(t.path, "rev-parse", "HEAD")
            status = self._git(t.path, "status", "--porcelain") if commit else None
            tgt.append(
                {
                    "label": t.label,
                    "path": str(t.path),
                    "git_commit": commit,
                    "git_dirty": bool(status) if status is not None else None,
                    "terraform_files": [
                        {"path": f.relative_to(t.path).as_posix(), "sha256": _sha256(f), "size_bytes": f.stat().st_size}
                        for f in sorted(t.path.rglob("*.tf"))
                        if ".terraform" not in f.parts
                    ],
                }
            )
        manifest = {
            "manifest_version": "0.1-etapa3",
            "run_id": run_id,
            "framework_version": __version__,
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "environment": {"python": sys.version.split()[0], "platform": platform.platform()},
            "settings": self.settings.model_dump(mode="json"),
            "analyzers_selected": [a.value for a in selected],
            "analyzers_disabled_in_config": [a.value for a in AnalyzerId if not self.settings.analyzer(a).enabled],
            "targets": tgt,
            "runs": [r.record.model_dump(mode="json") for r in results],
            "status_counts": {s.value: sum(1 for r in results if r.record.status is s) for s in RunStatus if any(r.record.status is s for r in results)},
        }
        path = run_dir / "manifest.json"
        path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        return path
