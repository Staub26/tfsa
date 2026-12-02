"""Auxiliares de teste. ATENÇÃO: FakeRunner/fake tools são DUBLÊS de teste, não execuções reais.

Os relatórios servidos por eles são as fixtures reais (checkov/tfsec/kics) ou sintéticas
(terrascan/terraform_validate); o que se testa é a classificação/integração, não a ferramenta.
"""
from __future__ import annotations

import stat
import sys
import textwrap
from datetime import UTC, datetime
from pathlib import Path

from conftest import FIXTURES, TARGET_ROOT
from tfsa.adapters.runner import ProcessResult

ORIG_ROOT = TARGET_ROOT
ORIG_KICS_REL = "../terragoat/terraform/azure"


def pr(rc=0, stdout=b"", stderr=b"", timed_out=False, spawn_error=None, stdout_truncated=False, args=None) -> ProcessResult:
    if isinstance(stdout, str):
        stdout = stdout.encode()
    if isinstance(stderr, str):
        stderr = stderr.encode()
    return ProcessResult(
        args=args or ["fake"], cwd=None, returncode=None if (timed_out or spawn_error) else rc,
        stdout=stdout, stderr=stderr, duration_seconds=0.01, started_at=datetime.now(UTC),
        timed_out=timed_out, spawn_error=spawn_error, stdout_truncated=stdout_truncated,
    )


class FakeRunner:
    """Substitui ``run_process``. ``handler(args) -> ProcessResult``; registra as chamadas."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[list[str]] = []

    def __call__(self, args, *, cwd=None, timeout=None, max_output_bytes=0, env=None):
        self.calls.append(list(args))
        res = self.handler(list(args))
        res.args = list(args)
        return res


def arg_after(args: list[str], flag: str) -> str:
    return args[args.index(flag) + 1]


def fixture_text(rel: str, target: Path) -> str:
    """Fixture real/sintética com os caminhos originais trocados pelo alvo do teste."""
    txt = (FIXTURES / rel).read_text(encoding="utf-8")
    return txt.replace(ORIG_ROOT, str(target)).replace(ORIG_KICS_REL, str(target))


def make_target(tmp_path: Path, name: str = "azure") -> Path:
    t = tmp_path / "repo" / "terraform" / name
    t.mkdir(parents=True, exist_ok=True)
    if not (t / "main.tf").exists():
        (t / "main.tf").write_text('resource "azurerm_resource_group" "rg" {\n  name = "x"\n}\n')
    return t


def make_fake_exe(directory: Path, name: str, body: str) -> Path:
    """Cria um executável Python (dublê de ferramenta) que roda em subprocesso real."""
    path = directory / name
    path.write_text(f"#!{sys.executable}\n" + textwrap.dedent(body))
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path
