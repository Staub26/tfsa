"""Execução segura de processos externos.

* ``subprocess.run`` com lista de argumentos e ``shell=False`` (sem concatenar comandos);
* stdin fechado, timeout, captura de stdout/stderr com limite de leitura;
* variáveis de ambiente de nuvem/credenciais removidas do ambiente do processo filho;
* recusa de subcomandos do Terraform que criam/alteram/removem recursos.

Limitações documentadas: em timeout, apenas o processo filho direto é morto (netos podem
sobreviver); a saída é gravada em arquivo temporário e apenas os primeiros
``max_output_bytes`` são lidos, mas o arquivo temporário em disco não é limitado.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

# Prefixos removidos do ambiente dos processos filhos (credenciais/contas de nuvem, upload do Checkov).
SENSITIVE_ENV_PREFIXES = (
    "AWS_", "AZURE_", "ARM_", "GOOGLE_", "GCP_", "CLOUDSDK_", "TF_TOKEN_", "TF_VAR_",
    "BC_", "PRISMA_", "GITHUB_TOKEN", "GH_TOKEN",
)
FORCED_ENV = {"TF_IN_AUTOMATION": "1", "TF_INPUT": "0", "CHECKPOINT_DISABLE": "1", "NO_COLOR": "1"}

# Subcomandos do Terraform/OpenTofu que NUNCA podem ser executados por este framework.
FORBIDDEN_TERRAFORM_ARGS = frozenset(
    {"apply", "destroy", "plan", "import", "refresh", "taint", "untaint", "state", "force-unlock", "login", "console"}
)
_TERRAFORM_NAMES = {"terraform", "terraform.exe", "tofu", "tofu.exe"}


class UnsafeCommandError(Exception):
    """Comando recusado por poder provisionar/alterar recursos reais."""


def build_env(base: Mapping[str, str] | None = None, extra: Mapping[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in (os.environ if base is None else base).items() if not k.startswith(SENSITIVE_ENV_PREFIXES)}
    env.update(FORCED_ENV)
    env.update(extra or {})
    return env


def assert_safe_command(args: Sequence[str]) -> None:
    if os.path.basename(args[0]).lower() in _TERRAFORM_NAMES:
        bad = [a for a in args[1:] if a in FORBIDDEN_TERRAFORM_ARGS]
        if bad:
            raise UnsafeCommandError(f"comando Terraform recusado (subcomando proibido): {bad[0]}")


@dataclass
class ProcessResult:
    args: list[str]
    cwd: str | None
    returncode: int | None  # None: não iniciou ou estourou o timeout; negativo: encerrado por sinal
    stdout: bytes
    stderr: bytes
    duration_seconds: float
    started_at: datetime
    timed_out: bool = False
    spawn_error: str | None = None
    stdout_truncated: bool = False
    stderr_truncated: bool = False

    @property
    def stdout_text(self) -> str:
        return self.stdout.decode("utf-8", errors="replace")

    @property
    def stderr_text(self) -> str:
        return self.stderr.decode("utf-8", errors="replace")


def _read_limited(fh, limit: int) -> tuple[bytes, bool]:
    fh.seek(0)
    data = fh.read(limit + 1)
    return data[:limit], len(data) > limit


def run_process(
    args: Sequence[str],
    *,
    cwd: str | Path | None = None,
    timeout: float,
    max_output_bytes: int = 5_000_000,
    env: Mapping[str, str] | None = None,
) -> ProcessResult:
    """Executa ``args`` sem shell. Nunca levanta por falha do processo; reporta no resultado."""
    if isinstance(args, str | bytes) or not args or not all(isinstance(a, str) for a in args):
        raise TypeError("args deve ser uma lista não vazia de str (sem shell)")
    args = list(args)
    assert_safe_command(args)
    started = datetime.now(UTC)
    t0 = time.monotonic()
    rc: int | None = None
    timed_out = False
    spawn_error: str | None = None
    with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
        try:
            cp = subprocess.run(  # noqa: S603 - lista de argumentos, shell=False
                args,
                cwd=str(cwd) if cwd is not None else None,
                env=dict(env) if env is not None else build_env(),
                stdin=subprocess.DEVNULL,
                stdout=fo,
                stderr=fe,
                timeout=timeout,
                shell=False,
                check=False,
                start_new_session=True,
            )
            rc = cp.returncode
        except subprocess.TimeoutExpired:
            timed_out = True
        except OSError as exc:
            spawn_error = f"{type(exc).__name__}: {exc}"
        duration = time.monotonic() - t0
        out, out_trunc = _read_limited(fo, max_output_bytes)
        err, err_trunc = _read_limited(fe, max_output_bytes)
    return ProcessResult(
        args=args,
        cwd=str(cwd) if cwd is not None else None,
        returncode=rc,
        stdout=out,
        stderr=err,
        duration_seconds=duration,
        started_at=started,
        timed_out=timed_out,
        spawn_error=spawn_error,
        stdout_truncated=out_trunc,
        stderr_truncated=err_trunc,
    )
