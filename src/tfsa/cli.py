"""CLI do framework: list-tools, scan, validate, report."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Optional

import typer

from tfsa import __version__
from tfsa.config import ConfigError, load_settings
from tfsa.model.run import AnalyzerId
from tfsa.orchestration import Orchestrator
from tfsa.reporting import FORMATS, ReportError, generate_reports, summarize

app = typer.Typer(no_args_is_help=True, add_completion=False, help="Padronização e agregação de resultados de análise de segurança para Terraform.")
DEFAULT_CONFIG = Path("config/default.yaml")


def _settings(config: Optional[Path], repo: Optional[Path], output: Optional[Path], targets: Optional[list[str]] = None):
    path = config or (DEFAULT_CONFIG if DEFAULT_CONFIG.is_file() else None)
    overrides: dict = {"repo_path": repo, "output_dir": output}
    if targets:
        overrides["targets"] = targets
    return load_settings(path, overrides)


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v")) -> None:
    logging.basicConfig(level=logging.INFO if verbose else logging.WARNING, format="%(levelname)s %(name)s: %(message)s")


@app.command("list-tools")
def list_tools(config: Optional[Path] = typer.Option(None, "--config", "-c")) -> None:
    """Mostra ferramentas detectadas, versões e disponibilidade."""
    try:
        orch = Orchestrator(_settings(config, None, None))
    except ConfigError as exc:
        typer.echo(f"erro: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"{'ferramenta':<20}{'habilitada':<12}{'disponível':<12}{'versão':<14}detalhe")
    for t in orch.detect_tools():
        typer.echo(f"{t.analyzer.value:<20}{str(t.enabled):<12}{str(t.available):<12}{(t.version or '-'):<14}{t.executable or t.reason or ''}" + (f" [{t.reason}]" if t.available is False and t.executable and t.reason else ""))


def _scan(config, repo, target, tool, output, run_id, strict, no_report=False) -> None:
    try:
        settings = _settings(config, repo, output, None)
        orch = Orchestrator(settings)
        result = orch.run(analyzers=tool, targets=target, run_id=run_id)
    except ConfigError as exc:
        typer.echo(f"erro: {exc}", err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"execução {result.run_id}")
    typer.echo(f"{'alvo':<20}{'ferramenta':<20}{'estado':<18}{'versão':<10}{'achados':<9}{'diag.':<7}{'tempo(s)':<9}")
    for r in result.records:
        typer.echo(
            f"{r.target:<20}{r.analyzer.value:<20}{r.status.value:<18}{(r.version or '-'):<10}"
            f"{('-' if r.n_findings is None else r.n_findings)!s:<9}{('-' if r.n_diagnostics is None else r.n_diagnostics)!s:<7}{r.duration_seconds:<9}"
        )
        if r.status_reason:
            typer.echo(f"    motivo: {r.status_reason}")
        for issue in r.issues:
            typer.echo(f"    aviso de qualidade: {issue}")
    typer.echo(f"estados: {result.status_counts()}")
    typer.echo(f"diretório: {result.run_dir}\nmanifesto: {result.manifest_path}")
    failed_integrity = False
    if not no_report:
        try:
            for g in generate_reports(result.run_dir, settings):
                typer.echo("\n".join(summarize(g)))
                failed_integrity |= g.report.integrity.overall == "failed"
        except (ReportError, ConfigError) as exc:
            typer.echo(f"erro ao gerar relatório: {exc}", err=True)
            raise typer.Exit(2) from exc
    if strict and (failed_integrity or any(not r.status.is_ok for r in result.records)):
        raise typer.Exit(1)


@app.command()
def scan(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    repo: Optional[Path] = typer.Option(None, "--repo", help="Clone local do TerraGoat"),
    target: Optional[list[str]] = typer.Option(None, "--target", help="Diretório Terraform (repetível); padrão: config"),
    tool: Optional[list[str]] = typer.Option(None, "--tool", "-t", help=f"Ferramenta (repetível): {', '.join(a.value for a in AnalyzerId)}"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    run_id: Optional[str] = typer.Option(None, "--run-id"),
    strict: bool = typer.Option(False, "--strict", help="Código de saída 1 se alguma análise não terminar em OK_* ou a integridade falhar"),
    no_report: bool = typer.Option(False, "--no-report", help="Não gerar o relatório consolidado ao final"),
) -> None:
    """Executa as análises estáticas (sem provisionar recursos) e gera o relatório consolidado."""
    _scan(config, repo, target, tool, output, run_id, strict, no_report)


@app.command()
def validate(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    repo: Optional[Path] = typer.Option(None, "--repo"),
    target: Optional[list[str]] = typer.Option(None, "--target"),
    output: Optional[Path] = typer.Option(None, "--output", "-o"),
    run_id: Optional[str] = typer.Option(None, "--run-id"),
    strict: bool = typer.Option(False, "--strict"),
) -> None:
    """Executa apenas o Terraform Validate (init -backend=false + validate)."""
    _scan(config, repo, target, [AnalyzerId.TERRAFORM_VALIDATE.value], output, run_id, strict)


@app.command()
def version() -> None:
    typer.echo(__version__)


@app.command()
def report(
    run: str = typer.Argument(..., help="Diretório da execução ou run_id (relativo a output_dir)"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    target: Optional[str] = typer.Option(None, "--target", help="Alvo (rótulo do manifesto); padrão: todos"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Diretório de saída; padrão: <execução>/report"),
    formats: str = typer.Option(",".join(FORMATS), "--formats", help="json,html,csv"),
    strict: bool = typer.Option(False, "--strict", help="Código de saída 1 se a integridade falhar"),
) -> None:
    """Gera (ou regenera) o relatório consolidado de uma execução existente, offline (não executa ferramentas)."""
    try:
        settings = _settings(config, None, None)
        run_dir = Path(run) if Path(run).is_dir() else settings.output_dir / run
        gens = generate_reports(run_dir, settings, target=target, formats=[f.strip() for f in formats.split(",") if f.strip()], out=output)
    except (ConfigError, ReportError) as exc:
        typer.echo(f"erro: {exc}", err=True)
        raise typer.Exit(2) from exc
    bad = False
    for g in gens:
        typer.echo("\n".join(summarize(g)))
        bad |= g.report.integrity.overall == "failed"
    if strict and bad:
        raise typer.Exit(1)
