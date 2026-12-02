"""CLI com executáveis falsos (dublês) em subprocessos reais."""
import json

import pytest
import yaml
from typer.testing import CliRunner

from cli_env import make_cli_env  # noqa: F401  (fixture definida em tests/cli_env.py)
from tfsa.cli import app

runner = CliRunner()


def test_list_tools(make_cli_env):
    cfg, _ = make_cli_env()
    r = runner.invoke(app, ["list-tools", "-c", str(cfg)])
    assert r.exit_code == 0
    assert "3.3.29" in r.output and "1.28.14" in r.output and "2.1.20" in r.output
    assert "terraform_validate" in r.output and "False" in r.output  # terraform ausente


def test_scan_prints_summary_and_exit_code_zero(make_cli_env):
    cfg, tmp = make_cli_env()
    r = runner.invoke(app, ["scan", "-c", str(cfg), "--run-id", "cli1", "-t", "checkov", "-t", "tfsec", "-t", "terraform_validate"])
    assert r.exit_code == 0, r.output
    for text in ("OK_WITH_FINDINGS", "UNAVAILABLE", "175", "86", "estados:", "manifesto:"):
        assert text in r.output
    assert (tmp / "reports" / "cli1" / "manifest.json").is_file()


def test_strict_exit_code(make_cli_env):
    cfg, _ = make_cli_env()
    ok = runner.invoke(app, ["scan", "-c", str(cfg), "--run-id", "s1", "-t", "tfsec", "--strict"])
    bad = runner.invoke(app, ["scan", "-c", str(cfg), "--run-id", "s2", "-t", "tfsec", "-t", "terraform_validate", "--strict"])
    assert ok.exit_code == 0 and bad.exit_code == 1


def test_validate_command_runs_only_terraform_validate(make_cli_env):
    cfg, tmp = make_cli_env()
    r = runner.invoke(app, ["validate", "-c", str(cfg), "--run-id", "v1"])
    assert r.exit_code == 0 and "terraform_validate" in r.output and "checkov" not in r.output
    assert [x["analyzer"] for x in json.loads((tmp / "reports" / "v1" / "manifest.json").read_text())["runs"]] == ["terraform_validate"]


@pytest.mark.parametrize("args", [["scan", "-t", "naoexiste"], ["scan", "--target", "nao/existe"], ["scan", "-c", "/nao/existe.yaml"]])
def test_config_errors_exit_2(make_cli_env, args):
    cfg, _ = make_cli_env()
    full = args if "-c" in args else args + ["-c", str(cfg)]
    r = runner.invoke(app, full)
    assert r.exit_code == 2 and "erro:" in r.output
