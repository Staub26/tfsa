"""CLI: geração automática de relatório no scan e comando ``report`` (offline), com dublês de ferramentas."""
import json

import pytest
from typer.testing import CliRunner

from cli_env import make_cli_env  # noqa: F401
from tfsa.cli import app

runner = CliRunner()
SCAN = ["-t", "checkov", "-t", "tfsec", "-t", "kics"]


def scanned(make_cli_env, run_id="c1"):
    cfg, tmp = make_cli_env()
    r = runner.invoke(app, ["scan", "-c", str(cfg), "--run-id", run_id, *SCAN])
    assert r.exit_code == 0, r.output
    return cfg, tmp, tmp / "reports" / run_id


def test_scan_generates_report_and_prints_required_summary(make_cli_env):
    cfg, tmp = make_cli_env()
    r = runner.invoke(app, ["scan", "-c", str(cfg), "--run-id", "s1", *SCAN])
    assert r.exit_code == 0, r.output
    for needle in ("Ferramentas:", "versão 3.3.29", "versão 1.28.14", "versão 2.1.20", "Achados brutos: checkov=175, tfsec=86, kics=93", "Consolidados [possible_not_merged]: 319",
                   "confirmados=29 possíveis=43 distintos=195", "Severidade checkov: UNKNOWN=175", "Divergência de severidade: 3/6", "Integridade: passed", "Arquivos gerados:"):
        assert needle in r.output, needle
    d = tmp / "reports" / "s1" / "report" / "terraform_azure"
    assert sorted(p.name for p in d.iterdir()) == ["consolidated.json", "findings.csv", "report.html"]


def test_scan_no_report_flag(make_cli_env):
    cfg, tmp = make_cli_env()
    r = runner.invoke(app, ["scan", "-c", str(cfg), "--run-id", "n1", "--no-report", *SCAN])
    assert r.exit_code == 0 and not (tmp / "reports" / "n1" / "report").exists() and "Integridade" not in r.output


def test_report_command_regenerates_offline_by_run_id_and_by_path(make_cli_env, tmp_path):
    cfg, tmp, run_dir = scanned(make_cli_env)
    import shutil
    shutil.rmtree(run_dir / "report")
    r = runner.invoke(app, ["report", "c1", "-c", str(cfg), "--formats", "json,html"])
    assert r.exit_code == 0 and (run_dir / "report" / "terraform_azure" / "consolidated.json").is_file() and not (run_dir / "report" / "terraform_azure" / "findings.csv").exists()
    out = tmp_path / "custom"
    r = runner.invoke(app, ["report", str(run_dir), "-c", str(cfg), "-o", str(out), "--formats", "csv"])
    assert r.exit_code == 0 and [p.name for p in (out / "terraform_azure").iterdir()] == ["findings.csv"]


def test_report_command_does_not_need_the_tools(make_cli_env, monkeypatch):
    cfg, tmp, run_dir = scanned(make_cli_env)
    monkeypatch.setenv("PATH", "")  # sem ferramentas no PATH; o relatório é offline
    r = runner.invoke(app, ["report", "c1", "-c", str(cfg)])
    assert r.exit_code == 0 and "Integridade: passed" in r.output


@pytest.mark.parametrize("extra", [["--formats", "pdf"], ["--target", "terraform/nao-existe"]])
def test_report_command_user_errors_exit_2_without_traceback(make_cli_env, extra):
    cfg, tmp, _ = scanned(make_cli_env)
    r = runner.invoke(app, ["report", "c1", "-c", str(cfg), *extra])
    assert r.exit_code == 2 and "erro:" in r.output and "Traceback" not in r.output


def test_report_command_unknown_run_exits_2(make_cli_env):
    cfg, _ = make_cli_env()
    r = runner.invoke(app, ["report", "nao-existe", "-c", str(cfg)])
    assert r.exit_code == 2 and "manifest.json" in r.output


def test_strict_report_fails_on_integrity_failure(make_cli_env):
    cfg, tmp, run_dir = scanned(make_cli_env)
    ok = runner.invoke(app, ["report", "c1", "-c", str(cfg), "--strict"])
    p = run_dir / "terraform_azure" / "tfsec" / "raw" / "tfsec.json"
    p.write_bytes(p.read_bytes() + b"\n")
    bad = runner.invoke(app, ["report", "c1", "-c", str(cfg), "--strict"])
    loose = runner.invoke(app, ["report", "c1", "-c", str(cfg)])
    assert ok.exit_code == 0 and bad.exit_code == 1 and loose.exit_code == 0 and "Integridade: failed" in bad.output and "raw_report_hashes" in bad.output


def test_generated_json_is_the_auditable_artifact(make_cli_env):
    cfg, tmp, run_dir = scanned(make_cli_env)
    js = json.loads((run_dir / "report" / "terraform_azure" / "consolidated.json").read_text())
    assert js["schema_version"] == "1.0" and len(js["findings"]) == 354 and js["integrity"]["overall"] == "passed" and js["run"]["manifest_sha256"]
    assert all(t["status"] for t in js["tools"]) and "AUTENTICIDADE" in js["integrity"]["authenticity_note"]
