"""Orquestrador + adaptadores + normalizadores com EXECUTÁVEIS FALSOS (dublês) em subprocessos reais.

Os dublês servem as fixtures reais (checkov/tfsec/kics) com os caminhos trocados pelo alvo do teste.
Isto valida a integração e o tratamento de erros; NÃO é execução das ferramentas reais (ver tests/e2e).
"""
import json
import os
import subprocess
from pathlib import Path

import pytest

from helpers import make_fake_exe, make_target
from tfsa.config import ConfigError, Settings
from tfsa.model.run import AnalyzerId as A
from tfsa.model.run import RunStatus
from tfsa.orchestration import Orchestrator, TargetError
from tfsa.orchestration.orchestrator import RunDirExistsError

from fake_tools import CHECKOV, KICS, TERRAFORM, TERRASCAN_HANG, TFSEC


@pytest.fixture
def env(tmp_path):
    repo = tmp_path / "repo"
    target = make_target(tmp_path)
    bins = tmp_path / "bin"
    bins.mkdir()
    exes = {
        A.CHECKOV: make_fake_exe(bins, "checkov", CHECKOV), A.TFSEC: make_fake_exe(bins, "tfsec", TFSEC),
        A.KICS: make_fake_exe(bins, "kics", KICS), A.TERRASCAN: make_fake_exe(bins, "terrascan", TERRASCAN_HANG),
        A.TERRAFORM_VALIDATE: make_fake_exe(bins, "terraform", TERRAFORM),
    }
    queries = tmp_path / "queries"
    queries.mkdir()
    s = Settings(repo_path=repo, targets=["terraform/azure"], output_dir=tmp_path / "reports")
    for aid, exe in exes.items():
        s.analyzers[aid] = s.analyzer(aid).model_copy(update={"executable": str(exe), "timeout_seconds": 60})
    s.analyzers[A.TERRASCAN] = s.analyzers[A.TERRASCAN].model_copy(update={"timeout_seconds": 1.5})
    s.analyzers[A.KICS] = s.analyzers[A.KICS].model_copy(update={"options": {"queries_path": str(queries)}})
    return s, target, tmp_path


def by_tool(result):
    return {r.analyzer: r for r in result.records}


def test_full_run_states_counts_layout_and_manifest(env, monkeypatch):
    s, target, tmp = env
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "x")
    monkeypatch.setenv("BC_API_KEY", "y")
    monkeypatch.setenv("FAKE_TF_LOG", str(tmp / "tf.log"))
    res = Orchestrator(s).run(run_id="t1")
    r = by_tool(res)
    assert {k: v.status for k, v in r.items()} == {
        A.CHECKOV: RunStatus.OK_WITH_FINDINGS, A.TFSEC: RunStatus.OK_WITH_FINDINGS, A.KICS: RunStatus.OK_WITH_FINDINGS,
        A.TERRASCAN: RunStatus.TIMEOUT, A.TERRAFORM_VALIDATE: RunStatus.OK_WITH_FINDINGS,
    }
    assert (r[A.CHECKOV].n_findings, r[A.TFSEC].n_findings, r[A.KICS].n_findings) == (175, 86, 93)
    assert r[A.TERRASCAN].duration_seconds < 20 and r[A.TERRASCAN].steps[0].timed_out
    # Terraform Validate: diagnósticos separados dos achados de segurança
    assert (r[A.TERRAFORM_VALIDATE].n_diagnostics, r[A.TERRAFORM_VALIDATE].n_findings) == (3, 0)
    assert len(res.findings) == 175 + 86 + 93 and len(res.diagnostics) == 3
    assert all(f.file_path and "/" not in f.file_path for f in res.findings) and all(not rec.warnings for rec in res.records)
    # layout por execução/alvo/ferramenta
    base = res.run_dir / "terraform_azure"
    for a in A:
        assert (base / a.value / "record.json").is_file() and (base / a.value / "normalized.json").is_file()
    assert (base / "checkov" / "raw" / "results_json.json").is_file() and (base / "terrascan" / "logs" / "scan.stderr.txt").is_file()
    # credenciais não chegam às ferramentas
    assert json.loads((base / "checkov" / "raw" / "env_seen.txt").read_text()) == []
    # manifesto: hashes batem com o disco; todos os 5 registrados
    m = json.loads(res.manifest_path.read_text())
    assert m["run_id"] == "t1" and len(m["runs"]) == 5 and m["status_counts"] == {"OK_WITH_FINDINGS": 4, "TIMEOUT": 1}
    for run in m["runs"]:
        for rf in run["report_files"]:
            import hashlib
            assert hashlib.sha256((res.run_dir / rf["path"]).read_bytes()).hexdigest() == rf["sha256"]
    assert [f["path"] for f in m["targets"][0]["terraform_files"]] == ["main.tf"]
    # Terraform: só version/init/validate foram chamados; alvo intocado
    calls = [ln.split()[0] for ln in (tmp / "tf.log").read_text().splitlines()]
    assert set(calls) <= {"version", "init", "validate"} and not (target / ".terraform").exists()
    # normalized.json: achados válidos e rastreáveis ao relatório preservado
    nz = json.loads((base / "tfsec" / "normalized.json").read_text())
    assert len(nz["findings"]) == 86 and nz["findings"][0]["source_ref"]["report_file"] == "terraform_azure/tfsec/raw/tfsec.json"


def test_unavailable_tool_does_not_block_others(env):
    s, *_ = env
    s.analyzers[A.TFSEC] = s.analyzers[A.TFSEC].model_copy(update={"executable": "/nonexistent/tfsec"})
    r = by_tool(Orchestrator(s).run(analyzers=["checkov", "tfsec", "kics"], run_id="t2"))
    assert r[A.TFSEC].status is RunStatus.UNAVAILABLE and r[A.CHECKOV].status.is_ok and r[A.KICS].status.is_ok


def test_adapter_exception_is_isolated_and_recorded(env, monkeypatch):
    s, *_ = env
    orch = Orchestrator(s)

    def boom(*a, **k):
        raise RuntimeError("bug simulado")

    monkeypatch.setattr(orch.adapters[A.TFSEC], "run", boom)
    res = orch.run(analyzers=["checkov", "tfsec", "kics"], run_id="t3")
    r = by_tool(res)
    assert r[A.TFSEC].status is RunStatus.EXEC_ERROR and "RuntimeError: bug simulado" in r[A.TFSEC].status_reason
    assert r[A.CHECKOV].status.is_ok and r[A.KICS].status.is_ok
    assert "bug simulado" in (res.run_dir / "terraform_azure" / "tfsec" / "logs" / "internal_error.txt").read_text()


def test_tool_selection_and_disabled_in_config(env):
    s, *_ = env
    s.analyzers[A.KICS] = s.analyzers[A.KICS].model_copy(update={"enabled": False})
    orch = Orchestrator(s)
    res = orch.run(analyzers=["checkov"], run_id="a")
    assert [r.analyzer for r in res.records] == [A.CHECKOV]
    res = orch.run(run_id="b")  # padrão: habilitadas na configuração
    assert A.KICS not in {r.analyzer for r in res.records} and json.loads(res.manifest_path.read_text())["analyzers_disabled_in_config"] == ["kics"]
    res = orch.run(analyzers=["kics"], run_id="c")  # seleção explícita prevalece sobre 'enabled'
    assert [r.analyzer for r in res.records] == [A.KICS]
    with pytest.raises(ConfigError):
        orch.run(analyzers=["inexistente"], run_id="d")


def test_explicit_target_and_multiple_targets(env):
    s, target, tmp = env
    second = make_target(tmp, "azure2")
    res = Orchestrator(s).run(analyzers=["tfsec"], targets=[target, second], run_id="m")
    assert sorted(p.name for p in res.run_dir.iterdir() if p.is_dir()) == ["terraform_azure", "terraform_azure2"]
    assert {r.target for r in res.records} == {"terraform/azure", "terraform/azure2"}


def test_invalid_targets_and_run_ids(env, tmp_path):
    s, target, tmp = env
    orch = Orchestrator(s)
    with pytest.raises(TargetError):
        orch.run(targets=["nao/existe"], run_id="x")
    empty = tmp / "empty"
    empty.mkdir()
    with pytest.raises(TargetError):
        orch.run(targets=[empty], run_id="x")
    with pytest.raises(ConfigError):
        orch.run(run_id="../fuga")
    orch.run(analyzers=["tfsec"], run_id="dup")
    with pytest.raises(RunDirExistsError):
        orch.run(analyzers=["tfsec"], run_id="dup")


def test_manifest_records_git_commit_when_repo(env):
    s, target, tmp = env
    git = lambda *a: subprocess.run(["git", "-C", str(tmp / "repo"), "-c", "user.email=t@t", "-c", "user.name=t", *a], check=True, capture_output=True)  # noqa: E731
    git("init", "-q")
    git("add", ".")
    git("commit", "-q", "-m", "x")
    m = json.loads(Orchestrator(s).run(analyzers=["tfsec"], run_id="g").manifest_path.read_text())
    assert len(m["targets"][0]["git_commit"]) == 40 and m["targets"][0]["git_dirty"] is False
    (target / "extra.tf").write_text("# novo\n")
    m = json.loads(Orchestrator(s).run(analyzers=["tfsec"], run_id="g2").manifest_path.read_text())
    assert m["targets"][0]["git_dirty"] is True


def test_manifest_without_git_has_null_commit(env):
    s, *_ = env
    m = json.loads(Orchestrator(s).run(analyzers=["tfsec"], run_id="ng").manifest_path.read_text())
    assert m["targets"][0]["git_commit"] is None and m["targets"][0]["git_dirty"] is None


def test_detect_tools(env):
    s, *_ = env
    s.analyzers[A.CHECKOV] = s.analyzers[A.CHECKOV].model_copy(update={"executable": "/nonexistent"})
    st = {t.analyzer: t for t in Orchestrator(s).detect_tools()}
    assert not st[A.CHECKOV].available and st[A.CHECKOV].version is None
    assert st[A.TFSEC].version == "1.28.14" and st[A.KICS].version == "2.1.20" and st[A.TERRAFORM_VALIDATE].version == "1.9.5"
