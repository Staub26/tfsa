"""Ambientes de execução para testes de relatório: dublês de ferramentas (subprocessos reais) servindo as fixtures."""
import pytest

from fake_tools import CHECKOV, KICS, TERRAFORM, TFSEC
from helpers import make_fake_exe, make_target
from tfsa.config import Settings
from tfsa.model.run import AnalyzerId as A
from tfsa.orchestration import Orchestrator


def build_settings(tmp_path, targets=("azure",)):
    for t in targets:
        make_target(tmp_path, t)
    bins = tmp_path / "bin"
    bins.mkdir(exist_ok=True)
    q = tmp_path / "queries"
    q.mkdir(exist_ok=True)
    s = Settings(repo_path=tmp_path / "repo", targets=[f"terraform/{t}" for t in targets], output_dir=tmp_path / "reports")
    exe = {A.CHECKOV: make_fake_exe(bins, "checkov", CHECKOV), A.TFSEC: make_fake_exe(bins, "tfsec", TFSEC), A.KICS: make_fake_exe(bins, "kics", KICS),
           A.TERRAFORM_VALIDATE: make_fake_exe(bins, "terraform", TERRAFORM)}
    for aid, p in exe.items():
        s.analyzers[aid] = s.analyzer(aid).model_copy(update={"executable": str(p), "timeout_seconds": 60})
    s.analyzers[A.KICS] = s.analyzers[A.KICS].model_copy(update={"options": {"queries_path": str(q)}})
    s.analyzers[A.TERRASCAN] = s.analyzer(A.TERRASCAN).model_copy(update={"executable": "/nonexistent/terrascan"})
    return s


@pytest.fixture
def run_env(tmp_path):
    s = build_settings(tmp_path)
    res = Orchestrator(s).run(run_id="r1")
    return s, res.run_dir, tmp_path / "repo" / "terraform" / "azure"


@pytest.fixture
def multi_env(tmp_path):
    s = build_settings(tmp_path, ("azure", "azure2"))
    res = Orchestrator(s).run(analyzers=["tfsec", "checkov"], run_id="m1")
    return s, res.run_dir
