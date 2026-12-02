"""Ponta a ponta com as FERRAMENTAS REAIS sobre um clone local do TerraGoat (somente análise estática).

Executa apenas se TERRAGOAT_PATH apontar para o clone. Variáveis opcionais:
  KICS_QUERIES_PATH   diretório assets/queries do KICS (sem ele, o KICS fica UNAVAILABLE e o teste o ignora)
Nenhuma credencial é necessária; nenhum recurso é provisionado.
"""
import json
import os
import shutil
from collections import Counter
from pathlib import Path

import pytest

from conftest import TARGET_ROOT, load_fixture
from tfsa.config import Settings
from tfsa.model.run import AnalyzerId as A
from tfsa.model.run import RunStatus
from tfsa.normalization import NORMALIZERS
from tfsa.normalization.common import NormalizationContext
from tfsa.model.severity import Tool
from tfsa.orchestration import Orchestrator

pytestmark = pytest.mark.e2e
REPO = os.environ.get("TERRAGOAT_PATH")
FIXTURE_COMMIT = "729f8da62c6a85ce4af5ad3d123de97776d954c4"
pytest.importorskip("yaml")
if not REPO or not Path(REPO, "terraform", "azure").is_dir():
    pytest.skip("TERRAGOAT_PATH não definido (clone local do TerraGoat)", allow_module_level=True)

KEY = lambda f: (f["rule_id"], f["file_path"], f["start_line"], f["end_line"], f["resource"], f["severity"])  # noqa: E731


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    s = Settings(repo_path=Path(REPO), output_dir=tmp_path_factory.mktemp("reports"))
    s.analyzers[A.TERRASCAN] = s.analyzer(A.TERRASCAN).model_copy(update={"timeout_seconds": 20})
    s.analyzers[A.TERRAFORM_VALIDATE] = s.analyzer(A.TERRAFORM_VALIDATE).model_copy(update={"options": {"init_timeout_seconds": 60}})
    return Orchestrator(s).run(run_id="e2e")


def rec(run, aid):
    return next(r for r in run.records if r.analyzer is aid)


def test_every_analyzer_gets_a_definitive_state_and_run_completes(run):
    assert len(run.records) == 5 and (run.run_dir / "manifest.json").is_file()
    assert all(isinstance(r.status, RunStatus) for r in run.records)


def test_clone_is_not_modified(run):
    import subprocess
    out = subprocess.run(["git", "-C", REPO, "status", "--porcelain"], capture_output=True, text=True).stdout
    assert out.strip() == "" and not list(Path(REPO, "terraform", "azure").rglob(".terraform"))


@pytest.mark.parametrize("aid,tool,fixture", [(A.CHECKOV, Tool.CHECKOV, "checkov/azure_real.json"), (A.TFSEC, Tool.TFSEC, "tfsec/azure_real.json"), (A.KICS, Tool.KICS, "kics/azure_real.json")])
def test_real_tools_match_reference_fixtures_when_versions_and_commit_match(run, aid, tool, fixture):
    r = rec(run, aid)
    if r.status is RunStatus.UNAVAILABLE:
        pytest.skip(f"{aid.value}: {r.status_reason}")
    assert r.status.is_ok, r.status_reason
    assert r.report_files and r.n_findings and r.n_findings == len(next(x for x in run.results if x.record is r).findings)
    manifest = json.loads(run.manifest_path.read_text())
    ref_version = {"checkov": "3.3.29", "tfsec": "1.28.14", "kics": "2.1.20"}[aid.value]
    if r.version != ref_version or manifest["targets"][0]["git_commit"] != FIXTURE_COMMIT:
        pytest.skip("versão da ferramenta ou commit do TerraGoat diferem da referência; contagens não comparáveis")
    ctx = NormalizationContext(TARGET_ROOT, base_dir="/home/runner/tools")
    ref = [json.loads(f.model_dump_json()) for f in NORMALIZERS[tool](load_fixture(fixture), ctx).findings]
    got = [f.model_dump(mode="json") for f in next(x for x in run.results if x.record is r).findings]
    assert Counter(map(KEY, ref)) == Counter(map(KEY, got))


def test_unavailable_or_failing_tools_are_explained(run):
    for aid in (A.TERRASCAN, A.TERRAFORM_VALIDATE):
        r = rec(run, aid)
        if not r.status.is_ok:
            assert r.status_reason  # nunca falha silenciosa
    if shutil.which("terraform") is None:
        assert rec(run, A.TERRAFORM_VALIDATE).status is RunStatus.UNAVAILABLE


def test_report_from_real_run_has_no_failed_integrity_and_consistent_partition(run):
    from tfsa.config import Settings
    from tfsa.reporting import build_report
    rep = build_report(run.run_dir, settings=Settings(repo_path=Path(REPO)))
    assert rep.integrity.overall in ("passed", "passed_with_unchecked"), [(c.id, c.failures[:1]) for c in rep.integrity.checks if c.status == "failed"]
    assert sorted(m for g in rep.groups for m in g.member_ids) == sorted(f.finding_id for f in rep.findings)
    ok = {r.analyzer.value: r for r in rep.tools if r.status.is_ok}
    for name, r in ok.items():
        if name != "terraform_validate":
            assert len([f for f in rep.findings if f.tool.value == name]) == r.n_findings
    manifest = json.loads(run.manifest_path.read_text())
    if all(ok.get(k) and ok[k].version == v for k, v in (("checkov", "3.3.29"), ("tfsec", "1.28.14"), ("kics", "2.1.20"))) and manifest["targets"][0]["git_commit"] == FIXTURE_COMMIT:
        assert {s: sum(1 for g in rep.groups if g.state.value == s) for s in ("MATCHED", "POSSIBLE_MATCH", "DISTINCT")} == {"MATCHED": 29, "POSSIBLE_MATCH": 43, "DISTINCT": 195}
