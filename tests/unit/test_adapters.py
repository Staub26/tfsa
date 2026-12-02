"""Adaptadores com runner FALSO (dublê). Relatórios: fixtures reais ou sintéticas conforme tests/fixtures/README.md."""
import hashlib
import json
from pathlib import Path

import pytest

from conftest import FIXTURES
from helpers import FakeRunner, arg_after, fixture_text, make_target, pr
from tfsa.adapters import ADAPTER_CLASSES
from tfsa.adapters.runner import run_process
from tfsa.config import AnalyzerConfig
from tfsa.model.run import AnalyzerId, RunStatus

A = AnalyzerId
VERSION_OUT = {A.CHECKOV: "3.3.29\n", A.TFSEC: "v1.28.14\n", A.KICS: "Keeping Infrastructure as Code Secure 2.1.20\n",
               A.TERRASCAN: "version: v1.19.9\n", A.TERRAFORM_VALIDATE: '{"terraform_version":"1.9.5","platform":"linux_amd64"}'}


def build(tmp_path, aid, handler, *, which=True, options=None, **cfg):
    runner = FakeRunner(handler)
    opts = dict(options or {})
    if aid is A.KICS and "queries_path" not in opts:
        (tmp_path / "queries").mkdir(exist_ok=True)
        opts["queries_path"] = str(tmp_path / "queries")
    ad = ADAPTER_CLASSES[aid](AnalyzerConfig(options=opts, **cfg), runner=runner, which=(lambda n: f"/fake/bin/{n}") if which else (lambda n: None))
    return ad, runner


def go(tmp_path, ad, label="terraform/azure"):
    target = make_target(tmp_path)
    run_dir = tmp_path / "run"
    out = run_dir / "t" / ad.analyzer.value
    return ad.run(target, out, run_dir, target_label=label, run_id="r1"), target, out, run_dir


def tool(aid, scan):
    """handler: responde à chamada de versão e delega o resto a ``scan(args)``."""
    def h(args):
        if args[1:] == ad_version_args[aid]:
            return pr(0, VERSION_OUT[aid])
        return scan(args)
    return h


ad_version_args = {a: list(ADAPTER_CLASSES[a].version_args) for a in A}


# ---------------- UNAVAILABLE ----------------
@pytest.mark.parametrize("aid", list(A))
def test_unavailable_runs_nothing_and_still_persists_record(tmp_path, aid):
    ad, runner = build(tmp_path, aid, lambda a: pr(0), which=False)
    res, _, out, _ = go(tmp_path, ad)
    assert res.record.status is RunStatus.UNAVAILABLE and runner.calls == [] and "não encontrado" in res.record.status_reason
    assert res.findings == [] and res.record.steps == [] and json.loads((out / "record.json").read_text())["status"] == "UNAVAILABLE"


def test_kics_unavailable_without_queries(tmp_path, monkeypatch):
    monkeypatch.delenv("KICS_QUERIES_PATH", raising=False)
    ad = ADAPTER_CLASSES[A.KICS](AnalyzerConfig(), runner=FakeRunner(lambda a: pr(0)), which=lambda n: "/fake/kics")
    res, *_ = go(tmp_path, ad)
    assert res.record.status is RunStatus.UNAVAILABLE and "queries" in res.record.status_reason and res.record.executable == "/fake/kics"


def test_kics_queries_from_env(tmp_path, monkeypatch):
    monkeypatch.setenv("KICS_QUERIES_PATH", str(tmp_path))
    ad = ADAPTER_CLASSES[A.KICS](AnalyzerConfig(), which=lambda n: "/fake/kics")
    assert ad.check_available().available


def test_kics_queries_path_must_exist(tmp_path):
    ad = ADAPTER_CLASSES[A.KICS](AnalyzerConfig(options={"queries_path": str(tmp_path / "x")}), which=lambda n: "/fake/kics")
    assert not ad.check_available().available


# ---------------- estados de processo ----------------
SINGLE = [A.CHECKOV, A.TFSEC, A.KICS, A.TERRASCAN]


@pytest.mark.parametrize("aid", SINGLE)
def test_timeout(tmp_path, aid):
    ad, _ = build(tmp_path, aid, tool(aid, lambda a: pr(timed_out=True, stdout=b"parcial")), timeout_seconds=7)
    res, *_ = go(tmp_path, ad)
    assert res.record.status is RunStatus.TIMEOUT and "7" in res.record.status_reason
    assert res.record.steps[0].timed_out and res.record.steps[0].exit_code is None and res.findings == []


@pytest.mark.parametrize("aid", SINGLE)
def test_spawn_error_and_signal_kill_are_exec_errors(tmp_path, aid):
    ad, _ = build(tmp_path, aid, tool(aid, lambda a: pr(spawn_error="PermissionError: x")))
    assert go(tmp_path, ad)[0].record.status is RunStatus.EXEC_ERROR
    ad, _ = build(tmp_path, aid, tool(aid, lambda a: pr(rc=-9)))
    res, *_ = go(tmp_path, ad)
    assert res.record.status is RunStatus.EXEC_ERROR and "sinal 9" in res.record.status_reason


@pytest.mark.parametrize("aid", SINGLE)
def test_version_failure_does_not_block_analysis(tmp_path, aid):
    def h(args):
        if args[1:] == ad_version_args[aid]:
            return pr(1, "", "boom")
        return pr(0, '{"results": {"violations": []}}') if aid is A.TERRASCAN else pr(1)
    ad, _ = build(tmp_path, aid, h)
    res, *_ = go(tmp_path, ad)
    assert res.record.version is None and any("versão" in w for w in res.record.warnings)


# ---------------- Checkov ----------------
def checkov_scan(rc, fixture=None, text=None):
    def scan(args):
        out = Path(arg_after(args, "--output-file-path"))
        if fixture or text is not None:
            (out / "results_json.json").write_text(text if text is not None else fixture_text(fixture, Path(arg_after(args, "-d"))))
        return pr(rc)
    return tool(A.CHECKOV, scan)


def test_checkov_real_report_rc1(tmp_path):
    ad, runner = build(tmp_path, A.CHECKOV, checkov_scan(1, "checkov/azure_real.json"))
    res, target, out, run_dir = go(tmp_path, ad)
    r = res.record
    assert r.status is RunStatus.OK_WITH_FINDINGS and (r.n_findings, r.n_source_records, r.n_skipped, r.version) == (175, 175, 0, "3.3.29")
    assert r.warnings == [] and len(res.findings) == 175 and all(not f.file_path.startswith("/") for f in res.findings)
    assert {f.run_id for f in res.findings} == {"r1"} and {f.tool_version for f in res.findings} == {"3.3.29"}
    # relatório original preservado + hash registrado + ponteiro aponta para o arquivo salvo
    rf = r.report_files[0]
    assert rf.path.endswith("raw/results_json.json") and rf.sha256 == hashlib.sha256((run_dir / rf.path).read_bytes()).hexdigest()
    assert res.findings[0].source_ref.report_file == rf.path
    # comando montado
    scan_cmd = runner.calls[-1]
    assert scan_cmd[0] == "/fake/bin/checkov" and arg_after(scan_cmd, "-d") == str(target.resolve()) and "--skip-download" in scan_cmd
    assert (out / "normalized.json").is_file() and (out / "logs" / "scan.stdout.txt").is_file()


@pytest.mark.parametrize(
    "rc,fixture,text,status,reason_part",
    [
        (0, None, None, RunStatus.INVALID_REPORT, "não foi produzido"),  # comportamento REAL: diretório inexistente => 0, sem relatório
        (2, None, None, RunStatus.EXEC_ERROR, "código de saída 2"),  # crash
        (0, None, "{não é json", RunStatus.INVALID_REPORT, "invalid_json"),
        (2, None, "{não é json", RunStatus.EXEC_ERROR, "inutilizável"),
        (0, None, '"string"', RunStatus.INVALID_REPORT, "unexpected_structure"),
        (0, "checkov/badhcl_real.json", None, RunStatus.EXEC_ERROR, "análise inconclusiva"),  # REAL: HCL inválido, 0 avaliado
        (0, None, '[{"check_type":"terraform","results":{"failed_checks":[]},"summary":{"passed":3,"failed":0,"parsing_errors":0}}]', RunStatus.OK_NO_FINDINGS, None),
    ],
)
def test_checkov_state_matrix(tmp_path, rc, fixture, text, status, reason_part):
    ad, _ = build(tmp_path, A.CHECKOV, checkov_scan(rc, fixture, text))
    res, *_ = go(tmp_path, ad)
    assert res.record.status is status
    if reason_part:
        assert reason_part in res.record.status_reason
    else:
        assert res.record.status_reason is None


def test_checkov_inconclusive_keeps_quality_issue(tmp_path):
    ad, _ = build(tmp_path, A.CHECKOV, checkov_scan(0, "checkov/badhcl_real.json"))
    res, *_ = go(tmp_path, ad)
    assert any("parsing" in i for i in res.record.issues) and res.record.n_findings == 0


def test_checkov_exit_code_never_used_alone(tmp_path):
    # código 0 mas relatório com achados: relatório prevalece, vira aviso
    ad, _ = build(tmp_path, A.CHECKOV, checkov_scan(0, "checkov/azure_real.json"))
    r = go(tmp_path, ad)[0].record
    assert r.status is RunStatus.OK_WITH_FINDINGS and any("código de saída 0" in w for w in r.warnings)
    # código 1 mas relatório sem achados: aviso
    ad, _ = build(tmp_path, A.CHECKOV, checkov_scan(1, text='[{"check_type":"terraform","results":{"failed_checks":[]},"summary":{"passed":2,"failed":0,"parsing_errors":0}}]'))
    r = go(tmp_path, ad)[0].record
    assert r.status is RunStatus.OK_NO_FINDINGS and any("indica resultados" in w for w in r.warnings)


# ---------------- tfsec ----------------
def tfsec_scan(rc, fixture=None, text=None):
    def scan(args):
        p = Path(arg_after(args, "--out"))
        if fixture or text is not None:
            p.write_text(text if text is not None else fixture_text(fixture, Path(args[1])))
        return pr(rc)
    return tool(A.TFSEC, scan)


@pytest.mark.parametrize(
    "rc,fixture,text,status",
    [
        (1, "tfsec/azure_real.json", None, RunStatus.OK_WITH_FINDINGS),
        (1, None, None, RunStatus.EXEC_ERROR),  # comportamento REAL: dir inexistente / HCL inválido => 1 sem relatório
        (0, None, None, RunStatus.INVALID_REPORT),
        (0, None, '{"results": null}', RunStatus.OK_NO_FINDINGS),
        (1, None, "", RunStatus.EXEC_ERROR),
        (0, None, '{"results": [{"rule_id": "X", "status": 1}]}', RunStatus.INVALID_REPORT),  # nada normalizável
    ],
)
def test_tfsec_state_matrix(tmp_path, rc, fixture, text, status):
    ad, runner = build(tmp_path, A.TFSEC, tfsec_scan(rc, fixture, text))
    res, *_ = go(tmp_path, ad)
    assert res.record.status is status
    if status is RunStatus.OK_WITH_FINDINGS:
        assert res.record.n_findings == 86 and res.record.warnings == []
        assert "--no-module-downloads" in runner.calls[-1] and "--no-color" in runner.calls[-1]


# ---------------- KICS ----------------
def kics_scan(rc, fixture=None, text=None):
    def scan(args):
        out = Path(arg_after(args, "-o"))
        if fixture or text is not None:
            (out / "results.json").write_text(text if text is not None else fixture_text(fixture, Path(arg_after(args, "-p"))))
        return pr(rc)
    return tool(A.KICS, scan)


def test_kics_real_report_rc50_and_command(tmp_path):
    ad, runner = build(tmp_path, A.KICS, kics_scan(50, "kics/azure_real.json"))
    res, target, *_ = go(tmp_path, ad)
    assert res.record.status is RunStatus.OK_WITH_FINDINGS and res.record.n_findings == 93 and res.record.version == "2.1.20"
    assert res.record.warnings == [] and all(f.file_path.endswith(".tf") for f in res.findings)
    assert all(f.file_path_original.startswith(str(target)) for f in res.findings)  # fixture retargetada para o alvo do teste
    cmd = runner.calls[-1]
    assert cmd[1] == "scan" and arg_after(cmd, "-p") == str(target.resolve()) and arg_after(cmd, "--report-formats") == "json" and "--no-progress" in cmd
    assert all("/" not in f.file_path for f in res.findings)


@pytest.mark.parametrize(
    "rc,fixture,text,status",
    [
        (126, None, None, RunStatus.EXEC_ERROR),  # REAL: caminho/queries inexistentes
        (0, None, None, RunStatus.INVALID_REPORT),
        (50, None, "{}", RunStatus.INVALID_REPORT),
        (126, None, "lixo", RunStatus.EXEC_ERROR),
        (0, None, '{"queries": [], "files_parsed": 5}', RunStatus.OK_NO_FINDINGS),
        (0, None, '{"queries": [], "files_parsed": 0, "files_scanned": 0}', RunStatus.EXEC_ERROR),  # nada interpretado
    ],
)
def test_kics_state_matrix(tmp_path, rc, fixture, text, status):
    ad, _ = build(tmp_path, A.KICS, kics_scan(rc, fixture, text))
    assert go(tmp_path, ad)[0].record.status is status


def test_kics_unverified_exit_code_60_is_only_a_warning(tmp_path):
    ad, _ = build(tmp_path, A.KICS, kics_scan(60, "kics/azure_real.json"))
    r = go(tmp_path, ad)[0].record
    assert r.status is RunStatus.OK_WITH_FINDINGS and any("inesperado (60)" in w for w in r.warnings)


def test_kics_reports_quality_issues(tmp_path):
    ad, _ = build(tmp_path, A.KICS, kics_scan(0, text=json.dumps({"queries": [], "files_parsed": 3, "files_failed_to_scan": 2, "queries_failed_to_execute": 1})))
    r = go(tmp_path, ad)[0].record
    assert r.status is RunStatus.OK_NO_FINDINGS and len(r.issues) == 2


# ---------------- Terrascan (fixture SINTÉTICA) ----------------
def terrascan_scan(rc, stdout=b"", **kw):
    return tool(A.TERRASCAN, lambda a: pr(rc, stdout, **kw))


SYN = (FIXTURES / "terrascan" / "synthetic.json").read_bytes()
EMPTY_TS = b'{"results": {"violations": []}}'


@pytest.mark.parametrize(
    "rc,stdout,kw,status",
    [
        (3, SYN, {}, RunStatus.OK_WITH_FINDINGS),
        (0, EMPTY_TS, {}, RunStatus.OK_NO_FINDINGS),
        (4, EMPTY_TS, {}, RunStatus.EXEC_ERROR),  # erros sem violações: inconclusivo
        (5, SYN, {}, RunStatus.OK_WITH_FINDINGS),
        (1, b"", {}, RunStatus.EXEC_ERROR),
        (3, b"", {}, RunStatus.INVALID_REPORT),  # alega violações mas não há relatório
        (3, b"lixo", {}, RunStatus.INVALID_REPORT),
        (3, SYN[:50], {"stdout_truncated": True}, RunStatus.INVALID_REPORT),
        (1, b"lixo", {}, RunStatus.EXEC_ERROR),
    ],
)
def test_terrascan_state_matrix(tmp_path, rc, stdout, kw, status):
    ad, runner = build(tmp_path, A.TERRASCAN, terrascan_scan(rc, stdout, **kw))
    res, _, out, _ = go(tmp_path, ad)
    assert res.record.status is status
    cmd = runner.calls[-1]
    assert cmd[1:4] == ["scan", "-i", "terraform"] and arg_after(cmd, "-o") == "json"
    if stdout and status is not RunStatus.EXEC_ERROR or kw.get("stdout_truncated"):
        assert (out / "raw" / "terrascan.json").read_bytes() == stdout  # stdout bruto preservado


def test_terrascan_code5_keeps_findings_and_flags_issue(tmp_path):
    ad, _ = build(tmp_path, A.TERRASCAN, terrascan_scan(5, SYN))
    res, *_ = go(tmp_path, ad)
    assert res.record.n_findings == 3 and any("código 5" in i for i in res.record.issues)
    assert all(f.file_path in {"storage.tf", "aks.tf", "sql.tf"} for f in res.findings)


# ---------------- Terraform Validate (fixtures SINTÉTICAS) ----------------
INVALID = (FIXTURES / "terraform_validate" / "synthetic_invalid.json").read_text()
VALID = (FIXTURES / "terraform_validate" / "synthetic_valid.json").read_text()


def tf_handler(init_rc=0, validate_rc=0, validate_out="", init_timeout=False, validate_timeout=False):
    def h(args):
        if args[1:] == ["version", "-json"]:
            return pr(0, VERSION_OUT[A.TERRAFORM_VALIDATE])
        if args[1] == "init":
            Path.cwd()  # cwd real é o do chamador; simulamos o efeito do init no cwd informado abaixo
            return pr(init_rc, "", "Error: Failed to query available provider packages" if init_rc else "", timed_out=init_timeout)
        return pr(validate_rc, validate_out, timed_out=validate_timeout)
    return h


class CwdRecordingRunner(FakeRunner):
    def __call__(self, args, *, cwd=None, timeout=None, max_output_bytes=0, env=None):
        self.cwds = getattr(self, "cwds", []) + [(args[1], str(cwd))]
        if len(args) > 1 and args[1] == "init" and cwd:
            (Path(cwd) / ".terraform").mkdir(exist_ok=True)  # efeito do init, SIMULADO
        return super().__call__(args, cwd=cwd, timeout=timeout, max_output_bytes=max_output_bytes, env=env)


def build_tf(tmp_path, handler, **opts):
    runner = CwdRecordingRunner(handler)
    ad = ADAPTER_CLASSES[A.TERRAFORM_VALIDATE](AnalyzerConfig(options=opts), runner=runner, which=lambda n: "/fake/bin/terraform")
    return ad, runner


def test_validate_init_failure_skips_validate_and_records_cause(tmp_path):
    ad, runner = build_tf(tmp_path, tf_handler(init_rc=1))
    res, *_ = go(tmp_path, ad)
    r = res.record
    assert r.status is RunStatus.EXEC_ERROR and "init" in r.status_reason and "validate não executado" in r.status_reason
    assert "Failed to query available provider packages" in r.status_reason
    assert [s.name for s in r.steps] == ["init"] and not any(c[1] == "validate" for c in runner.calls if len(c) > 1)
    assert res.findings == [] and res.diagnostics == []


def test_validate_init_timeout(tmp_path):
    ad, _ = build_tf(tmp_path, tf_handler(init_timeout=True), init_timeout_seconds=9)
    r = go(tmp_path, ad)[0].record
    assert r.status is RunStatus.TIMEOUT and "9" in r.status_reason and [s.name for s in r.steps] == ["init"]


def test_validate_valid_config(tmp_path):
    ad, _ = build_tf(tmp_path, tf_handler(0, 0, VALID))
    res, *_ = go(tmp_path, ad)
    assert res.record.status is RunStatus.OK_NO_FINDINGS and res.record.version == "1.9.5" and res.record.n_diagnostics == 0


def test_validate_diagnostics_are_never_security_findings(tmp_path):
    ad, runner = build_tf(tmp_path, tf_handler(0, 1, INVALID))
    res, *_ = go(tmp_path, ad)
    r = res.record
    assert r.status is RunStatus.OK_WITH_FINDINGS and r.n_diagnostics == 3 and r.n_findings == 0 and res.findings == []
    assert [d.severity for d in res.diagnostics].count("error") == 2 and res.diagnostics[0].file_path == "storage.tf"
    assert [s.name for s in r.steps] == ["init", "validate"]


def test_validate_non_json_stdout_with_rc1_is_exec_error(tmp_path):
    ad, _ = build_tf(tmp_path, tf_handler(0, 1, "Error: Failed to load plugin schemas"))
    assert go(tmp_path, ad)[0].record.status is RunStatus.EXEC_ERROR


def test_validate_non_json_stdout_with_rc0_is_invalid_report(tmp_path):
    ad, _ = build_tf(tmp_path, tf_handler(0, 0, "Success!"))
    assert go(tmp_path, ad)[0].record.status is RunStatus.INVALID_REPORT


def test_validate_runs_in_isolated_copy_and_never_touches_target(tmp_path):
    ad, runner = build_tf(tmp_path, tf_handler(0, 0, VALID))
    target = make_target(tmp_path)
    before = sorted(p.name for p in target.iterdir())
    run_dir = tmp_path / "run"
    out = run_dir / "t" / "terraform_validate"
    ad.run(target, out, run_dir, target_label="x", run_id="r")
    assert sorted(p.name for p in target.iterdir()) == before and not (target / ".terraform").exists()
    cwds = {c for _, c in runner.cwds if _ in ("init", "validate")}
    assert cwds == {str(out / "workdir")} and not (out / "workdir").exists()  # removido ao final


def test_validate_keep_workdir_option(tmp_path):
    ad, _ = build_tf(tmp_path, tf_handler(0, 0, VALID), keep_workdir=True)
    _, _, out, _ = go(tmp_path, ad)
    assert (out / "workdir" / "main.tf").is_file() and (out / "workdir" / ".terraform").is_dir()


def test_validate_commands_are_init_backend_false_and_validate_only(tmp_path):
    ad, runner = build_tf(tmp_path, tf_handler(0, 0, VALID))
    go(tmp_path, ad)
    cmds = [c for c in runner.calls if c[1:2] != ["version"]]
    assert cmds[0] == ["/fake/bin/terraform", "init", "-backend=false", "-input=false", "-no-color"]
    assert cmds[1] == ["/fake/bin/terraform", "validate", "-json", "-no-color"]
    forbidden = {"apply", "destroy", "plan", "import", "refresh"}
    assert not forbidden & {a for c in runner.calls for a in c}


def test_terraform_adapter_cannot_be_made_to_run_apply_via_extra_args(tmp_path):
    ad = ADAPTER_CLASSES[A.TERRAFORM_VALIDATE](AnalyzerConfig(extra_args=["apply"]), which=lambda n: "/usr/bin/terraform")
    from tfsa.adapters.runner import UnsafeCommandError
    with pytest.raises(UnsafeCommandError):
        run_process(ad.build_steps("/usr/bin/terraform", tmp_path, tmp_path, tmp_path)[1].args, timeout=1)


# ---------------- versões e contrato ----------------
@pytest.mark.parametrize("aid,out,expected", [
    (A.CHECKOV, "3.3.29\n", "3.3.29"), (A.TFSEC, "v1.28.14\n", "1.28.14"),
    (A.KICS, "Keeping Infrastructure as Code Secure 2.1.20\n", "2.1.20"), (A.TERRASCAN, "version: v1.19.9\n", "1.19.9"),
    (A.TERRAFORM_VALIDATE, '{"terraform_version":"1.9.5"}', "1.9.5"), (A.TERRAFORM_VALIDATE, "Terraform v1.7.0\non linux_amd64", "1.7.0"),
])
def test_version_parsing(tmp_path, aid, out, expected):
    ad, _ = build(tmp_path, aid, lambda a: pr(0, out))
    assert ad.get_version("/fake").version == expected


def test_every_adapter_follows_common_interface():
    for aid, cls in ADAPTER_CLASSES.items():
        assert cls.analyzer is aid and cls.default_executable and cls.report_name
        for m in ("check_available", "get_version", "build_steps", "locate_report", "parse", "run"):
            assert callable(getattr(cls, m))
