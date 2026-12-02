import json
import subprocess
import sys

import pytest

from tfsa.adapters import runner as runner_mod
from tfsa.adapters.runner import UnsafeCommandError, assert_safe_command, build_env, run_process

PY = sys.executable


def test_captures_stdout_stderr_exit_code_and_duration():
    r = run_process([PY, "-c", "import sys;print('out');print('err',file=sys.stderr);sys.exit(3)"], timeout=20)
    assert (r.returncode, r.stdout, r.stderr) == (3, b"out\n", b"err\n")
    assert not r.timed_out and r.spawn_error is None and r.duration_seconds >= 0


def test_timeout_kills_process_and_keeps_partial_output():
    r = run_process([PY, "-c", "import time,sys;print('parcial',flush=True);time.sleep(60)"], timeout=1.0)
    assert r.timed_out and r.returncode is None and r.duration_seconds < 20
    assert b"parcial" in r.stdout


def test_output_limit_truncates_reading():
    r = run_process([PY, "-c", "print('x'*100000)"], timeout=20, max_output_bytes=1000)
    assert r.stdout_truncated and len(r.stdout) == 1000 and not r.stderr_truncated


def test_spawn_error_does_not_raise():
    r = run_process(["/nonexistent/binary"], timeout=5)
    assert r.returncode is None and r.spawn_error.startswith("FileNotFoundError")


def test_bad_cwd_is_spawn_error(tmp_path):
    assert run_process([PY, "-c", "pass"], cwd=tmp_path / "nao-existe", timeout=5).spawn_error


@pytest.mark.parametrize("bad", ["echo hi", b"echo", [], ["ok", 1]])
def test_rejects_string_or_invalid_args(bad):
    with pytest.raises(TypeError):
        run_process(bad, timeout=1)


def test_shell_metacharacters_are_literal():
    payload = "a; echo PWNED && echo $(whoami) | cat"
    r = run_process([PY, "-c", "import sys;print(sys.argv[1])", payload], timeout=20)
    assert r.stdout.decode().strip() == payload


def test_subprocess_run_called_with_shell_false_and_list(monkeypatch):
    seen = {}

    def fake_run(args, **kw):
        seen.update(args=args, **kw)
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(runner_mod.subprocess, "run", fake_run)
    run_process([PY, "-c", "pass"], timeout=5)
    assert seen["shell"] is False and isinstance(seen["args"], list) and seen["stdin"] == subprocess.DEVNULL
    assert seen["timeout"] == 5 and seen["start_new_session"] is True


def test_stdin_is_closed():
    r = run_process([PY, "-c", "import sys;print(repr(sys.stdin.read()))"], timeout=20)
    assert r.stdout.decode().strip() == "''"


def test_cwd_honored(tmp_path):
    r = run_process([PY, "-c", "import os;print(os.getcwd())"], cwd=tmp_path, timeout=20)
    assert r.stdout.decode().strip() == str(tmp_path.resolve())


def test_cloud_and_upload_credentials_scrubbed_from_child_env(monkeypatch):
    for k in ("AWS_ACCESS_KEY_ID", "ARM_CLIENT_SECRET", "AZURE_TENANT_ID", "GOOGLE_APPLICATION_CREDENTIALS", "BC_API_KEY", "PRISMA_API_URL", "TF_VAR_secret", "TF_TOKEN_app_terraform_io"):
        monkeypatch.setenv(k, "segredo")
    monkeypatch.setenv("KEEP_ME", "1")
    r = run_process([PY, "-c", "import os,json;print(json.dumps(dict(os.environ)))"], timeout=20)
    env = json.loads(r.stdout)
    assert not [k for k in env if k.startswith(runner_mod.SENSITIVE_ENV_PREFIXES)]
    assert env["KEEP_ME"] == "1" and env["TF_IN_AUTOMATION"] == "1" and env["TF_INPUT"] == "0" and env["CHECKPOINT_DISABLE"] == "1"


def test_build_env_is_pure():
    assert "AWS_X" not in build_env({"AWS_X": "1", "OK": "2"}) and build_env({"OK": "2"})["OK"] == "2"


@pytest.mark.parametrize("sub", ["apply", "destroy", "plan", "import", "refresh", "state", "taint"])
def test_forbidden_terraform_subcommands_refused(sub):
    with pytest.raises(UnsafeCommandError):
        assert_safe_command(["terraform", sub])
    with pytest.raises(UnsafeCommandError):
        run_process(["/usr/local/bin/terraform", "-chdir=x", sub, "-auto-approve"], timeout=1)


def test_allowed_terraform_subcommands_and_non_terraform_unaffected():
    for args in (["terraform", "init", "-backend=false"], ["terraform", "validate", "-json"], ["terraform", "version", "-json"], ["checkov", "apply"]):
        assert_safe_command(args)
