from pathlib import Path

import pytest

from tfsa.config import ConfigError, Settings, load_settings
from tfsa.model.run import AnalyzerId

ROOT = Path(__file__).resolve().parents[2]


def test_defaults_target_only_terraform_azure():
    s = Settings()
    assert s.targets == ["terraform/azure"] and s.analyzer(AnalyzerId.KICS).enabled and s.analyzer(AnalyzerId.TFSEC).timeout_seconds == 300


def test_shipped_default_yaml_is_valid_and_has_no_cloud_settings():
    s = load_settings(ROOT / "config" / "default.yaml")
    assert set(s.analyzers) == set(AnalyzerId) and s.targets == ["terraform/azure"]
    text = (ROOT / "config" / "default.yaml").read_text().lower()
    assert "backend" not in text.replace("-backend=false", "") and "credential" not in text


def test_overrides_and_none_ignored(tmp_path):
    p = tmp_path / "c.yaml"
    p.write_text("targets: [a/b]\noutput_dir: out\n")
    s = load_settings(p, {"output_dir": tmp_path / "x", "repo_path": None})
    assert s.targets == ["a/b"] and s.output_dir == tmp_path / "x" and s.repo_path is None


@pytest.mark.parametrize("content", ["unknown_key: 1\n", "analyzers: {checkov: {timeout_seconds: 0}}\n", "analyzers: {naoexiste: {}}\n", "- lista\n", "a: [unclosed\n", "max_output_bytes: -5\n"])
def test_invalid_config_rejected(tmp_path, content):
    p = tmp_path / "c.yaml"
    p.write_text(content)
    with pytest.raises(ConfigError):
        load_settings(p)


def test_missing_file():
    with pytest.raises(ConfigError):
        load_settings("/nonexistent/c.yaml")
