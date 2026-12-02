import pytest
import yaml

from helpers import make_fake_exe, make_target
from fake_tools import CHECKOV, KICS, TFSEC


@pytest.fixture
def make_cli_env(tmp_path):
    def build():
        target = make_target(tmp_path)
        bins = tmp_path / "bin"
        bins.mkdir(exist_ok=True)
        q = tmp_path / "queries"
        q.mkdir(exist_ok=True)
        cfg = {
            "repo_path": str(tmp_path / "repo"), "targets": ["terraform/azure"], "output_dir": str(tmp_path / "reports"),
            "analyzers": {
                "checkov": {"executable": str(make_fake_exe(bins, "checkov", CHECKOV))},
                "tfsec": {"executable": str(make_fake_exe(bins, "tfsec", TFSEC))},
                "kics": {"executable": str(make_fake_exe(bins, "kics", KICS)), "options": {"queries_path": str(q)}},
                "terrascan": {"executable": "/nonexistent/terrascan"},
                "terraform_validate": {"executable": "/nonexistent/terraform"},
            },
        }
        path = tmp_path / "cfg.yaml"
        path.write_text(yaml.safe_dump(cfg))
        return path, tmp_path
    return build
