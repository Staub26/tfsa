import json
from pathlib import Path

import pytest

from tfsa.normalization.common import NormalizationContext

FIXTURES = Path(__file__).parent / "fixtures"
# Contexto em que os relatórios reais foram gerados (ver tests/fixtures/README.md)
TARGET_ROOT = "/home/runner/terragoat/terraform/azure"
KICS_BASE_DIR = "/home/runner/tools"


def load_fixture(rel: str):
    return json.loads((FIXTURES / rel).read_text(encoding="utf-8"))


@pytest.fixture
def ctx():
    return NormalizationContext(target_root=TARGET_ROOT, run_id="run-test", tool_version="x.y.z")


@pytest.fixture
def kics_ctx():
    return NormalizationContext(target_root=TARGET_ROOT, base_dir=KICS_BASE_DIR, run_id="run-test")
