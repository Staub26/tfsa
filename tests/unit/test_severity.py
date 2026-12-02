import pytest

from tfsa.model.severity import SEVERITY_MAP, Severity, Tool, normalize_severity


@pytest.mark.parametrize(
    "tool,raw,expected",
    [
        (Tool.TFSEC, "CRITICAL", Severity.CRITICAL),
        (Tool.TFSEC, "high", Severity.HIGH),
        (Tool.TFSEC, " Medium ", Severity.MEDIUM),
        (Tool.KICS, "INFO", Severity.INFO),
        (Tool.KICS, "TRACE", Severity.INFO),
        (Tool.CHECKOV, "LOW", Severity.LOW),
        (Tool.TERRASCAN, "HIGH", Severity.HIGH),
    ],
)
def test_known_values(tool, raw, expected):
    r = normalize_severity(tool, raw)
    assert r.severity is expected and r.mapped and r.original == raw.strip()


@pytest.mark.parametrize("raw", [None, "", "   "])
def test_absent_is_unknown_and_explicit(raw):
    r = normalize_severity(Tool.CHECKOV, raw)
    assert r.severity is Severity.UNKNOWN and r.original is None and not r.mapped
    assert "ausente" in r.note


@pytest.mark.parametrize("tool,raw", [(Tool.TFSEC, "MODERATE"), (Tool.TERRASCAN, "CRITICAL"), (Tool.KICS, "banana")])
def test_unmapped_is_unknown_never_low_or_info(tool, raw):
    r = normalize_severity(tool, raw)
    assert r.severity is Severity.UNKNOWN and not r.mapped and r.original == raw


def test_trace_mapping_is_documented_via_note():
    assert "TRACE" in normalize_severity(Tool.KICS, "TRACE").note


def test_map_never_targets_unknown_and_covers_every_tool():
    assert set(SEVERITY_MAP) == set(Tool)
    assert all(v is not Severity.UNKNOWN for m in SEVERITY_MAP.values() for v in m.values())
