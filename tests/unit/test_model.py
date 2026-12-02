import pytest
from pydantic import ValidationError

from tfsa.model.consolidated import ConsolidatedFinding, CorrelationState
from tfsa.model.finding import Finding, SourceRef, make_finding_id
from tfsa.model.severity import Severity, Tool


def mk(**kw):
    base = dict(
        finding_id="tfsec-0123456789ab",
        tool=Tool.TFSEC,
        rule_id="AVD-AZU-0001",
        severity_original="HIGH",
        severity=Severity.HIGH,
        source_ref=SourceRef(pointer="/results/0"),
    )
    base.update(kw)
    return Finding(**base)


def test_minimal_valid_has_explicit_nulls():
    f = mk()
    assert f.file_path is None and f.start_line is None and f.resource is None and f.cwe == []


@pytest.mark.parametrize(
    "kw",
    [
        dict(start_line=10, end_line=5),
        dict(end_line=5),
        dict(start_line=0),
        dict(severity_original=None, severity=Severity.LOW),
        dict(cwe=["732"]),
        dict(finding_id="bad"),
        dict(unknown_field=1),
        dict(rule_id=""),
    ],
)
def test_invalid_findings_rejected(kw):
    with pytest.raises(ValidationError):
        mk(**kw)


def test_absent_severity_requires_unknown():
    assert mk(severity_original=None, severity=Severity.UNKNOWN).severity is Severity.UNKNOWN


def test_finding_id_deterministic_and_pointer_sensitive():
    a = make_finding_id(Tool.KICS, "r", "a.tf", 1, "t.n", "/q/0")
    assert a == make_finding_id(Tool.KICS, "r", "a.tf", 1, "t.n", "/q/0")
    assert a != make_finding_id(Tool.KICS, "r", "a.tf", 1, "t.n", "/q/1")
    assert a.startswith("kics-") and len(a) == len("kics-") + 12


def cf(**kw):
    base = dict(
        consolidated_id="cf-0123456789ab",
        state=CorrelationState.MATCHED,
        member_ids=["tfsec-0123456789ab", "kics-0123456789ab"],
        tools=[Tool.TFSEC, Tool.KICS],
        criterion="r1",
        confidence=0.9,
        justification="x",
    )
    base.update(kw)
    return ConsolidatedFinding(**base)


def test_valid_matched_and_distinct():
    assert cf().state is CorrelationState.MATCHED
    d = cf(state=CorrelationState.DISTINCT, member_ids=["tfsec-0123456789ab"], tools=[Tool.TFSEC], confidence=None)
    assert d.confidence is None


@pytest.mark.parametrize(
    "kw",
    [
        dict(state=CorrelationState.DISTINCT),
        dict(tools=[Tool.TFSEC]),
        dict(member_ids=["tfsec-0123456789ab"], tools=[Tool.TFSEC, Tool.KICS]),
        dict(confidence=None),
        dict(member_ids=["a", "a"]),
        dict(tools=[Tool.KICS, Tool.KICS]),
        dict(confidence=1.5),
    ],
)
def test_invalid_consolidated_rejected(kw):
    with pytest.raises(ValidationError):
        cf(**kw)


def test_json_schemas_exportable():
    assert "properties" in Finding.model_json_schema()
    assert "properties" in ConsolidatedFinding.model_json_schema()
