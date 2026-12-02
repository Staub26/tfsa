import pytest

from tfsa.normalization.loader import ReportParseError, load_json_report


def reason(path, **kw):
    with pytest.raises(ReportParseError) as e:
        load_json_report(path, **kw)
    return e.value.reason


def test_missing(tmp_path):
    assert reason(tmp_path / "nope.json") == "missing"


def test_empty(tmp_path):
    p = tmp_path / "e.json"
    p.write_text("")
    assert reason(p) == "empty"


def test_invalid_json(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    assert reason(p) == "invalid_json"


def test_invalid_utf8(tmp_path):
    p = tmp_path / "b.json"
    p.write_bytes(b"\xff\xfe\x00")
    assert reason(p) == "invalid_json"


def test_too_large(tmp_path):
    p = tmp_path / "big.json"
    p.write_text('{"a": "' + "x" * 100 + '"}')
    assert reason(p, max_bytes=10) == "too_large"


def test_ok(tmp_path):
    p = tmp_path / "ok.json"
    p.write_text('{"a": 1}')
    assert load_json_report(p) == {"a": 1}
