import pytest

from tfsa.normalization.paths import normalize_path

ROOT = "/repo/terraform/azure"


def test_absolute_inside():
    assert normalize_path(f"{ROOT}/aks.tf", ROOT) == ("aks.tf", True)


def test_relative_to_base_dir_like_kics():
    assert normalize_path("../repo/terraform/azure/storage.tf", ROOT, base_dir="/work") == ("storage.tf", True)


def test_relative_without_base_dir_is_relative_to_target():
    assert normalize_path("sub/./a.tf", ROOT) == ("sub/a.tf", True)


def test_dotdot_and_double_slash_collapsed():
    assert normalize_path(f"{ROOT}//x/../aks.tf", ROOT) == ("aks.tf", True)


def test_backslashes():
    assert normalize_path(ROOT + "\\modules\\a.tf", ROOT).path == "modules/a.tf"


def test_trailing_slash_in_root():
    assert normalize_path(f"{ROOT}/aks.tf", ROOT + "/") == ("aks.tf", True)


def test_outside_target_keeps_absolute_and_flags():
    assert normalize_path("/other/place/a.tf", ROOT) == ("/other/place/a.tf", False)


def test_prefix_lookalike_is_outside():
    assert normalize_path("/repo/terraform/azure-old/a.tf", ROOT).inside_target is False


def test_root_itself():
    assert normalize_path(ROOT, ROOT) == (".", True)


@pytest.mark.parametrize("raw", ["", "   ", None])
def test_empty_raises(raw):
    with pytest.raises(ValueError):
        normalize_path(raw, ROOT)


def test_relative_root_rejected():
    with pytest.raises(ValueError):
        normalize_path("a.tf", "relative/root")
