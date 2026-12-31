"""Platform-branch tests for the CI matrix audit defects.

Covers junction detection fallback (Python 3.11 has no Path.is_junction)
and the LOCALAPPDATA home branch (relative values must not yield a
CWD-dependent home). Both run on any OS; real Windows junction behaviour
remains verified only by the Windows CI legs.
"""

from pathlib import PureWindowsPath
from types import SimpleNamespace

from jxpi.config import _local_app_data_base
from jxpi.security import _has_reparse_point, is_link

FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def test_reparse_point_detected_from_file_attributes():
    stat = SimpleNamespace(st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT | 0x10)
    assert _has_reparse_point(stat) is True


def test_no_reparse_point_for_plain_directory_attributes():
    stat = SimpleNamespace(st_file_attributes=0x10)
    assert _has_reparse_point(stat) is False


def test_no_reparse_point_when_attributes_absent():
    assert _has_reparse_point(SimpleNamespace()) is False


def test_is_link_false_for_plain_directory(tmp_path):
    assert is_link(tmp_path) is False


def test_local_app_data_absolute_value_used():
    base = _local_app_data_base(r"C:\Users\dev\AppData\Local", PureWindowsPath(r"C:\Users\dev"))
    assert base == PureWindowsPath(r"C:\Users\dev\AppData\Local")


def test_local_app_data_relative_value_ignored():
    base = _local_app_data_base("relative/path", PureWindowsPath(r"C:\Users\dev"))
    assert base == PureWindowsPath(r"C:\Users\dev") / "AppData/Local"


def test_local_app_data_empty_value_falls_back():
    base = _local_app_data_base("", PureWindowsPath(r"C:\Users\dev"))
    assert base == PureWindowsPath(r"C:\Users\dev") / "AppData/Local"
    base = _local_app_data_base(None, PureWindowsPath(r"C:\Users\dev"))
    assert base == PureWindowsPath(r"C:\Users\dev") / "AppData/Local"


def test_reparse_link_tag_detected():
    from jxpi.security import _is_link_reparse

    for tag in (0xA000000C, 0xA0000003):  # symlink, mount point/junction
        stat = SimpleNamespace(st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT, st_reparse_tag=tag)
        assert _is_link_reparse(stat) is True


def test_reparse_non_link_tag_not_a_link():
    from jxpi.security import _is_link_reparse

    # OneDrive Files On-Demand placeholder tag: reparse point, not a link.
    stat = SimpleNamespace(
        st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT, st_reparse_tag=0x9000601A
    )
    assert _is_link_reparse(stat) is False


def test_reparse_without_tag_falls_back_to_attribute():
    from jxpi.security import _is_link_reparse

    stat = SimpleNamespace(st_file_attributes=FILE_ATTRIBUTE_REPARSE_POINT)
    assert _is_link_reparse(stat) is True
    assert _is_link_reparse(SimpleNamespace(st_file_attributes=0x10)) is False


def test_annotation_starts_at_line_beginning(monkeypatch):
    """Workflow commands parse only at line start (run 3: mid-line, lost)."""
    import io
    import sys

    import conftest

    buffer = io.StringIO()
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(sys, "__stdout__", buffer)
    conftest._annotate("error", "pytest failure", "tests/x.py::test_y\nboom")
    output = buffer.getvalue()
    assert output.startswith("\n::error title=pytest failure::")
    assert "test_y%0Aboom" in output
