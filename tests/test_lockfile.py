"""Tests for lockfile diffing."""

import json

import pytest

from chainbreaker.scanners.lockfile import LockfileDiffer


@pytest.fixture
def differ():
    return LockfileDiffer()


def test_diff_no_changes(differ):
    """No changes should return empty diff."""
    old = {"express": "4.18.0", "lodash": "4.17.21"}
    new = {"express": "4.18.0", "lodash": "4.17.21"}
    diff = differ.diff(old, new)
    assert not diff.has_changes
    assert diff.risk_score == "none"


def test_diff_added(differ):
    """New packages should appear in added."""
    old = {"express": "4.18.0"}
    new = {"express": "4.18.0", "lodash": "4.17.21"}
    diff = differ.diff(old, new)
    assert diff.has_changes
    assert len(diff.added) == 1
    assert diff.added[0]["package"] == "lodash"


def test_diff_removed(differ):
    """Removed packages should appear in removed."""
    old = {"express": "4.18.0", "lodash": "4.17.21"}
    new = {"express": "4.18.0"}
    diff = differ.diff(old, new)
    assert len(diff.removed) == 1
    assert diff.removed[0]["package"] == "lodash"
    assert diff.risk_score == "medium"


def test_diff_updated(differ):
    """Updated packages should appear in updated."""
    old = {"express": "4.18.0", "lodash": "4.17.21"}
    new = {"express": "4.18.0", "lodash": "4.18.0"}
    diff = differ.diff(old, new)
    assert len(diff.updated) == 1
    assert diff.updated[0]["package"] == "lodash"
    assert diff.updated[0]["old_version"] == "4.17.21"
    assert diff.updated[0]["new_version"] == "4.18.0"


def test_diff_major_bump(differ):
    """Major version bumps should be flagged."""
    old = {"express": "4.18.0"}
    new = {"express": "5.0.0"}
    diff = differ.diff(old, new)
    assert diff.updated[0]["major_bump"]
    assert diff.risk_score == "high"


def test_is_major_bump(differ):
    """Test version comparison."""
    assert differ._is_major_bump("4.18.0", "5.0.0")
    assert not differ._is_major_bump("4.18.0", "4.19.0")
    assert differ._is_major_bump("1.0.0", "2.0.0")
    assert not differ._is_major_bump("2.0.0", "2.0.1")


def test_diff_empty(differ):
    """Empty diff should have no changes."""
    diff = differ.diff({}, {})
    assert not diff.has_changes


def test_diff_complex(differ):
    """Test a complex diff with adds, removes, and updates."""
    old = {
        "express": "4.18.0",
        "lodash": "4.17.21",
        "debug": "4.3.0",
        "unused-pkg": "1.0.0",
    }
    new = {
        "express": "4.18.0",
        "lodash": "4.18.0",
        "new-pkg": "1.0.0",
    }
    diff = differ.diff(old, new)

    assert len(diff.added) == 1
    assert diff.added[0]["package"] == "new-pkg"

    assert len(diff.removed) == 2
    removed_names = {r["package"] for r in diff.removed}
    assert "debug" in removed_names
    assert "unused-pkg" in removed_names

    assert len(diff.updated) == 1
    assert diff.updated[0]["package"] == "lodash"


def test_parse_package_lock(differ, tmp_path):
    """Test parsing of package-lock.json."""
    lock_data = {
        "lockfileVersion": 2,
        "packages": {
            "": {"name": "test"},
            "node_modules/express": {"version": "4.18.0"},
            "node_modules/lodash": {"version": "4.17.21"},
        },
    }
    lock_file = tmp_path / "package-lock.json"
    lock_file.write_text(json.dumps(lock_data))

    result = differ._parse_package_lock(lock_file)
    assert result["express"] == "4.18.0"
    assert result["lodash"] == "4.17.21"
