"""Tests for version analyzer."""

import pytest

from chainbreaker.analyzers.version.analyzer import VersionAnalyzer, parse_version
from chainbreaker.core.cache import Cache
from chainbreaker.core.http import HTTPClient


@pytest.fixture
def analyzer():
    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    return VersionAnalyzer(http=http, cache=cache, config={})


def test_parse_version():
    """Test semver parsing."""
    assert parse_version("1.2.3") == (1, 2, 3, "", "")
    assert parse_version("v2.0.0") == (2, 0, 0, "", "")
    assert parse_version("1.0.0-beta.1") == (1, 0, 0, "beta.1", "")
    assert parse_version("1.0.0+build.123") == (1, 0, 0, "", "build.123")
    assert parse_version("1.0.0-rc.1+build") == (1, 0, 0, "rc.1", "build")


@pytest.mark.asyncio
async def test_detects_major_jump(analyzer):
    """Should detect suspicious major version jumps."""
    data = {
        "time": {
            "1.0.0": "2023-01-01T00:00:00Z",
            "2.0.0": "2023-02-01T00:00:00Z",
            "8.0.0": "2023-03-01T00:00:00Z",
        }
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    jump_findings = [f for f in findings if "jump" in f.title.lower()]
    assert len(jump_findings) > 0


@pytest.mark.asyncio
async def test_detects_downgrade(analyzer):
    """Should detect version downgrades within same major line."""
    data = {
        "time": {
            "1.2.0": "2023-01-01T00:00:00Z",
            "1.1.0": "2023-02-01T00:00:00Z",
        }
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    downgrade_findings = [f for f in findings if "downgrade" in f.title.lower()]
    assert len(downgrade_findings) > 0


@pytest.mark.asyncio
async def test_no_false_positive_normal_versions(analyzer):
    """Normal version progression should not trigger findings."""
    data = {
        "time": {
            "1.0.0": "2023-01-01T00:00:00Z",
            "1.1.0": "2023-02-01T00:00:00Z",
            "1.2.0": "2023-03-01T00:00:00Z",
            "2.0.0": "2023-04-01T00:00:00Z",
        }
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    severe = [f for f in findings if f.severity in ("critical", "high")]
    assert len(severe) == 0


@pytest.mark.asyncio
async def test_detects_excessive_prerelease(analyzer):
    """Should flag excessive pre-release versions."""
    versions = {f"1.0.0-beta.{i}": f"2023-01-{i:02d}T00:00:00Z" for i in range(1, 25)}
    data = {"time": versions}
    findings = await analyzer.analyze("test-pkg", "npm", data)
    prerelease_findings = [f for f in findings if "beta" in f.title.lower()]
    assert len(prerelease_findings) > 0
