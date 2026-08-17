"""Tests for maintainer reputation analyzer."""

import pytest

from chainbreaker.analyzers.maintainer.analyzer import MaintainerAnalyzer
from chainbreaker.core.cache import Cache
from chainbreaker.core.http import HTTPClient


@pytest.fixture
def analyzer():
    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    return MaintainerAnalyzer(http=http, cache=cache, config={})


@pytest.mark.asyncio
async def test_detects_disposable_email(analyzer):
    """Should flag maintainers using disposable email providers."""
    data = {
        "maintainers": [{"name": "testuser", "email": "test@guerrillamail.com"}],
        "time": {"created": "2020-01-01T00:00:00.000Z"},
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    disposable = [f for f in findings if "disposable" in f.title.lower()]
    assert len(disposable) > 0


@pytest.mark.asyncio
async def test_detects_young_account(analyzer):
    """Should flag very new maintainer accounts."""
    data = {
        "maintainers": [{"name": "newuser", "email": "new@gmail.com"}],
        "time": {"created": "2099-01-01T00:00:00.000Z"},
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    young = [f for f in findings if "days old" in f.title.lower()]
    assert len(young) > 0


@pytest.mark.asyncio
async def test_detects_anonymous_maintainer(analyzer):
    """Should flag maintainers with no name."""
    data = {
        "maintainers": [{"name": "", "email": ""}],
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    anon = [f for f in findings if "anonymous" in f.title.lower()]
    assert len(anon) > 0


@pytest.mark.asyncio
async def test_no_finding_for_trusted_maintainer(analyzer):
    """Trusted maintainer with old account should not trigger findings."""
    data = {
        "maintainers": [{"name": "trusted", "email": "trusted@gmail.com"}],
        "time": {"created": "2015-01-01T00:00:00.000Z"},
    }
    findings = await analyzer.analyze("test-pkg", "npm", data)
    severe = [f for f in findings if f.severity in ("critical", "high")]
    assert len(severe) == 0


@pytest.mark.asyncio
async def test_no_maintainer_info(analyzer):
    """Should flag when no maintainer information is available."""
    data = {}
    findings = await analyzer.analyze("test-pkg", "npm", data)
    no_info = [f for f in findings if "no maintainer" in f.title.lower()]
    assert len(no_info) > 0


@pytest.mark.asyncio
async def test_pypi_maintainer(analyzer):
    """Should analyze PyPI package maintainers."""
    data = {
        "info": {
            "author": "suspicious",
            "author_email": "temp@mailinator.com",
        }
    }
    findings = await analyzer.analyze("test-pkg", "pypi", data)
    assert len(findings) > 0


@pytest.mark.asyncio
async def test_detects_maintainer_takeover(analyzer):
    """Should detect when all maintainers changed recently on old package."""
    from datetime import datetime, timedelta, timezone

    old_maintainers = [
        {"name": "original1", "email": "o1@gmail.com"},
        {"name": "original2", "email": "o2@gmail.com"},
    ]
    new_maintainers = [
        {"name": "hacker1", "email": "h1@gmail.com"},
        {"name": "hacker2", "email": "h2@gmail.com"},
    ]
    versions = {}
    for i in range(5):
        versions[f"1.{i}.0"] = {"maintainers": old_maintainers}
    versions["2.0.0"] = {"maintainers": new_maintainers}

    now = datetime.now(timezone.utc)
    recent = (now - timedelta(days=5)).isoformat()

    time_data = {"created": "2015-01-01T00:00:00.000Z"}
    time_data["2.0.0"] = recent
    time_data["modified"] = recent

    data = {
        "maintainers": old_maintainers,
        "time": time_data,
        "versions": versions,
    }
    findings = await analyzer.analyze("old-pkg", "npm", data)
    takeover = [
        f for f in findings
        if "maintainer" in f.title.lower() and "changed" in f.title.lower()
    ]
    assert len(takeover) > 0
