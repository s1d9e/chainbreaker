"""Tests for dependency tree analyzer."""

import pytest

from chainbreaker.analyzers.dependency.analyzer import DependencyAnalyzer
from chainbreaker.core.cache import Cache
from chainbreaker.core.http import HTTPClient


@pytest.fixture
def analyzer():
    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    return DependencyAnalyzer(http=http, cache=cache, config={})


@pytest.mark.asyncio
async def test_detects_high_dep_count(analyzer):
    """Should flag packages with unusually high dependency count."""
    deps = {f"dep{i}": "^1.0.0" for i in range(600)}
    data = {"dependencies": deps}
    findings = await analyzer.analyze("heavy-pkg", "npm", data)
    high_count = [f for f in findings if "high dependency" in f.title.lower()]
    assert len(high_count) > 0


@pytest.mark.asyncio
async def test_no_finding_low_dep_count(analyzer):
    """Normal dependency count should not trigger findings."""
    deps = {f"dep{i}": "^1.0.0" for i in range(10)}
    data = {"dependencies": deps}
    findings = await analyzer.analyze("normal-pkg", "npm", data)
    high_count = [f for f in findings if "high dependency" in f.title.lower()]
    assert len(high_count) == 0


@pytest.mark.asyncio
async def test_detects_known_vulnerable_npm(analyzer):
    """Should detect known vulnerable npm packages."""
    data = {"dependencies": {"event-stream": "^4.0.0"}}
    findings = await analyzer.analyze("vuln-pkg", "npm", data)
    vuln = [f for f in findings if "known vulnerable" in f.title.lower()]
    assert len(vuln) > 0


@pytest.mark.asyncio
async def test_detects_known_vulnerable_pypi(analyzer):
    """Should detect known vulnerable PyPI packages."""
    data = {"info": {"requires_dist": ["jinja2<3.1.0"]}}
    findings = await analyzer.analyze("vuln-pkg", "pypi", data)
    vuln = [f for f in findings if "known vulnerable" in f.title.lower()]
    assert len(vuln) > 0


@pytest.mark.asyncio
async def test_detects_dependency_confusion(analyzer):
    """Should flag packages with private-like naming patterns."""
    data = {"dependencies": {"@company/internal-auth": "^1.0.0"}}
    findings = await analyzer.analyze("confusion-pkg", "npm", data)
    confusion = [f for f in findings if "confusion" in f.title.lower()]
    assert len(confusion) > 0


@pytest.mark.asyncio
async def test_no_finding_clean_deps(analyzer):
    """Clean dependencies should not trigger severe findings."""
    data = {
        "dependencies": {
            "express": "^4.18.0",
            "lodash": "^4.17.21",
            "dotenv": "^16.0.0",
        }
    }
    findings = await analyzer.analyze("clean-pkg", "npm", data)
    severe = [f for f in findings if f.severity in ("critical", "high")]
    assert len(severe) == 0


@pytest.mark.asyncio
async def test_pypi_deps_extracted(analyzer):
    """Should extract dependencies from PyPI requires_dist."""
    data = {
        "info": {
            "requires_dist": [
                "requests>=2.28.0",
                "click>=8.0",
                "rich>=13.0",
            ]
        }
    }
    findings = await analyzer.analyze("pypi-pkg", "pypi", data)
    assert isinstance(findings, list)
