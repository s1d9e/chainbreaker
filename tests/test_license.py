"""Tests for license compliance analyzer."""

import pytest

from chainbreaker.analyzers.license.analyzer import LicenseAnalyzer
from chainbreaker.core.cache import Cache
from chainbreaker.core.http import HTTPClient


@pytest.fixture
def analyzer():
    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    return LicenseAnalyzer(http=http, cache=cache, config={})


@pytest.mark.asyncio
async def test_detects_missing_license(analyzer):
    """Should flag packages with no license information."""
    data = {}
    findings = await analyzer.analyze("no-license-pkg", "npm", data)
    missing = [f for f in findings if "missing license" in f.title.lower()]
    assert len(missing) > 0


@pytest.mark.asyncio
async def test_detects_gpl_license(analyzer):
    """Should flag GPL (viral) licenses."""
    data = {"license": "GPL-3.0"}
    findings = await analyzer.analyze("gpl-pkg", "npm", data)
    viral = [f for f in findings if "viral" in f.title.lower() or "gpl" in f.title.lower()]
    assert len(viral) > 0


@pytest.mark.asyncio
async def test_detects_agpl_license(analyzer):
    """Should flag AGPL licenses as critical."""
    data = {"license": "AGPL-3.0"}
    findings = await analyzer.analyze("agpl-pkg", "npm", data)
    viral = [f for f in findings if "agpl" in f.title.lower()]
    assert len(viral) > 0
    assert viral[0].severity == "critical"


@pytest.mark.asyncio
async def test_no_finding_permissive_license(analyzer):
    """Permissive licenses should not trigger viral findings."""
    data = {"license": "MIT"}
    findings = await analyzer.analyze("mit-pkg", "npm", data)
    viral = [f for f in findings if "viral" in f.title.lower()]
    assert len(viral) == 0


@pytest.mark.asyncio
async def test_detects_license_change(analyzer):
    """Should detect license changes between versions."""
    data = {
        "versions": {
            "1.0.0": {"license": "MIT"},
            "1.1.0": {"license": "MIT"},
            "2.0.0": {"license": "GPL-3.0"},
        }
    }
    findings = await analyzer.analyze("changing-pkg", "npm", data)
    changed = [f for f in findings if "license changed" in f.title.lower()]
    assert len(changed) > 0


@pytest.mark.asyncio
async def test_no_finding_consistent_license(analyzer):
    """Consistent license across versions should not trigger findings."""
    data = {
        "versions": {
            "1.0.0": {"license": "MIT"},
            "1.1.0": {"license": "MIT"},
            "2.0.0": {"license": "MIT"},
        }
    }
    findings = await analyzer.analyze("consistent-pkg", "npm", data)
    changed = [f for f in findings if "license changed" in f.title.lower()]
    assert len(changed) == 0


@pytest.mark.asyncio
async def test_pypi_license(analyzer):
    """Should analyze PyPI package licenses."""
    data = {"info": {"license": "GPL-2.0"}}
    findings = await analyzer.analyze("gpl-pypi", "pypi", data)
    viral = [f for f in findings if "viral" in f.title.lower() or "gpl" in f.title.lower()]
    assert len(viral) > 0


@pytest.mark.asyncio
async def test_detects_non_standard_license(analyzer):
    """Should flag non-standard/custom licenses."""
    data = {"license": "MyCustomLicense-v1"}
    findings = await analyzer.analyze("custom-pkg", "npm", data)
    custom = [f for f in findings if "non-standard" in f.title.lower()]
    assert len(custom) > 0
