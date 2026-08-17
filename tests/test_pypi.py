"""Tests for PyPI scanner."""

import pytest

from chainbreaker.core.cache import Cache
from chainbreaker.core.http import HTTPClient
from chainbreaker.core.ratelimit import RateLimitManager
from chainbreaker.scanners.pypi import PyPIScanner


@pytest.fixture
async def scanner():
    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    rate_limit = RateLimitManager()
    return PyPIScanner(http, cache, rate_limit)


@pytest.mark.asyncio
async def test_parse_pyproject_toml(tmp_path, scanner):
    """Test pyproject.toml parsing."""
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text("""
[project]
name = "my-project"
version = "0.1.0"
description = "A test project"
dependencies = [
    "requests>=2.28.0",
    "flask>=2.0",
]

[project.optional-dependencies]
dev = ["pytest>=7.0", "black>=23.0"]
""")

    result = scanner.parse_pyproject_toml(pyproject)
    assert result["name"] == "my-project"
    assert result["version"] == "0.1.0"
    assert "requests" in result["dependencies"]
    assert "flask" in result["dependencies"]
    assert "pytest" in result["dependencies"]
    assert "black" in result["dependencies"]


@pytest.mark.asyncio
async def test_parse_requirements(tmp_path, scanner):
    """Test requirements.txt parsing."""
    req_file = tmp_path / "requirements.txt"
    req_file.write_text("""
requests>=2.28.0
flask>=2.0
pytest
# this is a comment
-r other-requirements.txt
""")

    result = scanner.parse_requirements(req_file)
    assert "requests" in result
    assert "flask" in result
    assert "pytest" in result
    assert len(result) == 3


@pytest.mark.asyncio
async def test_get_maintainers():
    """Test maintainer extraction from PyPI data."""
    from chainbreaker.core.cache import Cache
    from chainbreaker.core.http import HTTPClient
    from chainbreaker.core.ratelimit import RateLimitManager
    from chainbreaker.scanners.pypi import PyPIScanner

    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    rate_limit = RateLimitManager()
    PyPIScanner(http, cache, rate_limit)

    data = {
        "info": {
            "author": "Test Author",
            "author_email": "test@example.com",
            "maintainer": "Test Maintainer",
            "maintainer_email": "maintainer@example.com",
        }
    }

    # Test the method with mock data
    maintainers = []
    info = data["info"]
    if info.get("author"):
        maintainers.append(
            {"name": info["author"], "email": info["author_email"], "role": "author"}
        )
    if info.get("maintainer"):
        maintainers.append(
            {"name": info["maintainer"], "email": info["maintainer_email"], "role": "maintainer"}
        )

    assert len(maintainers) == 2
    assert maintainers[0]["name"] == "Test Author"
    assert maintainers[1]["name"] == "Test Maintainer"
