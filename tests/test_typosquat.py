"""Tests for typosquat analyzer."""

import pytest

from chainbreaker.analyzers.typosquat.analyzer import TyposquatAnalyzer
from chainbreaker.core.cache import Cache
from chainbreaker.core.http import HTTPClient


@pytest.fixture
def analyzer():
    http = HTTPClient()
    cache = Cache(db_path=":memory:")
    return TyposquatAnalyzer(http=http, cache=cache, config={"similarity_threshold": 0.7})


@pytest.mark.asyncio
async def test_typosquat_lodash_lodas(analyzer):
    """'lodas' should be flagged as typosquat of 'lodash'."""
    data = {"name": "lodas", "description": "A utility library"}
    findings = await analyzer.analyze("lodas", "npm", data)
    assert any("lodash" in f.title for f in findings)


@pytest.mark.asyncio
async def test_typosquat_react_reacct(analyzer):
    """'reacct' should be flagged as typosquat of 'react'."""
    data = {"name": "reacct", "description": "UI library"}
    findings = await analyzer.analyze("reacct", "npm", data)
    assert any("react" in f.title.lower() for f in findings)


@pytest.mark.asyncio
async def test_no_false_positive_for_legitimate(analyzer):
    """'express' should not be flagged as typosquatting."""
    data = {"name": "express", "description": "Fast web framework"}
    findings = await analyzer.analyze("express", "npm", data)
    typosquat_findings = [f for f in findings if "typosquatting" in f.title.lower()]
    assert len(typosquat_findings) == 0


@pytest.mark.asyncio
async def test_excessive_numbers(analyzer):
    """Package with excessive numbers should be flagged."""
    data = {"name": "a1b2c3d4e5f6", "description": "mystery"}
    findings = await analyzer.analyze("a1b2c3d4e5f6", "npm", data)
    assert any("numbers" in f.title.lower() for f in findings)


@pytest.mark.asyncio
async def test_long_name(analyzer):
    """Unusually long package name should be flagged."""
    long_name = "a" * 60
    data = {"name": long_name, "description": "test"}
    findings = await analyzer.analyze(long_name, "npm", data)
    assert any("long" in f.title.lower() for f in findings)


@pytest.mark.asyncio
async def test_hyphen_confusion(analyzer):
    """Package with suspicious hyphen should be flagged."""
    data = {"name": "lodash-helper", "description": "helper"}
    findings = await analyzer.analyze("lodash-helper", "npm", data)
    assert any("hyphen" in f.title.lower() for f in findings)


@pytest.mark.asyncio
async def test_similarity_score_exact(analyzer):
    """Test exact normalized match."""
    score, match_type = analyzer._similarity_score("Lodash", "lodash")
    assert score == 1.0


@pytest.mark.asyncio
async def test_similarity_score_levenshtein(analyzer):
    """Test Levenshtein similarity for close names."""
    score, match_type = analyzer._similarity_score("lodas", "lodash")
    assert score > 0.7


@pytest.mark.asyncio
async def test_levenshtein_distance(analyzer):
    """Test Levenshtein distance calculation."""
    assert analyzer._levenshtein("", "") == 0
    assert analyzer._levenshtein("abc", "abc") == 0
    assert analyzer._levenshtein("abc", "ac") == 1
    assert analyzer._levenshtein("kitten", "sitting") == 3


@pytest.mark.asyncio
async def test_normalize(analyzer):
    """Test package name normalization."""
    assert analyzer._normalize("lodash") == "lodash"
    assert analyzer._normalize("Lodash") == "lodash"
    assert analyzer._normalize("my-package") == "mypackage"
    assert analyzer._normalize("my_package") == "mypackage"
    assert analyzer._normalize("@scope/name") == "scopename"
