"""Tests for SBOM generator."""

import pytest

from chainbreaker.scanners.sbom import SBOMGenerator


@pytest.fixture
def generator():
    return SBOMGenerator()


def test_spdx_generation(generator):
    """Test SPDX SBOM generation."""
    packages = [
        {"name": "express", "version": "4.18.0", "integrity": "sha512-abc123"},
        {"name": "lodash", "version": "4.17.21", "license": "MIT"},
    ]

    sbom = generator.generate_spdx("my-project", packages)

    assert sbom["spdxVersion"] == "SPDX-2.3"
    assert sbom["name"] == "my-project-sbom"
    assert len(sbom["packages"]) == 2
    assert len(sbom["relationships"]) == 2
    assert sbom["packages"][0]["name"] == "express"
    assert sbom["packages"][0]["versionInfo"] == "4.18.0"


def test_spdx_checksums(generator):
    """Test SPDX checksum handling."""
    packages = [
        {"name": "test", "version": "1.0.0", "integrity": "sha256-abcdef1234567890"},
    ]

    sbom = generator.generate_spdx("test", packages)
    pkg = sbom["packages"][0]
    assert len(pkg["checksums"]) == 1
    assert pkg["checksums"][0]["algorithm"] == "SHA256"
    assert pkg["checksums"][0]["checksumValue"] == "abcdef1234567890"


def test_cyclonedx_generation(generator):
    """Test CycloneDX SBOM generation."""
    packages = [
        {"name": "express", "version": "4.18.0", "registry": "npm"},
        {"name": "flask", "version": "2.3.0", "registry": "pypi", "license": "BSD-3-Clause"},
    ]

    sbom = generator.generate_cyclonedx("my-project", packages)

    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert len(sbom["components"]) == 2
    assert sbom["components"][0]["name"] == "express"
    assert sbom["components"][0]["purl"] == "pkg:npm/express@4.18.0"
    assert sbom["components"][1]["purl"] == "pkg:pypi/flask@2.3.0"


def test_purl_generation(generator):
    """Test PURL generation."""
    assert (
        generator._build_purl({"name": "express", "version": "4.18.0", "registry": "npm"})
        == "pkg:npm/express@4.18.0"
    )
    assert (
        generator._build_purl({"name": "flask", "version": "2.3.0", "registry": "pypi"})
        == "pkg:pypi/flask@2.3.0"
    )
    assert (
        generator._build_purl({"name": "unknown", "version": "1.0.0", "registry": "unknown"}) == ""
    )


def test_cyclonedx_hashes(generator):
    """Test CycloneDX hash handling."""
    packages = [
        {"name": "test", "version": "1.0.0", "integrity": "sha512-abc123"},
    ]

    sbom = generator.generate_cyclonedx("test", packages)
    comp = sbom["components"][0]
    assert "hashes" in comp
    assert comp["hashes"][0]["alg"] == "SHA-512"
