"""SBOM (Software Bill of Materials) generator for ChainBreaker."""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any


class SBOMGenerator:
    """Generate Software Bill of Materials in SPDX and CycloneDX formats."""

    def __init__(self, tool_name: str = "ChainBreaker", tool_version: str = "1.0.0"):
        self.tool_name = tool_name
        self.tool_version = tool_version

    def generate_spdx(
        self,
        package_name: str,
        packages: list[dict[str, Any]],
        document_name: str = "",
    ) -> dict[str, Any]:
        """Generate SPDX 2.3 format SBOM."""
        doc_name = document_name or f"{package_name}-sbom"
        now = datetime.now(timezone.utc).isoformat()

        spdx_packages = []
        relationships = []

        for i, pkg in enumerate(packages):
            pkg_id = f"SPDXRef-Package-{i}"
            name = pkg.get("name", f"unknown-{i}")
            version = pkg.get("version", "unknown")
            spdx_pkg = {
                "SPDXID": pkg_id,
                "name": name,
                "versionInfo": version,
                "supplier": "NOASSERTION",
                "downloadLocation": pkg.get("download_url", "NOASSERTION"),
                "filesAnalyzed": False,
                "checksums": [],
            }
            integrity = pkg.get("integrity", "")
            if integrity:
                if integrity.startswith("sha512-"):
                    spdx_pkg["checksums"].append(
                        {
                            "algorithm": "SHA512",
                            "checksumValue": integrity[7:],
                        }
                    )
                elif integrity.startswith("sha256-"):
                    spdx_pkg["checksums"].append(
                        {
                            "algorithm": "SHA256",
                            "checksumValue": integrity[7:],
                        }
                    )

            license_pkg = pkg.get("license", "")
            if license_pkg:
                spdx_pkg["licenseConcluded"] = license_pkg
                spdx_pkg["licenseDeclared"] = license_pkg
            else:
                spdx_pkg["licenseConcluded"] = "NOASSERTION"
                spdx_pkg["licenseDeclared"] = "NOASSERTION"

            description = pkg.get("description", "")
            if description:
                spdx_pkg["summary"] = description

            spdx_packages.append(spdx_pkg)
            relationships.append(
                {
                    "spdxElementId": "SPDXRef-DOCUMENT",
                    "relationshipType": "DEPENDS_ON",
                    "relatedSpdxElement": pkg_id,
                }
            )

        return {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": doc_name,
            "documentNamespace": f"https://github.com/s1d9e/chainbreaker/{doc_name}",
            "creationInfo": {
                "created": now,
                "creators": [
                    f"Tool: {self.tool_name}-{self.tool_version}",
                ],
                "licenseListVersion": "3.19",
            },
            "packages": spdx_packages,
            "relationships": relationships,
        }

    def generate_cyclonedx(
        self,
        package_name: str,
        packages: list[dict[str, Any]],
        spec_version: str = "1.5",
    ) -> dict[str, Any]:
        """Generate CycloneDX format SBOM."""
        now = datetime.now(timezone.utc).isoformat()

        components = []
        for pkg in packages:
            component: dict[str, Any] = {
                "type": "library",
                "name": pkg.get("name", "unknown"),
                "version": pkg.get("version", "unknown"),
            }

            description = pkg.get("description", "")
            if description:
                component["description"] = description

            supplier = pkg.get("supplier", "")
            if supplier:
                component["supplier"] = {"name": supplier}

            hashes = []
            integrity = pkg.get("integrity", "")
            if integrity:
                if integrity.startswith("sha512-"):
                    hashes.append({"alg": "SHA-512", "content": integrity[7:]})
                elif integrity.startswith("sha256-"):
                    hashes.append({"alg": "SHA-256", "content": integrity[7:]})
            if hashes:
                component["hashes"] = hashes

            license_pkg = pkg.get("license", "")
            if license_pkg:
                component["licenses"] = [{"license": {"name": license_pkg}}]

            purl = self._build_purl(pkg)
            if purl:
                component["purl"] = purl

            external_refs = []
            homepage = pkg.get("homepage", "")
            if homepage:
                external_refs.append(
                    {
                        "type": "website",
                        "url": homepage,
                    }
                )
            repo = pkg.get("repository", "")
            if repo:
                external_refs.append(
                    {
                        "type": "vcs",
                        "url": repo,
                    }
                )
            if external_refs:
                component["externalReferences"] = external_refs

            components.append(component)

        return {
            "bomFormat": "CycloneDX",
            "specVersion": spec_version,
            "serialNumber": hashlib.sha256(f"{package_name}{now}".encode()).hexdigest(),
            "version": 1,
            "metadata": {
                "timestamp": now,
                "tools": [
                    {
                        "vendor": "s1d9e",
                        "name": self.tool_name,
                        "version": self.tool_version,
                    }
                ],
                "component": {
                    "type": "application",
                    "name": package_name,
                },
            },
            "components": components,
        }

    def _build_purl(self, pkg: dict[str, Any]) -> str:
        """Build a Package URL (PURL) for a package."""
        name = pkg.get("name", "")
        version = pkg.get("version", "")
        registry = pkg.get("registry", "")

        if registry == "npm":
            return f"pkg:npm/{name}@{version}" if version else f"pkg:npm/{name}"
        if registry == "pypi":
            return f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}"

        return ""

    def generate_from_results(
        self,
        package_name: str,
        registry: str,
        dependencies: dict[str, str],
        format_type: str = "spdx",
    ) -> dict[str, Any] | str:
        """Generate SBOM from scan results."""
        packages = [
            {
                "name": name,
                "version": version,
                "registry": registry,
            }
            for name, version in dependencies.items()
        ]

        if format_type == "spdx":
            return self.generate_spdx(package_name, packages)
        if format_type == "cyclonedx":
            return self.generate_cyclonedx(package_name, packages)
        return self.generate_spdx(package_name, packages)
