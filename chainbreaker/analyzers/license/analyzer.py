"""License compliance analyzer.

Detects license issues:
- Viral licenses (GPL, AGPL, SSPL) in dependencies
- Missing license information
- License changes between versions
- Incompatible license combinations
- Custom/non-standard licenses
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from chainbreaker.analyzers.registry import BaseAnalyzer

if TYPE_CHECKING:
    from chainbreaker.core.output import Finding

logger = logging.getLogger(__name__)

VIRAL_LICENSES = {
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "SSPL-1.0",
    "EUPL-1.1",
    "EUPL-1.2",
}

PERMISSIVE_LICENSES = {
    "MIT",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Apache-2.0",
    "0BSD",
    "Unlicense",
    "CC0-1.0",
    "CC-BY-4.0",
}

RESTRICTIVE_LICENSES = {
    "MPL-2.0",
    "LGPL-2.1",
    "LGPL-3.0",
    "CDDL-1.0",
    "EPL-1.0",
    "EPL-2.0",
}

LICENSE_ALIASES: dict[str, str] = {
    "gpl2": "GPL-2.0",
    "gpl3": "GPL-3.0",
    "agpl": "AGPL-3.0",
    "apache": "Apache-2.0",
    "apache2": "Apache-2.0",
    "bsd": "BSD-3-Clause",
    "bsd2": "BSD-2-Clause",
    "bsd3": "BSD-3-Clause",
    "lgpl": "LGPL-3.0",
    "lgpl2": "LGPL-2.1",
    "lgpl3": "LGPL-3.0",
    "mpl": "MPL-2.0",
    "epl": "EPL-2.0",
    "unlicensed": "Unlicense",
    "public domain": "CC0-1.0",
}


class LicenseAnalyzer(BaseAnalyzer):
    """Analyze package licenses for compliance issues."""

    name = "license"
    description = "Analyzes license compliance and compatibility"
    supported_registries = ["npm", "pypi"]

    def __init__(self, **kwargs: Any):
        super().__init__(**kwargs)
        self.viral_licenses = set(self.config.get("viral_licenses", list(VIRAL_LICENSES)))

    async def analyze(
        self,
        package_name: str,
        registry: str,
        package_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        license_info = self._extract_license(package_data, registry)

        if not license_info:
            findings.append(
                self._create_finding(
                    severity="medium",
                    title="Missing license information",
                    description=(
                        f"Package '{package_name}' does not specify a license. "
                        f"This makes it legally risky to use."
                    ),
                    evidence={"license_field": None},
                    recommendation="Contact the maintainer to request license information.",
                    cwe="CWE-497",
                )
            )
        else:
            findings.extend(self._check_viral_license(license_info, package_name))
            findings.extend(self._check_custom_license(license_info, package_name))

        findings.extend(self._check_license_consistency(package_data, registry, package_name))

        return findings

    def _extract_license(self, data: dict[str, Any], registry: str) -> str | None:
        """Extract license information from package data."""
        if registry == "npm":
            license_info = data.get("license")
            if isinstance(license_info, str):
                return license_info
            if isinstance(license_info, dict):
                return license_info.get("type", "")

            latest_version = data.get("dist-tags", {}).get("latest", "")
            if latest_version:
                ver_data = data.get("versions", {}).get(latest_version, {})
                if isinstance(ver_data, dict):
                    lic = ver_data.get("license", "")
                    if isinstance(lic, str):
                        return lic
                    if isinstance(lic, dict):
                        return lic.get("type", "")

        elif registry == "pypi":
            info = data.get("info", {})
            return info.get("license", "") or info.get("license_expression", "")

        return ""

    def _normalize_license(self, license_str: str) -> str:
        """Normalize a license identifier."""
        normalized = license_str.strip()
        lower = normalized.lower().replace(" ", "").replace("-", "")
        for alias, canonical in LICENSE_ALIASES.items():
            if lower == alias.lower().replace("-", ""):
                return canonical
        return normalized

    def _check_viral_license(self, license_info: str, package_name: str) -> list[Finding]:
        """Check for viral/copyleft licenses."""
        findings: list[Finding] = []

        normalized = self._normalize_license(license_info)
        for viral in self.viral_licenses:
            if viral.lower().replace("-", "") in normalized.lower().replace("-", ""):
                severity = "critical" if "AGPL" in viral or "SSPL" in viral else "high"
                findings.append(
                    self._create_finding(
                        severity=severity,
                        title=f"Viral license detected: {viral}",
                        description=(
                            f"Package '{package_name}' uses license '{license_info}' ({viral}). "
                            f"Viral licenses require derivative works to be released under the "
                            f"same license. This may have legal implications for your project."
                        ),
                        evidence={
                            "license": license_info,
                            "normalized": viral,
                            "type": "viral",
                        },
                        recommendation=(
                            "Review the license terms carefully. If your project is proprietary, "
                            "consider finding an alternative with a permissive license."
                        ),
                        cwe="CWE-497",
                    )
                )

        return findings

    def _check_custom_license(self, license_info: str, package_name: str) -> list[Finding]:
        """Check for custom or non-standard licenses."""
        findings: list[Finding] = []

        all_known = VIRAL_LICENSES | PERMISSIVE_LICENSES | RESTRICTIVE_LICENSES
        normalized = self._normalize_license(license_info)

        is_known = False
        for known in all_known:
            if known.lower().replace("-", "") in normalized.lower().replace("-", ""):
                is_known = True
                break

        if not is_known and license_info:
            findings.append(
                self._create_finding(
                    severity="medium",
                    title=f"Non-standard license: {license_info}",
                    description=(
                        f"Package '{package_name}' uses license '{license_info}' which is not "
                        f"recognized as a standard OSI-approved license. Custom licenses may have "
                        f"restrictive terms."
                    ),
                    evidence={"license": license_info},
                    recommendation="Read the full license text to understand the terms.",
                    cwe="CWE-497",
                )
            )

        return findings

    def _check_license_consistency(
        self, data: dict[str, Any], registry: str, package_name: str
    ) -> list[Finding]:
        """Check for license changes between versions."""
        findings: list[Finding] = []

        if registry == "npm":
            versions = data.get("versions", {})
            licenses: dict[str, str] = {}

            for ver, ver_data in versions.items():
                if not isinstance(ver_data, dict):
                    continue
                lic = ver_data.get("license", "")
                if isinstance(lic, dict):
                    lic = lic.get("type", "")
                if isinstance(lic, str) and lic:
                    licenses[ver] = lic

            unique_licenses = set(licenses.values())
            if len(unique_licenses) > 1:
                findings.append(
                    self._create_finding(
                        severity="medium",
                        title="License changed between versions",
                        description=(
                            f"Package '{package_name}' has used different "
                            f"licenses across versions: "
                            f"{', '.join(sorted(unique_licenses))}. "
                            f"License changes may affect your legal compliance."
                        ),
                        evidence={
                            "licenses_found": sorted(unique_licenses),
                            "version_licenses": {
                                v: licenses[v] for v in list(licenses.keys())[-5:]
                            },
                        },
                        recommendation=(
                            "Review the license history and ensure "
                            "compliance with the current license."
                        ),
                        cwe="CWE-497",
                    )
                )

        return findings
