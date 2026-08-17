"""Version anomaly analyzer.

Detects suspicious versioning patterns:
- Sudden major version jumps
- Version downgrade attacks
- Suspicious pre-release patterns
- Unusual version numbering
- Version gaps (missing intermediate versions)
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from chainbreaker.analyzers.registry import BaseAnalyzer

if TYPE_CHECKING:
    from chainbreaker.core.output import Finding

logger = logging.getLogger(__name__)


def parse_version(version: str) -> tuple[int, int, int, str, str]:
    """Parse semver string into (major, minor, patch, prerelease, build)."""
    match = re.match(
        r"^v?(\d+)\.(\d+)\.(\d+)(?:-([a-zA-Z0-9.]+))?(?:\+([a-zA-Z0-9.]+))?$",
        version.strip(),
    )
    if match:
        return (
            int(match.group(1)),
            int(match.group(2)),
            int(match.group(3)),
            match.group(4) or "",
            match.group(5) or "",
        )
    return (0, 0, 0, version, "")


class VersionAnalyzer(BaseAnalyzer):
    """Analyze version history for anomalies and attacks."""

    name = "version"
    description = "Detects suspicious versioning patterns and anomalies"
    supported_registries = ["npm", "pypi"]

    async def analyze(
        self,
        package_name: str,
        registry: str,
        package_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        versions = self._get_versions(package_data, registry)
        if not versions:
            return findings

        findings.extend(self._check_version_jump(versions, package_name))
        findings.extend(self._check_downgrade(versions, package_name))
        findings.extend(self._check_prerelease_patterns(versions, package_name))
        findings.extend(self._check_version_gaps(versions, package_name))
        findings.extend(self._check_unusual_patterns(versions, package_name))

        return findings

    def _get_versions(self, data: dict[str, Any], registry: str) -> list[str]:
        """Extract ordered version list from package data."""
        if registry == "npm":
            time_data = data.get("time", {})
            versions_with_time: list[tuple[str, str]] = []
            for ver, date_str in time_data.items():
                if ver in ("created", "modified"):
                    continue
                if isinstance(date_str, str):
                    versions_with_time.append((ver, date_str))
            versions_with_time.sort(key=lambda x: x[1])
            return [v[0] for v in versions_with_time]

        if registry == "pypi":
            releases = data.get("releases", {})
            return list(releases.keys())

        return []

    def _check_version_jump(self, versions: list[str], package_name: str) -> list[Finding]:
        """Detect suspicious major version jumps."""
        findings: list[Finding] = []

        if len(versions) < 2:
            return findings

        for i in range(1, len(versions)):
            prev = parse_version(versions[i - 1])
            curr = parse_version(versions[i])

            major_jump = curr[0] - prev[0]
            minor_jump = curr[1] - prev[1]

            if major_jump > 5:
                findings.append(
                    self._create_finding(
                        severity="high",
                        title=f"Suspicious major version jump: {versions[i - 1]} -> {versions[i]}",
                        description=(
                            f"Package '{package_name}' jumped {major_jump} major versions "
                            f"({versions[i - 1]} -> {versions[i]}). This is unusual and could "
                            f"indicate a compromised release."
                        ),
                        evidence={
                            "from_version": versions[i - 1],
                            "to_version": versions[i],
                            "major_jump": major_jump,
                        },
                        recommendation=(
                            "Review changelog and diff between "
                            "these versions carefully."
                        ),
                        cwe="CWE-494",
                    )
                )
            elif major_jump > 0 and minor_jump > 20:
                findings.append(
                    self._create_finding(
                        severity="medium",
                        title=f"Large minor version jump: {versions[i - 1]} -> {versions[i]}",
                        description=(
                            f"Package '{package_name}' had a large minor version jump "
                            f"({versions[i - 1]} -> {versions[i]})."
                        ),
                        evidence={
                            "from_version": versions[i - 1],
                            "to_version": versions[i],
                            "minor_jump": minor_jump,
                        },
                        recommendation="Review recent changes for unexpected modifications.",
                    )
                )

        return findings

    def _check_downgrade(self, versions: list[str], package_name: str) -> list[Finding]:
        """Detect version downgrades (common in supply chain attacks).

        Only compares stable versions within the same major version line.
        Prerelease versions are excluded. Cross-major comparisons are excluded
        because npm commonly publishes patches for older major versions after
        a new major version is released.
        """
        findings: list[Finding] = []

        stable_versions: list[tuple[str, tuple[int, int, int, str, str]]] = []
        for ver in versions:
            parsed = parse_version(ver)
            if not parsed[3]:
                stable_versions.append((ver, parsed))

        for i in range(1, len(stable_versions)):
            prev_ver, prev = stable_versions[i - 1]
            curr_ver, curr = stable_versions[i]

            if curr[0] != prev[0]:
                continue

            if curr < prev:
                findings.append(
                    self._create_finding(
                        severity="high",
                        title=f"Version downgrade detected: {prev_ver} -> {curr_ver}",
                        description=(
                            f"Package '{package_name}' was downgraded from "
                            f"{prev_ver} to {curr_ver}. Version downgrades are "
                            f"a common supply chain attack vector."
                        ),
                        evidence={
                            "from_version": prev_ver,
                            "to_version": curr_ver,
                            "type": "downgrade",
                        },
                        recommendation=(
                            "Investigate why a downgrade was published. "
                            "This is highly suspicious."
                        ),
                        cwe="CWE-494",
                    )
                )

        return findings

    def _check_prerelease_patterns(self, versions: list[str], package_name: str) -> list[Finding]:
        """Check for suspicious pre-release version patterns."""
        findings: list[Finding] = []

        suspicious_prerelease = ["rc", "beta", "alpha", "canary", "nightly"]
        prerelease_counts: dict[str, int] = dict.fromkeys(suspicious_prerelease, 0)

        for ver in versions:
            parsed = parse_version(ver)
            for pr in suspicious_prerelease:
                if parsed[3].startswith(pr):
                    prerelease_counts[pr] += 1

        for pr, count in prerelease_counts.items():
            if count > 20:
                findings.append(
                    self._create_finding(
                        severity="low",
                        title=f"Excessive {pr} pre-release versions: {count}",
                        description=(
                            f"Package '{package_name}' has {count} '{pr}' pre-release versions. "
                            f"This could indicate unstable releases or testing in production."
                        ),
                        evidence={"prerelease_type": pr, "count": count},
                        recommendation="Verify pre-release versions are intentional.",
                    )
                )

        return findings

    def _check_version_gaps(self, versions: list[str], _package_name: str) -> list[Finding]:
        """Detect unusual gaps in version numbering."""
        findings: list[Finding] = []

        if len(versions) < 3:
            return findings

        for i in range(1, len(versions) - 1):
            prev = parse_version(versions[i - 1])
            curr = parse_version(versions[i])
            next_ver = parse_version(versions[i + 1])

            if (
                curr[0] == prev[0]
                and curr[1] == prev[1]
                and next_ver[0] == curr[0]
                and next_ver[1] == curr[1]
            ):
                if curr[2] - prev[2] > 1 and next_ver[2] - curr[2] > 1:
                    findings.append(
                        self._create_finding(
                            severity="low",
                            title=f"Version gap detected around {versions[i]}",
                            description=(
                                f"Version numbering has gaps around {versions[i]}. "
                                f"Intermediate versions may have been unpublished."
                            ),
                            evidence={
                                "before": versions[i - 1],
                                "current": versions[i],
                                "after": versions[i + 1],
                            },
                            recommendation=(
                                "Unpublished versions could indicate "
                                "removed malicious releases."
                            ),
                        )
                    )

        return findings

    def _check_unusual_patterns(self, versions: list[str], package_name: str) -> list[Finding]:
        """Check for unusual version string patterns."""
        findings: list[Finding] = []

        for ver in versions:
            if re.search(r"[a-zA-Z]{5,}", ver) and not any(
                pr in ver.lower() for pr in ["alpha", "beta", "rc", "dev", "pre"]
            ):
                findings.append(
                    self._create_finding(
                        severity="low",
                        title=f"Unusual version string: {ver}",
                        description=(
                            f"Package '{package_name}' has a version '{ver}' with "
                            f"unusual naming that doesn't follow standard semver."
                        ),
                        evidence={"version": ver},
                        recommendation=(
                            "Unusual version strings may be attempts "
                            "to bypass version checks."
                        ),
                    )
                )

            if len(ver) > 30:
                findings.append(
                    self._create_finding(
                        severity="low",
                        title=f"Extremely long version string: {ver[:50]}...",
                        description=f"Version string is unusually long ({len(ver)} characters).",
                        evidence={"version": ver[:100], "length": len(ver)},
                        recommendation="Long version strings are atypical and worth investigating.",
                    )
                )

        return findings
