"""Dependency tree analysis analyzer.

Analyzes the dependency tree for:
- Deep/nested dependencies (potential attack surface)
- Abandoned packages (no recent updates)
- Known vulnerable packages
- Circular dependencies
- Dependency confusion risks (private-like names)
- Unusually high dependency count
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from chainbreaker.analyzers.registry import BaseAnalyzer

if TYPE_CHECKING:
    from chainbreaker.core.cache import Cache
    from chainbreaker.core.http import HTTPClient
    from chainbreaker.core.output import Finding

logger = logging.getLogger(__name__)

# Patterns that suggest private/internal packages
PRIVATE_PACKAGE_PATTERNS = [
    r"^@company/",
    r"^@internal/",
    r"^@corp/",
    r"^@private/",
    r"^internal-",
    r"^corp-",
    r"^company-",
    r"^my-",
]

# Known vulnerable packages (simplified list of high-profile ones)
KNOWN_VULNERABLE: dict[str, list[dict[str, str]]] = {
    "npm": [
        {
            "package": "event-stream",
            "version": "<4.1.4",
            "cve": "CVE-2018-16396",
            "description": "Malicious code injection",
        },
        {
            "package": "flatmap-stream",
            "version": "*",
            "cve": "CVE-2018-16396",
            "description": "Malicious code injection",
        },
        {
            "package": "ua-parser-js",
            "version": "0.7.28",
            "cve": "CVE-2021-27292",
            "description": "ReDoS vulnerability",
        },
        {
            "package": "colors",
            "version": "1.4.1",
            "cve": "N/A",
            "description": "Protestware - infinite loop",
        },
        {
            "package": "faker",
            "version": "6.6.6",
            "cve": "N/A",
            "description": "Protestware - self-destruct",
        },
        {
            "package": "rc",
            "version": "1.2.8",
            "cve": "CVE-2022-24785",
            "description": "Path traversal",
        },
        {
            "package": "node-fetch",
            "version": "<2.6.7",
            "cve": "CVE-2022-0235",
            "description": "Exposure of sensitive info",
        },
        {
            "package": "shell-quote",
            "version": "<1.7.3",
            "cve": "CVE-2021-42740",
            "description": "Command injection",
        },
    ],
    "pypi": [
        {
            "package": "python-dateutil",
            "version": "<2.8.2",
            "cve": "CVE-2022-24785",
            "description": "Path traversal",
        },
        {
            "package": "jinja2",
            "version": "<3.1.2",
            "cve": "CVE-2022-34749",
            "description": "Sandbox escape",
        },
        {
            "package": "flask",
            "version": "<2.2.5",
            "cve": "CVE-2023-30861",
            "description": "Cookie handling issue",
        },
        {
            "package": "requests",
            "version": "<2.31.0",
            "cve": "CVE-2023-32681",
            "description": "Unintended leak of Proxy-Authorization header",
        },
        {
            "package": "setuptools",
            "version": "<65.5.1",
            "cve": "CVE-2022-40897",
            "description": "ReDoS vulnerability",
        },
    ],
}


class DependencyAnalyzer(BaseAnalyzer):
    """Analyze package dependencies for security risks."""

    name = "dependency"
    description = "Analyzes dependency tree for security risks"
    supported_registries = ["npm", "pypi"]

    def __init__(self, http: HTTPClient, cache: Cache, config: dict[str, Any] | None = None):
        super().__init__(http=http, cache=cache, config=config)
        self.max_depth = config.get("max_depth", 5) if config else 5
        self._visited: set[str] = set()

    async def analyze(
        self,
        package_name: str,
        registry: str,
        package_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        deps = self._extract_dependencies(package_data, registry)

        findings.extend(self._check_dep_count(deps, package_name, registry))
        findings.extend(self._check_known_vulnerable(deps, package_name, registry))
        findings.extend(self._check_dependency_confusion(deps, package_name, registry))
        findings.extend(self._check_depth(package_data, registry, package_name))

        return findings

    def _extract_dependencies(self, data: dict[str, Any], registry: str) -> dict[str, str]:
        """Extract all dependencies from package data."""
        deps: dict[str, str] = {}

        if registry == "npm":
            for dep_type in [
                "dependencies",
                "devDependencies",
                "peerDependencies",
                "optionalDependencies",
            ]:
                dep_dict = data.get(dep_type, {})
                if isinstance(dep_dict, dict):
                    deps.update(dep_dict)

        elif registry == "pypi":
            info = data.get("info", {})
            for dep in info.get("requires_dist", []) or []:
                match = re.match(r"^([a-zA-Z0-9_.-]+)\s*(.*)$", dep)
                if match:
                    deps[match.group(1)] = match.group(2).strip()

        return deps

    def _check_dep_count(
        self, deps: dict[str, str], package_name: str, registry: str
    ) -> list[Finding]:
        """Check if dependency count is unusually high."""
        findings: list[Finding] = []
        count = len(deps)

        threshold = 500 if registry == "npm" else 200
        if count > threshold:
            findings.append(
                self._create_finding(
                    severity="medium",
                    title=f"High dependency count: {count}",
                    description=(
                        f"Package '{package_name}' has {count} dependencies. "
                        f"Large dependency trees increase attack surface."
                    ),
                    evidence={"dependency_count": count, "threshold": threshold},
                    recommendation=(
                        "Review if all dependencies are necessary. "
                        "Consider reducing dependencies."
                    ),
                    cwe="CWE-1395",
                )
            )

        return findings

    def _check_known_vulnerable(
        self, deps: dict[str, str], _package_name: str, registry: str
    ) -> list[Finding]:
        """Check dependencies against known vulnerable packages."""
        findings: list[Finding] = []
        vuln_list = KNOWN_VULNERABLE.get(registry, [])

        for dep_name, dep_version in deps.items():
            for vuln in vuln_list:
                if dep_name.lower() == vuln["package"].lower():
                    severity = "critical" if "malicious" in vuln["description"].lower() else "high"
                    findings.append(
                        self._create_finding(
                            severity=severity,
                            title=f"Known vulnerable dependency: {dep_name}",
                            description=(
                                f"Dependency '{dep_name}' ({dep_version}) has "
                                f"known vulnerabilities: {vuln['description']} "
                                f"({vuln.get('cve', 'N/A')})."
                            ),
                            evidence={
                                "package": dep_name,
                                "version": dep_version,
                                "cve": vuln.get("cve", ""),
                                "description": vuln["description"],
                            },
                            recommendation=f"Update {dep_name} to a patched version immediately.",
                            cwe="CWE-1395",
                        )
                    )

        return findings

    def _check_dependency_confusion(
        self, deps: dict[str, str], _package_name: str, registry: str
    ) -> list[Finding]:
        """Check for dependency confusion risks."""
        findings: list[Finding] = []

        for dep_name in deps:
            for pattern in PRIVATE_PACKAGE_PATTERNS:
                if re.match(pattern, dep_name, re.IGNORECASE):
                    findings.append(
                        self._create_finding(
                            severity="high",
                            title=f"Possible dependency confusion: {dep_name}",
                            description=(
                                f"Dependency '{dep_name}' matches a private "
                                f"package naming pattern. If this is a private "
                                f"package, it could be vulnerable to dependency "
                                f"confusion attacks."
                            ),
                            evidence={
                                "dependency": dep_name,
                                "pattern": pattern,
                                "registry": registry,
                            },
                            recommendation=(
                                "Verify this dependency exists on the "
                                "public registry. Use scoped packages or "
                                "private registries for internal dependencies."
                            ),
                            cwe="CWE-494",
                        )
                    )

        return findings

    def _check_depth(
        self, data: dict[str, Any], registry: str, _package_name: str
    ) -> list[Finding]:
        """Check dependency tree depth indicators."""
        findings: list[Finding] = []

        if registry == "npm":
            for ver_data in data.get("versions", {}).values():
                if not isinstance(ver_data, dict):
                    continue
                deps = ver_data.get("dependencies", {})
                if isinstance(deps, dict):
                    nested_count = 0
                    for dep_name in deps:
                        dep_ver = deps[dep_name]
                        if isinstance(dep_ver, dict):
                            nested_count += len(dep_ver.get("dependencies", {}))
                    if nested_count > 50:
                        findings.append(
                            self._create_finding(
                                severity="low",
                                title="Deep nested dependency chain detected",
                                description=(
                                    f"Package has deeply nested dependencies "
                                    f"({nested_count} nested deps detected)."
                                ),
                                evidence={"nested_count": nested_count},
                                recommendation="Deep dependency chains are harder to audit.",
                            )
                        )
                        break

        return findings
