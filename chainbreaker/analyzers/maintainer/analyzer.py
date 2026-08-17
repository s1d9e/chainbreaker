"""Maintainer reputation analyzer.

Detects suspicious maintainer patterns:
- New/young maintainer accounts
- Sudden maintainer changes
- Account takeover indicators
- Low publish history
- Email domain reputation
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from chainbreaker.analyzers.registry import BaseAnalyzer

if TYPE_CHECKING:
    from chainbreaker.core.output import Finding

logger = logging.getLogger(__name__)

SUSPICIOUS_EMAIL_DOMAINS = {
    "guerrillamail.com",
    "tempmail.com",
    "throwaway.email",
    "temp-mail.org",
    "guerrillamailblock.com",
    "grr.la",
    "sharklasers.com",
    "guerrillamail.info",
    "dispostable.com",
    "yopmail.com",
    "yopmail.fr",
    "mailinator.com",
    "trashmail.com",
    "trashmail.net",
    "maildrop.cc",
    "fakeinbox.com",
    "tempinbox.com",
    "mohmal.com",
    "10minutemail.com",
    "getnada.com",
}

KNOWN_ORGS = {
    "google",
    "facebook",
    "meta",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "vercel",
    "nextjs",
    "vuejs",
    "angular",
    "react",
    "svelte",
    "webpack",
    "npm",
    "github",
    "gitlab",
    "bitbucket",
    "apache",
    "linux",
    "mozilla",
    "elastic",
    "docker",
    "kubernetes",
    "grafana",
    "prometheus",
}


class MaintainerAnalyzer(BaseAnalyzer):
    """Analyze maintainer reputation and account trustworthiness."""

    name = "maintainer"
    description = "Analyzes maintainer reputation and account trust signals"
    supported_registries = ["npm", "pypi"]

    def __init__(self, **kwargs: Any):
        super().__init__(**kwargs)
        self.min_account_age_days = self.config.get("min_account_age_days", 30)

    async def analyze(
        self,
        package_name: str,
        registry: str,
        package_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        maintainers = await self._get_maintainers(package_data, registry)

        for maintainer in maintainers:
            findings.extend(self._analyze_maintainer(maintainer, package_name, registry))

        if not maintainers:
            findings.append(
                self._create_finding(
                    severity="low",
                    title="No maintainer information found",
                    description=f"Package '{package_name}' has no identifiable maintainer.",
                    evidence={"maintainers_count": 0},
                    recommendation="Packages without clear maintainers are harder to trust.",
                    cwe="CWE-250",
                )
            )

        findings.extend(self._check_maintainer_changes(package_data, registry))

        return findings

    async def _get_maintainers(self, data: dict[str, Any], registry: str) -> list[dict[str, Any]]:
        """Extract maintainer information from package data."""
        maintainers: list[dict[str, Any]] = []

        if registry == "npm":
            raw_maintainers = data.get("maintainers", [])
            for m in raw_maintainers:
                maintainers.append(
                    {
                        "name": m.get("name", ""),
                        "email": m.get("email", ""),
                        "username": m.get("name", ""),
                    }
                )

            time_data = data.get("time", {})
            created = time_data.get("created", "")
            modified = time_data.get("modified", "")
            if created:
                if maintainers:
                    maintainers[0]["created"] = created
                if modified:
                    maintainers[0]["modified"] = modified

        elif registry == "pypi":
            info = data.get("info", {})
            author = info.get("author", "")
            author_email = info.get("author_email", "")
            maintainer = info.get("maintainer", "")
            maintainer_email = info.get("maintainer_email", "")

            if author:
                maintainers.append(
                    {
                        "name": author,
                        "email": author_email,
                        "username": author,
                        "role": "author",
                    }
                )
            if maintainer:
                maintainers.append(
                    {
                        "name": maintainer,
                        "email": maintainer_email,
                        "username": maintainer,
                        "role": "maintainer",
                    }
                )

        return maintainers

    def _analyze_maintainer(
        self,
        maintainer: dict[str, Any],
        package_name: str,
        _registry: str,
    ) -> list[Finding]:
        """Analyze a single maintainer for suspicious indicators."""
        findings: list[Finding] = []
        name = maintainer.get("name", "unknown")
        email = maintainer.get("email", "")

        if email:
            domain = email.split("@")[-1].lower() if "@" in email else ""
            if domain in SUSPICIOUS_EMAIL_DOMAINS:
                findings.append(
                    self._create_finding(
                        severity="medium",
                        title=f"Maintainer uses disposable email: {domain}",
                        description=(
                            f"Maintainer '{name}' uses a disposable/temporary email provider "
                            f"({domain}). This is a common pattern in package hijacking."
                        ),
                        evidence={
                            "maintainer": name,
                            "email": email,
                            "domain": domain,
                        },
                        recommendation="Contact maintainers through more permanent channels.",
                        cwe="CWE-250",
                    )
                )

        created = maintainer.get("created", "")
        if created:
            try:
                created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                now = datetime.now(timezone.utc)
                age_days = (now - created_dt).days

                if age_days < self.min_account_age_days:
                    severity = "high" if age_days < 7 else "medium"
                    findings.append(
                        self._create_finding(
                            severity=severity,
                            title=f"Maintainer account is only {age_days} days old",
                            description=(
                                f"Maintainer '{name}' created their account "
                                f"only {age_days} days ago. Very new accounts "
                                f"are higher risk for package takeover."
                            ),
                            evidence={
                                "maintainer": name,
                                "account_age_days": age_days,
                                "created": created,
                            },
                            recommendation=(
                                "Verify the maintainer's identity "
                                "through other channels."
                            ),
                            cwe="CWE-250",
                        )
                    )
            except (ValueError, TypeError):
                pass

        if not name or name == "unknown":
            findings.append(
                self._create_finding(
                    severity="low",
                    title="Anonymous maintainer",
                    description=(
                        f"Package '{package_name}' has a maintainer "
                        f"with no identifiable name."
                    ),
                    evidence={"maintainer": maintainer},
                    recommendation="Anonymous maintainers are harder to hold accountable.",
                    cwe="CWE-250",
                )
            )

        return findings

    def _check_maintainer_changes(self, data: dict[str, Any], registry: str) -> list[Finding]:
        """Check for suspicious maintainer changes over time."""
        findings: list[Finding] = []

        if registry == "npm":
            time_data = data.get("time", {})
            versions = data.get("versions", {})

            created = time_data.get("created", "")
            modified = time_data.get("modified", "")

            if created and modified:
                try:
                    created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    modified_dt = datetime.fromisoformat(modified.replace("Z", "+00:00"))
                    span_days = (modified_dt - created_dt).days

                    if span_days > 365 * 3:
                        recent_versions = []
                        for ver, date_str in time_data.items():
                            if ver in ("created", "modified"):
                                continue
                            try:
                                ver_dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                                days_ago = (datetime.now(timezone.utc) - ver_dt).days
                                if days_ago < 30:
                                    recent_versions.append(ver)
                            except (ValueError, TypeError):
                                continue

                        if recent_versions:
                            first_maintainers = []
                            for ver in list(versions.keys())[:3]:
                                ver_data = versions.get(ver, {})
                                for m in ver_data.get("maintainers", []):
                                    first_maintainers.append(m.get("name", ""))

                            last_maintainers = []
                            if recent_versions:
                                last_ver = versions.get(recent_versions[-1], {})
                                for m in last_ver.get("maintainers", []):
                                    last_maintainers.append(m.get("name", ""))

                            old_set = set(first_maintainers)
                            new_set = set(last_maintainers)
                            if old_set and new_set and not old_set.intersection(new_set):
                                findings.append(
                                    self._create_finding(
                                        severity="high",
                                        title="All maintainers changed recently",
                                        description=(
                                            f"Package has been maintained for "
                                            f"{span_days} days, but all maintainers "
                                            f"changed in the last 30 days. This is "
                                            f"a strong indicator of package takeover."
                                        ),
                                        evidence={
                                            "original_maintainers": list(old_set),
                                            "current_maintainers": list(new_set),
                                            "recent_versions": recent_versions,
                                        },
                                        recommendation=(
                                            "URGENT: Investigate if this "
                                            "package was taken over."
                                        ),
                                        cwe="CWE-284",
                                    )
                                )
                except (ValueError, TypeError):
                    pass

        return findings
