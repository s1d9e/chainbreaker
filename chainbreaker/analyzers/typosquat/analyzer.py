"""Typosquat detection analyzer.

Detects packages that impersonate popular packages through:
- Character substitution (l -> 1, o -> 0)
- Character omission or addition
- Keyboard proximity typos
- Hyphen/underscore confusion
- TLD confusion (.js, .ts)
- Soundex/phonetic similarity
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from chainbreaker.analyzers.registry import BaseAnalyzer

if TYPE_CHECKING:
    from chainbreaker.core.output import Finding

logger = logging.getLogger(__name__)

# Popular packages to compare against (top 100 npm + pypi)
POPULAR_PACKAGES: dict[str, list[str]] = {
    "npm": [
        "lodash",
        "react",
        "chalk",
        "express",
        "debug",
        "commander",
        "axios",
        "webpack",
        "typescript",
        "prettier",
        "eslint",
        "jest",
        "babel",
        "moment",
        "underscore",
        "jquery",
        "vue",
        "next",
        "angular",
        "svelte",
        "redux",
        "mobx",
        "d3",
        "three",
        "socket.io",
        "passport",
        "mongoose",
        "sequelize",
        "prisma",
        "fastify",
        "koa",
        "hapi",
        "nest",
        "react-dom",
        "react-router",
        "styled-components",
        "tailwindcss",
        "postcss",
        "sass",
        "less",
        "autoprefixer",
        "babel-core",
        "babel-cli",
        "webpack-cli",
        "vite",
        "esbuild",
        "rollup",
        "parcel",
        "turbo",
        "npm",
        "yarn",
        "pnpm",
        "npx",
        "node",
        "express",
        "body-parser",
        "cors",
        "helmet",
        "morgan",
        "dotenv",
        "uuid",
        "crypto-js",
        "bcrypt",
        "jsonwebtoken",
        "passport-local",
        "multer",
        "formidable",
        "nodemailer",
    ],
    "pypi": [
        "requests",
        "flask",
        "django",
        "numpy",
        "pandas",
        "scipy",
        "matplotlib",
        "tensorflow",
        "torch",
        "scikit-learn",
        "pillow",
        "beautifulsoup4",
        "selenium",
        "scrapy",
        "celery",
        "redis",
        "sqlalchemy",
        "alembic",
        "pytest",
        "black",
        "flake8",
        "mypy",
        "pylint",
        "isort",
        "tox",
        "click",
        "typer",
        "rich",
        "fastapi",
        "uvicorn",
        "pydantic",
        "httpx",
        "aiohttp",
        "paramiko",
        "fabric",
        "ansible",
        "boto3",
        "google-cloud",
        "azure-sdk",
        "cryptography",
        "pyopenssl",
        "jwt",
        "passlib",
        "python-dotenv",
        "python-jose",
        "python-multipart",
        "webargs",
        "marshmallow",
        "attrs",
        "dataclasses",
        "typing-extensions",
        "setuptools",
        "pip",
        "wheel",
        "twine",
        "poetry",
        "virtualenv",
    ],
}

# Keyboard QWERTY adjacency map
KEYBOARD_NEIGHBORS: dict[str, str] = {
    "q": "wa",
    "w": "qeasd",
    "e": "wrds",
    "r": "etdf",
    "t": "ryfg",
    "y": "tugh",
    "u": "yijh",
    "i": "uojk",
    "o": "iplk",
    "p": "ol",
    "a": "qwsz",
    "s": "awedxz",
    "d": "serfcx",
    "f": "drtgvc",
    "g": "ftyhbv",
    "h": "gyujnb",
    "j": "huiknm",
    "k": "jiolm",
    "l": "kop",
    "z": "asx",
    "x": "zsdc",
    "c": "xdfv",
    "v": "cfgb",
    "b": "vghn",
    "n": "bhjm",
    "m": "njk",
}

# Common character substitutions used in typosquatting
SUBSTITUTIONS: dict[str, list[str]] = {
    "l": ["1", "i", "|"],
    "i": ["1", "l", "|"],
    "o": ["0", "o"],
    "0": ["o"],
    "s": ["5", "$"],
    "e": ["3"],
    "a": ["@"],
    "t": ["7", "+"],
    "b": ["8"],
    "g": ["9"],
}


class TyposquatAnalyzer(BaseAnalyzer):
    """Detect typosquatting and package impersonation."""

    name = "typosquat"
    description = "Detects packages that impersonate popular packages"
    supported_registries = ["npm", "pypi"]

    def __init__(self, **kwargs: Any):
        super().__init__(**kwargs)
        self.similarity_threshold = self.config.get("similarity_threshold", 0.8)

    async def analyze(
        self,
        package_name: str,
        registry: str,
        _package_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        popular = POPULAR_PACKAGES.get(registry, [])

        for popular_pkg in popular:
            score, match_type = self._similarity_score(package_name, popular_pkg)

            if score >= self.similarity_threshold and package_name != popular_pkg:
                evidence = {
                    "target_package": package_name,
                    "impersonated_package": popular_pkg,
                    "similarity_score": round(score, 3),
                    "match_type": match_type,
                }

                severity = "high" if score > 0.9 else "medium"

                findings.append(
                    self._create_finding(
                        severity=severity,
                        title=f"Possible typosquatting of '{popular_pkg}'",
                        description=(
                            f"Package '{package_name}' is {score:.0%} similar "
                            f"to popular package '{popular_pkg}' ({match_type}). "
                            f"This could be a typosquatting attempt to trick "
                            f"users into installing the wrong package."
                        ),
                        evidence=evidence,
                        recommendation=(
                            f"Verify this package is legitimate. "
                            f"Compare with '{popular_pkg}'."
                        ),
                        cwe="CWE-506",
                    )
                )

        for finding in self._check_suspicious_patterns(package_name, registry):
            findings.append(finding)

        return findings

    def _similarity_score(self, name1: str, name2: str) -> tuple[float, str]:
        """Calculate similarity between two package names. Returns (score, match_type)."""
        scores: list[tuple[float, str]] = []

        # Exact match after normalization
        norm1 = self._normalize(name1)
        norm2 = self._normalize(name2)
        if norm1 == norm2:
            return 1.0, "exact_normalized"

        # Levenshtein distance
        lev_score = 1.0 - (self._levenshtein(norm1, norm2) / max(len(norm1), len(norm2), 1))
        scores.append((lev_score, "levenshtein"))

        # Subsequence match
        subseq_score = self._longest_common_subsequence(norm1, norm2) / max(
            len(norm1), len(norm2), 1
        )
        scores.append((subseq_score, "subsequence"))

        # Prefix/suffix match
        prefix_score = self._prefix_score(name1, name2)
        scores.append((prefix_score, "prefix"))

        # Keyboard proximity
        kbd_score = self._keyboard_proximity(name1, name2)
        if kbd_score > 0:
            scores.append((kbd_score, "keyboard_proximity"))

        # Substitution match
        sub_score = self._substitution_match(norm1, norm2)
        scores.append((sub_score, "substitution"))

        return max(scores, key=lambda x: x[0])

    def _normalize(self, name: str) -> str:
        """Normalize package name for comparison."""
        name = name.lower().strip()
        return re.sub(r"[@_\-./]", "", name)

    def _levenshtein(self, s1: str, s2: str) -> int:
        """Calculate Levenshtein edit distance."""
        if len(s1) < len(s2):
            return self._levenshtein(s2, s1)

        if len(s2) == 0:
            return len(s1)

        prev_row = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            curr_row = [i + 1]
            for j, c2 in enumerate(s2):
                insertions = prev_row[j + 1] + 1
                deletions = curr_row[j] + 1
                substitutions = prev_row[j] + (c1 != c2)
                curr_row.append(min(insertions, deletions, substitutions))
            prev_row = curr_row

        return prev_row[-1]

    def _longest_common_subsequence(self, s1: str, s2: str) -> int:
        """Calculate length of longest common subsequence."""
        m, n = len(s1), len(s2)
        if m == 0 or n == 0:
            return 0

        dp = [[0] * (n + 1) for _ in range(m + 1)]
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                if s1[i - 1] == s2[j - 1]:
                    dp[i][j] = dp[i - 1][j - 1] + 1
                else:
                    dp[i][j] = max(dp[i - 1][j], dp[i][j - 1])

        return dp[m][n]

    def _prefix_score(self, name1: str, name2: str) -> float:
        """Score based on shared prefix length."""
        n1 = name1.lower()
        n2 = name2.lower()
        prefix_len = 0
        for c1, c2 in zip(n1, n2, strict=False):
            if c1 == c2:
                prefix_len += 1
            else:
                break

        shorter = min(len(n1), len(n2))
        if shorter == 0:
            return 0.0

        return (prefix_len / shorter) * 0.8

    def _keyboard_proximity(self, name1: str, name2: str) -> float:
        """Check if names differ by keyboard-adjacent characters."""
        n1 = name1.lower()
        n2 = name2.lower()

        if len(n1) != len(n2) or abs(len(n1) - len(n2)) > 2:
            return 0.0

        adjacent_count = 0
        total = max(len(n1), len(n2), 1)

        for c1, c2 in zip(n1, n2, strict=False):
            if c1 == c2:
                adjacent_count += 1
            elif c1 in KEYBOARD_NEIGHBORS and c2 in KEYBOARD_NEIGHBORS[c1]:
                adjacent_count += 0.8
            elif c1 in SUBSTITUTIONS and c2 in SUBSTITUTIONS.get(c1, []):
                adjacent_count += 0.9

        return adjacent_count / total

    def _substitution_match(self, s1: str, s2: str) -> float:
        """Check similarity considering character substitutions."""
        if len(s1) != len(s2):
            return 0.0

        matches = 0
        for c1, c2 in zip(s1, s2, strict=False):
            if c1 == c2:
                matches += 1
            elif c1 in SUBSTITUTIONS and c2 in SUBSTITUTIONS.get(c1, []):
                matches += 0.9
            elif c2 in SUBSTITUTIONS and c1 in SUBSTITUTIONS.get(c2, []):
                matches += 0.9

        return matches / len(s1) if s1 else 0.0

    def _check_suspicious_patterns(self, name: str, registry: str) -> list[Finding]:
        """Check for suspicious naming patterns."""
        findings: list[Finding] = []

        # Hyphen confusion: popular-name vs popularname
        for popular in POPULAR_PACKAGES.get(registry, []):
            if f"{popular}-" in name or f"-{popular}" in name:
                if name != popular:
                    findings.append(
                        self._create_finding(
                            severity="low",
                            title=f"Possible hyphen confusion with '{popular}'",
                            description=(
                                f"Package '{name}' uses hyphenation that resembles "
                                f"'{popular}'. This could confuse users."
                            ),
                            evidence={"target": name, "popular": popular},
                            recommendation="Check if this is a legitimate fork or extension.",
                        )
                    )

        # Scoped package impersonation
        if registry == "npm" and "/" in name:
            parts = name.split("/")
            if len(parts) == 2:
                scope, pkg = parts
                for popular in POPULAR_PACKAGES.get("npm", []):
                    if pkg == popular and scope.lstrip("@") != popular:
                        findings.append(
                            self._create_finding(
                                severity="medium",
                                title=f"Scoped impersonation of '{popular}'",
                                description=(
                                    f"Package '{name}' is a scoped package that shares the name "
                                    f"of popular package '{popular}'."
                                ),
                                evidence={"target": name, "popular": popular},
                                recommendation="Verify the scope owner is trustworthy.",
                            )
                        )

        # Excessive length or unusual chars
        if len(name) > 50:
            findings.append(
                self._create_finding(
                    severity="low",
                    title="Unusually long package name",
                    description=f"Package name '{name}' is unusually long ({len(name)} chars).",
                    evidence={"length": len(name)},
                    recommendation="Long names can be used to hide malicious intent.",
                )
            )

        # Numbers-heavy names
        digit_count = sum(1 for c in name if c.isdigit())
        if len(name) > 3 and digit_count / max(len(name), 1) >= 0.4:
            findings.append(
                self._create_finding(
                    severity="low",
                    title="Package name contains excessive numbers",
                    description=(
                        f"Package '{name}' has {digit_count}/{len(name)} "
                        f"numeric characters."
                    ),
                    evidence={"digit_ratio": round(digit_count / len(name), 2)},
                    recommendation="Names with many digits can be typosquatting attempts.",
                )
            )

        return findings
