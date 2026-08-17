"""Malicious code detection analyzer.

Detects suspicious patterns in package metadata, scripts, and descriptions:
- Obfuscated code indicators (base64, hex encoding, eval/exec)
- Reverse shell patterns
- Data exfiltration patterns (env var access, file system traversal)
- Suspicious network activity patterns
- Cryptominer signatures
- Supply chain backdoor patterns
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING, Any

from chainbreaker.analyzers.registry import BaseAnalyzer

if TYPE_CHECKING:
    from chainbreaker.core.output import Finding

logger = logging.getLogger(__name__)

# Regex patterns for malicious indicators
MALICIOUS_PATTERNS: dict[str, dict[str, Any]] = {
    "eval_exec": {
        "pattern": r"\b(eval|exec)\s*\(",
        "severity": "high",
        "title": "Code execution detected (eval/exec)",
        "description": "Package contains eval() or exec() calls which can execute arbitrary code.",
        "cwe": "CWE-95",
        "category": "code_execution",
    },
    "obfuscation_base64": {
        "pattern": r"(?:atob|btoa|Buffer\.from\(.*base64|base64\.b64decode|b64decode)",
        "severity": "high",
        "title": "Base64 obfuscation detected",
        "description": (
            "Package uses base64 encoding/decoding which is "
            "commonly used to hide malicious payloads."
        ),
        "cwe": "CWE-506",
        "category": "obfuscation",
    },
    "obfuscation_hex": {
        "pattern": r"(?:\\x[0-9a-fA-F]{2}|(?:0x[0-9a-fA-F]{2}\s*,?\s*){3,})",
        "severity": "medium",
        "title": "Hex obfuscation detected",
        "description": "Package contains hex-encoded strings which may be used to obfuscate code.",
        "cwe": "CWE-506",
        "category": "obfuscation",
    },
    "reverse_shell_bash": {
        "pattern": r"(?:\/bin\/(?:ba)?sh\s*-i\s*>?\s*&|bash\s*-i\s*>&\s*\/dev\/tcp)",
        "severity": "critical",
        "title": "Reverse shell pattern detected (bash)",
        "description": "Package contains a bash reverse shell pattern.",
        "cwe": "CWE-78",
        "category": "reverse_shell",
    },
    "reverse_shell_python": {
        "pattern": r"(?:socket\.socket.*connect|subprocess\.Popen.*shell=True.*socket)",
        "severity": "critical",
        "title": "Reverse shell pattern detected (Python)",
        "description": "Package contains Python reverse shell code patterns.",
        "cwe": "CWE-78",
        "category": "reverse_shell",
    },
    "reverse_shell_node": {
        "pattern": r"(?:child_process.*exec.*\/bin\/sh|net\.Socket.*connect.*spawn)",
        "severity": "critical",
        "title": "Reverse shell pattern detected (Node.js)",
        "description": "Package contains Node.js reverse shell code patterns.",
        "cwe": "CWE-78",
        "category": "reverse_shell",
    },
    "env_exfil": {
        "pattern": (
            r"(?:process\.env|os\.environ|getenv)\s*[\[\(]"
            r".*?(?:KEY|SECRET|TOKEN|PASSWORD|CREDENTIAL|AWS|API)"
        ),
        "severity": "high",
        "title": "Environment variable exfiltration attempt",
        "description": "Package accesses sensitive environment variables (keys, tokens, secrets).",
        "cwe": "CWE-200",
        "category": "data_exfil",
    },
    "file_exfil": {
        "pattern": (
            r"(?:\/etc\/passwd|\/etc\/shadow|\.ssh\/id_rsa"
            r"|\.ssh\/authorized_keys|\.gnupg|\.aws\/credentials)"
        ),
        "severity": "critical",
        "title": "Sensitive file access detected",
        "description": "Package attempts to access sensitive system files.",
        "cwe": "CWE-532",
        "category": "data_exfil",
    },
    "network_exfil": {
        "pattern": (
            r"(?:fetch|axios|request|http\.get|urllib|curl)"
            r"\s*\(['\"]https?:\/\/(?!registry\.)"
        ),
        "severity": "medium",
        "title": "External network request detected",
        "description": "Package makes HTTP requests to external (non-registry) URLs.",
        "cwe": "CWE-319",
        "category": "data_exfil",
    },
    "cryptominer_hash": {
        "pattern": (
            r"(?:stratum\+tcp|coinhive|coin-hive|crypto\.?min(?:er)?"
            r"|hashrate|xmrig|cryptonight)"
        ),
        "severity": "critical",
        "title": "Cryptominer signature detected",
        "description": "Package contains indicators of cryptocurrency mining code.",
        "cwe": "CWE-1395",
        "category": "cryptominer",
    },
    "install_script": {
        "pattern": (
            r"(?:preinstall|postinstall|install)\s*[:=]\s*['\"].*"
            r"(?:curl|wget|exec|spawn|child_process)"
        ),
        "severity": "high",
        "title": "Suspicious install script",
        "description": "Package has install lifecycle scripts that download or execute code.",
        "cwe": "CWE-749",
        "category": "install_script",
    },
    "prototype_pollution": {
        "pattern": r"(?:__proto__|prototype\[|Object\.assign\s*\([^)]*req\.|merge|deepMerge)",
        "severity": "medium",
        "title": "Prototype pollution risk",
        "description": "Package contains patterns susceptible to prototype pollution attacks.",
        "cwe": "CWE-1321",
        "category": "prototype_pollution",
    },
    "path_traversal": {
        "pattern": r"(?:\.\.[\/\\](?!node_modules|[^\/\\]*(?:test|spec|__tests__|src|lib|dist)))",
        "severity": "medium",
        "title": "Path traversal pattern detected",
        "description": (
            "Package contains path traversal patterns that may "
            "access files outside intended directories."
        ),
        "cwe": "CWE-22",
        "category": "path_traversal",
    },
    "sql_injection": {
        "pattern": (
            r"(?:SELECT\s+.*FROM|INSERT\s+INTO|DROP\s+TABLE"
            r"|UNION\s+SELECT|\bquery\b.*\+|\bf\".*SELECT)"
        ),
        "severity": "high",
        "title": "SQL injection risk detected",
        "description": (
            "Package contains SQL query construction patterns "
            "that may be vulnerable to injection."
        ),
        "cwe": "CWE-89",
        "category": "sql_injection",
    },
    "hardcoded_credentials": {
        "pattern": (
            r"(?:password|passwd|secret|api_key|apikey|token|auth)"
            r"\s*[=:]\s*['\"][^'\"$\s]{8,}"
        ),
        "severity": "high",
        "title": "Hardcoded credentials detected",
        "description": "Package appears to contain hardcoded credentials or API keys.",
        "cwe": "CWE-798",
        "category": "hardcoded_secret",
    },
    "npm_command_injection": {
        "pattern": r"(?:child_process\.exec|execSync|spawnSync)\s*\((?!.*(?:safe|sanitize|escap))",
        "severity": "high",
        "title": "Command injection risk (npm)",
        "description": "Package uses child_process.exec without apparent input sanitization.",
        "cwe": "CWE-78",
        "category": "command_injection",
    },
    "python_subprocess": {
        "pattern": r"(?:subprocess\.(?:call|run|Popen|check_output))\s*\([^)]*shell\s*=\s*True",
        "severity": "high",
        "title": "Command injection risk (Python subprocess)",
        "description": (
            "Package uses subprocess with shell=True which "
            "can lead to command injection."
        ),
        "cwe": "CWE-78",
        "category": "command_injection",
    },
}


class MaliciousCodeAnalyzer(BaseAnalyzer):
    """Detect malicious code patterns in package metadata and scripts."""

    name = "malicious"
    description = "Detects malicious code patterns and suspicious behaviors"
    supported_registries = ["npm", "pypi"]

    def __init__(self, **kwargs: Any):
        super().__init__(**kwargs)
        self.deep_scan = self.config.get("deep_scan", False)

    async def analyze(
        self,
        _package_name: str,
        registry: str,
        package_data: dict[str, Any],
    ) -> list[Finding]:
        findings: list[Finding] = []

        text_sources = self._extract_text_sources(package_data, registry)

        for source_name, text in text_sources.items():
            if not text:
                continue
            findings.extend(self._scan_text(text, source_name))

        findings.extend(self._check_scripts(package_data, registry))
        findings.extend(self._check_urls(package_data, registry))

        return findings

    def _extract_text_sources(self, data: dict[str, Any], registry: str) -> dict[str, str]:
        """Extract all analyzable text from package data."""
        sources: dict[str, str] = {}

        if registry == "npm":
            readme = data.get("readme", "")
            if readme:
                sources["readme"] = readme

            desc = data.get("description", "")
            if desc:
                sources["description"] = desc

            top_scripts = data.get("scripts", {})
            if isinstance(top_scripts, dict):
                for script_name, script_cmd in top_scripts.items():
                    if isinstance(script_cmd, str):
                        sources[f"script:{script_name}"] = script_cmd

            for version_data in data.get("versions", {}).values():
                if isinstance(version_data, dict):
                    scripts = version_data.get("scripts", {})
                    for script_name, script_cmd in scripts.items():
                        if isinstance(script_cmd, str):
                            sources[f"script:{script_name}"] = script_cmd

                    readme = version_data.get("readme", "")
                    if readme:
                        sources["readme"] = readme

        elif registry == "pypi":
            info = data.get("info", {})
            desc = info.get("description", "") or info.get("summary", "")
            if desc:
                sources["description"] = desc

            readme = info.get("description_content_type", "")
            if readme:
                sources["readme"] = str(readme)

        return sources

    def _scan_text(self, text: str, source_name: str) -> list[Finding]:
        """Scan text against all malicious patterns."""
        findings: list[Finding] = []

        for pattern_name, pattern_info in MALICIOUS_PATTERNS.items():
            if pattern_name == "path_traversal" and source_name.startswith("script:"):
                continue

            regex = pattern_info["pattern"]
            matches = re.findall(regex, text, re.IGNORECASE | re.MULTILINE)

            if matches:
                match_count = len(matches)
                sample = matches[0] if matches else ""

                findings.append(
                    self._create_finding(
                        severity=pattern_info["severity"],
                        title=pattern_info["title"],
                        description=(
                            f"{pattern_info['description']} "
                            f"(found {match_count} match(es) in {source_name})"
                        ),
                        evidence={
                            "pattern": pattern_name,
                            "source": source_name,
                            "match_count": match_count,
                            "sample": str(sample)[:200],
                            "category": pattern_info["category"],
                        },
                        recommendation=self._get_recommendation(pattern_info["category"]),
                        cwe=pattern_info["cwe"],
                    )
                )

        return findings

    def _check_scripts(self, data: dict[str, Any], registry: str) -> list[Finding]:
        """Analyze install/lifecycle scripts for suspicious commands."""
        findings: list[Finding] = []

        if registry == "npm":
            suspicious_scripts = [
                "preinstall",
                "postinstall",
                "install",
                "prepare",
                "prepublish",
            ]

            all_script_sources: list[dict[str, Any]] = []

            top_scripts = data.get("scripts", {})
            if isinstance(top_scripts, dict):
                all_script_sources.append({"scripts": top_scripts, "label": "package.json"})

            for ver, version_data in data.get("versions", {}).items():
                if isinstance(version_data, dict):
                    all_script_sources.append(
                        {
                            "scripts": version_data.get("scripts", {}),
                            "label": f"version {ver}",
                        }
                    )
                scripts = version_data.get("scripts", {})

            for source in all_script_sources:
                scripts = source["scripts"]
                label = source["label"]
                for script_name in suspicious_scripts:
                    cmd = scripts.get(script_name, "")
                    if not cmd:
                        continue
                    if any(
                        indicator in cmd.lower()
                        for indicator in [
                            "curl",
                            "wget",
                            "fetch",
                            "download",
                            "exec",
                            "eval",
                            "spawn",
                            "child_process",
                            "chmod",
                            "sudo",
                            "/bin/sh",
                            "/bin/bash",
                        ]
                    ):
                        findings.append(
                            self._create_finding(
                                severity="high",
                                title=f"Suspicious '{script_name}' script detected",
                                description=(
                                    f"The '{script_name}' script contains potentially "
                                    f"dangerous commands: {cmd[:200]}"
                                ),
                                evidence={
                                    "script": script_name,
                                    "command": cmd[:500],
                                    "source": label,
                                },
                                recommendation=(
                                    "Review this script carefully. Install scripts run "
                                    "automatically and can execute arbitrary code."
                                ),
                                cwe="CWE-749",
                            )
                        )

        return findings

    def _check_urls(self, data: dict[str, Any], registry: str) -> list[Finding]:
        """Check for suspicious URLs in package metadata."""
        findings: list[Finding] = []

        urls: list[str] = []
        if registry == "npm":
            for version_data in data.get("versions", {}).values():
                if isinstance(version_data, dict):
                    repo = version_data.get("repository", {})
                    if isinstance(repo, dict):
                        url = repo.get("url", "")
                        if url:
                            urls.append(url)
            homepage = data.get("homepage", "")
            if homepage:
                urls.append(homepage)
        elif registry == "pypi":
            info = data.get("info", {})
            home_page = info.get("home_page", "")
            if home_page:
                urls.append(home_page)

        for url in urls:
            if not url:
                continue
            if any(
                suspicious in url.lower()
                for suspicious in [
                    "pastebin.com",
                    "hastebin.com",
                    "ghostbin",
                    "ngrok.io",
                    "serveo.net",
                    "localtunnel",
                    "bit.ly",
                    "tinyurl.com",
                    "t.co",
                ]
            ):
                findings.append(
                    self._create_finding(
                        severity="high",
                        title="Suspicious URL found in package metadata",
                        description=(
                            "Package metadata contains a URL to a "
                            f"known suspicious service: {url}"
                        ),
                        evidence={"url": url},
                        recommendation=(
                            "URLs to paste services or tunneling services "
                            "in package metadata are suspicious."
                        ),
                        cwe="CWE-200",
                    )
                )

        return findings

    def _get_recommendation(self, category: str) -> str:
        """Get a recommendation based on the finding category."""
        recommendations = {
            "code_execution": (
                "Avoid packages with eval/exec. "
                "If necessary, review the code thoroughly."
            ),
            "obfuscation": (
                "Obfuscated code is a major red flag. "
                "Avoid this package or audit the source."
            ),
            "reverse_shell": (
                "CRITICAL: This package contains reverse shell code. "
                "Do not install."
            ),
            "data_exfil": (
                "Package attempts to access sensitive data. "
                "Review and avoid if unexpected."
            ),
            "cryptominer": "CRITICAL: Cryptominer detected. This package steals CPU resources.",
            "install_script": "Review install scripts carefully. They execute during npm install.",
            "prototype_pollution": (
                "Review object merge patterns for "
                "prototype pollution vulnerabilities."
            ),
            "path_traversal": "Review file path handling for directory traversal vulnerabilities.",
            "sql_injection": "Review SQL query construction for injection vulnerabilities.",
            "hardcoded_secret": (
                "Hardcoded credentials are a security risk. "
                "Report if intentional."
            ),
            "command_injection": "Review command execution for injection vulnerabilities.",
        }
        return recommendations.get(category, "Review this package carefully before use.")
