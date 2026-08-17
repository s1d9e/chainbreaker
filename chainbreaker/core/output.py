"""Output formatting for ChainBreaker results."""

from __future__ import annotations

import csv
import io
import json
from enum import Enum
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.console import Group as RenderGroup
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from chainbreaker.ui.theme import COLORS, SEVERITY_COLORS, SEVERITY_ICONS

console = Console()


class OutputFormat(str, Enum):
    RICH = "rich"
    JSON = "json"
    CSV = "csv"
    SARIF = "sarif"


class Finding:
    """Represents a single security finding."""

    def __init__(
        self,
        analyzer: str,
        severity: str,
        title: str,
        description: str,
        package: str = "",
        registry: str = "",
        version: str = "",
        evidence: dict[str, Any] | None = None,
        recommendation: str = "",
        cwe: str = "",
        reference: str = "",
    ):
        self.analyzer = analyzer
        self.severity = severity.lower()
        self.title = title
        self.description = description
        self.package = package
        self.registry = registry
        self.version = version
        self.evidence = evidence or {}
        self.recommendation = recommendation
        self.cwe = cwe
        self.reference = reference

    def to_dict(self) -> dict[str, Any]:
        return {
            "analyzer": self.analyzer,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "package": self.package,
            "registry": self.registry,
            "version": self.version,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "cwe": self.cwe,
            "reference": self.reference,
        }


class ScanResult:
    """Aggregated scan results for a package."""

    def __init__(self, package: str, registry: str, version: str = ""):
        self.package = package
        self.registry = registry
        self.version = version
        self.findings: list[Finding] = []
        self.metadata: dict[str, Any] = {}
        self.scan_time: float = 0.0

    def add_finding(self, finding: Finding) -> None:
        finding.package = self.package
        finding.registry = self.registry
        finding.version = self.version
        self.findings.append(finding)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    @property
    def max_severity(self) -> str:
        priority = ["critical", "high", "medium", "low", "info"]
        for sev in priority:
            if sev in self.severity_counts:
                return sev
        return "info"

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "registry": self.registry,
            "version": self.version,
            "max_severity": self.max_severity,
            "severity_counts": self.severity_counts,
            "findings_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
            "scan_time": self.scan_time,
        }


def format_rich(result: ScanResult) -> Panel:
    """Format scan result as Rich Panel."""
    severity = result.max_severity
    color = SEVERITY_COLORS.get(severity, COLORS["dim"])
    icon = SEVERITY_ICONS.get(severity, "?")

    title_text = Text()
    title_text.append(f" {result.package} ", style=f"bold {color}")
    title_text.append(f"({result.registry})", style="dim")
    if result.version:
        title_text.append(f" v{result.version}", style="cyan")

    summary = Text()
    summary.append(
        f" {icon} {len(result.findings)} finding(s) | Max: {severity.upper()} ",
        style=f"bold {color}",
    )

    renderables: list[Any] = [summary]

    if result.findings:
        renderables.append(Text(""))
        table = Table(show_header=True, header_style="bold", box=None, padding=(0, 1))
        table.add_column("Sev", width=6)
        table.add_column("Title", ratio=3)
        table.add_column("Analyzer", ratio=1, style="dim")

        for finding in sorted(
            result.findings,
            key=lambda f: ["critical", "high", "medium", "low", "info"].index(f.severity),
        ):
            f_color = SEVERITY_COLORS.get(finding.severity, COLORS["dim"])
            f_icon = SEVERITY_ICONS.get(finding.severity, "?")
            table.add_row(
                Text(f"{f_icon} {finding.severity[:4].upper()}", style=f"bold {f_color}"),
                Text(finding.title),
                Text(finding.analyzer, style="dim"),
            )

        renderables.append(table)

        for finding in result.findings:
            if finding.description:
                renderables.append(Text(""))
                sev_color = SEVERITY_COLORS.get(finding.severity, COLORS["dim"])
                renderables.append(
                    Text(
                        f" [{finding.severity.upper()}] {finding.title}",
                        style=f"bold {sev_color}",
                    )
                )
                renderables.append(Text(f"  {finding.description}", style="white"))
                if finding.recommendation:
                    renderables.append(Text(f"  -> {finding.recommendation}", style="green"))
    else:
        renderables.append(Text("  No security issues found.", style="green"))

    content = RenderGroup(*renderables)
    return Panel(content, title=title_text, border_style=color, padding=(1, 2))


def format_json(result: ScanResult) -> str:
    """Format scan result as JSON."""
    return json.dumps(result.to_dict(), indent=2, default=str)


def format_csv(results: list[ScanResult]) -> str:
    """Format multiple scan results as CSV."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "package",
            "registry",
            "version",
            "analyzer",
            "severity",
            "title",
            "description",
            "recommendation",
            "cwe",
        ]
    )

    for result in results:
        for finding in result.findings:
            writer.writerow(
                [
                    result.package,
                    result.registry,
                    result.version,
                    finding.analyzer,
                    finding.severity,
                    finding.title,
                    finding.description,
                    finding.recommendation,
                    finding.cwe,
                ]
            )

    return output.getvalue()


def format_sarif(results: list[ScanResult]) -> str:
    """Format results as SARIF 2.1.0 for GitHub Security tab integration."""
    rules: dict[str, dict[str, str]] = {}

    for result in results:
        for finding in result.findings:
            rule_id = f"{finding.analyzer}_{finding.severity}"
            if rule_id not in rules:
                rules[rule_id] = {
                    "id": rule_id,
                    "name": finding.analyzer,
                    "shortDescription": finding.title,
                    "fullDescription": finding.description,
                    "helpUri": finding.reference or "https://github.com/s1d9e/chainbreaker",
                }

    tool_rules = [
        {
            "id": r["id"],
            "name": r["name"],
            "shortDescription": {"text": r["shortDescription"]},
            "fullDescription": {"text": r["fullDescription"]},
            "helpUri": r["helpUri"],
            "defaultConfiguration": {"level": "error"},
        }
        for r in rules.values()
    ]

    results_list = []
    for result in results:
        for finding in result.findings:
            rule_id = f"{finding.analyzer}_{finding.severity}"
            sarif_result = {
                "ruleId": rule_id,
                "message": {
                    "text": f"{finding.title}: {finding.description}",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f"{result.registry}/{result.package}",
                            },
                        },
                    }
                ],
            }
            if finding.evidence:
                sarif_result["properties"] = {"evidence": finding.evidence}
            results_list.append(sarif_result)

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ChainBreaker",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/s1d9e/chainbreaker",
                        "rules": tool_rules,
                    },
                },
                "results": results_list,
            }
        ],
    }

    return json.dumps(sarif, indent=2, default=str)


def print_results(
    results: list[ScanResult],
    format_type: OutputFormat = OutputFormat.RICH,
    output_file: str | None = None,
) -> str | None:
    """Print or return formatted results."""
    if format_type == OutputFormat.RICH:
        for result in results:
            panel = format_rich(result)
            console.print(panel)
        return None

    if format_type == OutputFormat.JSON:
        if len(results) == 1:
            output = format_json(results[0])
        else:
            output = json.dumps([r.to_dict() for r in results], indent=2, default=str)
    elif format_type == OutputFormat.CSV:
        output = format_csv(results)
    elif format_type == OutputFormat.SARIF:
        output = format_sarif(results)
    else:
        output = format_json(results[0]) if results else "{}"

    if output_file:
        with Path(output_file).open("w") as f:
            f.write(output)
        console.print(f"[green]Results written to {output_file}[/green]")
        return output

    console.print(output)
    return output
