"""Rich table helpers for ChainBreaker output."""

from __future__ import annotations

from typing import Any

from rich.table import Table
from rich.text import Text

from chainbreaker.ui.theme import COLORS, SEVERITY_COLORS, SEVERITY_ICONS


def finding_table(findings: list[dict[str, Any]], title: str = "Findings") -> Table:
    """Create a Rich table from a list of finding dicts."""
    table = Table(
        title=title,
        show_header=True,
        header_style="bold",
        title_style=f"bold {COLORS['cyber_cyan']}",
        border_style=COLORS["dim"],
        padding=(0, 1),
    )

    table.add_column("Sev", width=6, style="bold")
    table.add_column("Title", ratio=3)
    table.add_column("Analyzer", ratio=1, style="dim")
    table.add_column("Package", ratio=2, style="bold")

    severity_order = ["critical", "high", "medium", "low", "info"]
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            severity_order.index(f.get("severity", "info"))
            if f.get("severity", "info") in severity_order
            else 4
        ),
    )

    for finding in sorted_findings:
        sev = finding.get("severity", "info")
        color = SEVERITY_COLORS.get(sev, COLORS["dim"])
        icon = SEVERITY_ICONS.get(sev, "?")

        table.add_row(
            Text(f"{icon} {sev[:4].upper()}", style=f"bold {color}"),
            Text(finding.get("title", "Unknown")),
            Text(finding.get("analyzer", "unknown")),
            Text(finding.get("package", ""), style="bold"),
        )

    return table


def summary_table(results: list[dict[str, Any]]) -> Table:
    """Create a summary table for multiple scan results."""
    table = Table(
        title="Scan Summary",
        show_header=True,
        header_style="bold",
        title_style=f"bold {COLORS['neon_green']}",
        border_style=COLORS["dim"],
        padding=(0, 1),
    )

    table.add_column("Package", ratio=2, style="bold")
    table.add_column("Registry", ratio=1)
    table.add_column("Version", ratio=1, style="cyan")
    table.add_column("Critical", width=8, justify="center")
    table.add_column("High", width=8, justify="center")
    table.add_column("Medium", width=8, justify="center")
    table.add_column("Low", width=8, justify="center")
    table.add_column("Max Sev", width=10)

    for r in results:
        counts = r.get("severity_counts", {})
        max_sev = r.get("max_severity", "info")
        max_color = SEVERITY_COLORS.get(max_sev, COLORS["dim"])
        max_icon = SEVERITY_ICONS.get(max_sev, "?")

        table.add_row(
            Text(r.get("package", "?")),
            Text(r.get("registry", "?")),
            Text(r.get("version", "?"), style="cyan"),
            Text(
                str(counts.get("critical", 0)),
                style=f"bold {COLORS['alert_red']}" if counts.get("critical", 0) > 0 else "dim",
            ),
            Text(
                str(counts.get("high", 0)),
                style=f"bold {COLORS['warn_yellow']}" if counts.get("high", 0) > 0 else "dim",
            ),
            Text(
                str(counts.get("medium", 0)),
                style=COLORS["warn_yellow"] if counts.get("medium", 0) > 0 else "dim",
            ),
            Text(
                str(counts.get("low", 0)),
                style=COLORS["cyber_cyan"] if counts.get("low", 0) > 0 else "dim",
            ),
            Text(f"{max_icon} {max_sev.upper()}", style=f"bold {max_color}"),
        )

    return table


def dep_tree_table(tree: dict[str, Any], root: str = "") -> Table:
    """Create a dependency tree visualization table."""
    table = Table(
        title=f"Dependency Tree: {root}" if root else "Dependency Tree",
        show_header=True,
        header_style="bold",
        title_style=f"bold {COLORS['electric_purple']}",
        border_style=COLORS["dim"],
    )

    table.add_column("Level", width=6)
    table.add_column("Package", ratio=3)
    table.add_column("Version", ratio=1, style="cyan")
    table.add_column("Status", width=12)

    def _walk(node: dict[str, Any], depth: int = 0) -> None:
        prefix = "  " * depth + ("  " if depth > 0 else "")
        name = node.get("name", "?")
        version = node.get("version", "?")
        status = node.get("status", "ok")
        status_color = {
            "ok": COLORS["neon_green"],
            "warning": COLORS["warn_yellow"],
            "danger": COLORS["alert_red"],
            "unknown": COLORS["dim"],
        }.get(status, COLORS["dim"])

        table.add_row(
            Text(f"L{depth}"),
            Text(f"{prefix}{name}", style="bold" if depth == 0 else ""),
            Text(version),
            Text(status, style=f"bold {status_color}"),
        )

        for dep in node.get("dependencies", []):
            _walk(dep, depth + 1)

    _walk(tree)
    return table
