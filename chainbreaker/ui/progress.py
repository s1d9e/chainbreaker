"""Progress bar wrappers for ChainBreaker."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.text import Text

from chainbreaker.ui.theme import COLORS

if TYPE_CHECKING:
    from rich.console import Console


def create_scan_progress(console: Console | None = None) -> Progress:
    """Create a Rich progress bar for scan operations."""
    return Progress(
        SpinnerColumn(style=COLORS["cyber_cyan"]),
        TextColumn("[bold blue]{task.description}"),
        BarColumn(
            bar_width=40, complete_style=COLORS["neon_green"], finished_style=COLORS["neon_green"]
        ),
        MofNCompleteColumn(),
        TaskProgressColumn(),
        TimeElapsedColumn(),
        console=console,
    )


def create_splash_progress(console: Console | None = None) -> Progress:
    """Create a spinner for quick operations."""
    return Progress(
        SpinnerColumn(style=COLORS["hot_pink"]),
        TextColumn("[bold]{task.description}"),
        console=console,
    )


def status_panel(message: str, style: str = "info") -> Panel:
    """Create a styled status panel."""
    color = COLORS.get(style, COLORS["dim"])
    return Panel(
        Text(message, style=f"bold {color}"),
        border_style=color,
        padding=(0, 2),
    )
