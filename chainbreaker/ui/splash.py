"""ASCII art splash screen for ChainBreaker."""

from rich.console import Console
from rich.text import Text

from chainbreaker.ui.theme import COLORS

BANNER = r"""d8b                  d8,           d8b                                 d8b
        ?88                 `8P            ?88                                 ?88
         88b                                88b                                 88b
 d8888b  888888b  d888b8b    88b  88bd88b   888888b   88bd88b d8888b d888b8b    888  d88' d8888b  88bd88b
d8P' `P  88P `?8bd8P' ?88    88P  88P' ?8b  88P `?8b  88P'  `d8b_,dPd8P' ?88    888bd8P' d8b_,dP  88P'  `
88b     d88   88P88b  ,88b  d88  d88   88P d88,  d88 d88     88b    88b  ,88b  d88888b   88b     d88
`?888P'd88'   88b`?88P'`88bd88' d88'   88bd88'`?88P'd88'     `?888P'`?88P'`88bd88' `?88b,`?888P'd88'
"""

TAGLINE = "  Supply Chain Attack Detection Tool"
VERSION_LINE = "  v1.0.0  //  by s1d9e"

DIVIDER = "  " + "=" * 74

FOOTER_INFO = """
  Supported registries : npm, PyPI
  Analyzers            : Typosquat, Malicious Code, Maintainer Reputation,
                         Version Anomaly, Dependency Analysis, License Compliance
  Output formats       : Rich, JSON, CSV, SARIF (GitHub Security)
"""


def show_splash(console: Console | None = None) -> None:
    """Display the ChainBreaker banner and info."""
    if console is None:
        console = Console()

    banner_text = Text(BANNER, style=f"bold {COLORS['neon_green']}")
    console.print(banner_text)

    tagline = Text(TAGLINE, style=COLORS["cyber_cyan"])
    console.print(tagline)

    version = Text(VERSION_LINE, style=COLORS["hot_pink"])
    console.print(version)

    console.print(Text(DIVIDER, style=COLORS["dim"]))

    info = Text(FOOTER_INFO, style=COLORS["dim"])
    console.print(info)

    console.print(Text(DIVIDER, style=COLORS["dim"]))
    console.print()
