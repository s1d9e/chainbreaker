"""Cyberpunk color theme for ChainBreaker."""

from rich.style import Style

COLORS = {
    "neon_green": "#00ff41",
    "cyber_cyan": "#00d4ff",
    "alert_red": "#ff0040",
    "warn_yellow": "#ffb000",
    "hot_pink": "#ff006e",
    "electric_purple": "#a855f7",
    "dark_bg": "#0a0a0a",
    "dim": "#555555",
    "white": "#ffffff",
    "bright_white": "#f0f0f0",
}

SEVERITY_COLORS = {
    "critical": COLORS["alert_red"],
    "high": "#ff6b00",
    "medium": COLORS["warn_yellow"],
    "low": COLORS["cyber_cyan"],
    "info": COLORS["dim"],
}

SEVERITY_ICONS = {
    "critical": "!!!",
    "high": "!! ",
    "medium": "!  ",
    "low": ".  ",
    "info": "i  ",
}

SEVERITY_BADGES = {
    "critical": "[bold #ff0040] CRITICAL ",
    "high": "[bold #ff6b00] HIGH     ",
    "medium": "[bold #ffb000] MEDIUM   ",
    "low": "[bold #00d4ff] LOW      ",
    "info": "[dim] INFO     ",
}

STYLES = {
    "banner": Style(color=COLORS["neon_green"], bold=True),
    "title": Style(color=COLORS["cyber_cyan"], bold=True),
    "subtitle": Style(color=COLORS["hot_pink"]),
    "success": Style(color=COLORS["neon_green"]),
    "error": Style(color=COLORS["alert_red"], bold=True),
    "warning": Style(color=COLORS["warn_yellow"]),
    "info": Style(color=COLORS["cyber_cyan"]),
    "dim": Style(color=COLORS["dim"]),
    "package": Style(color=COLORS["electric_purple"], bold=True),
    "version": Style(color=COLORS["cyber_cyan"]),
}
