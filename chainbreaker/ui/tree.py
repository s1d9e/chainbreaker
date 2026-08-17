"""Dependency tree visualization."""

from __future__ import annotations

from typing import Any

from rich.text import Text
from rich.tree import Tree as RichTree

from chainbreaker.ui.theme import COLORS, SEVERITY_COLORS


def build_rich_tree(
    node: dict[str, Any],
    tree: RichTree | None = None,
    depth: int = 0,
) -> RichTree:
    """Recursively build a Rich Tree from a dependency dict."""
    name = node.get("name", "?")
    version = node.get("version", "")
    status = node.get("status", "ok")

    label = Text()
    label.append(name, style="bold" if depth == 0 else "white")
    if version:
        label.append(f" @{version}", style=COLORS["cyber_cyan"])

    if status in ("warning", "danger"):
        sev_color = SEVERITY_COLORS.get(
            "medium" if status == "warning" else "high",
            COLORS["dim"],
        )
        label.append(f" [{status.upper()}]", style=f"bold {sev_color}")

    if tree is None:
        tree = RichTree(label, guide_style=COLORS["dim"])
    else:
        tree = tree.add(label)

    for dep in node.get("dependencies", []):
        build_rich_tree(dep, tree, depth + 1)

    return tree


def render_dep_tree(root: dict[str, Any]) -> RichTree:
    """Render a full dependency tree ready for console output."""
    return build_rich_tree(root)
