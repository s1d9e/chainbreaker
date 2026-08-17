"""Lockfile diffing engine for ChainBreaker."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from chainbreaker.core.errors import ScannerError

logger = logging.getLogger(__name__)


class LockfileDiff:
    """Represents a diff between two lockfile snapshots."""

    def __init__(self, lockfile_type: str):
        self.lockfile_type = lockfile_type
        self.added: list[dict[str, Any]] = []
        self.removed: list[dict[str, Any]] = []
        self.updated: list[dict[str, Any]] = []

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.updated)

    @property
    def risk_score(self) -> str:
        """Quick risk assessment of the changes."""
        if self.removed:
            return "medium"
        if any(u.get("major_bump", False) for u in self.updated):
            return "high"
        if self.added or self.updated:
            return "low"
        return "none"

    def to_dict(self) -> dict[str, Any]:
        return {
            "lockfile_type": self.lockfile_type,
            "has_changes": self.has_changes,
            "risk_score": self.risk_score,
            "summary": {
                "added": len(self.added),
                "removed": len(self.removed),
                "updated": len(self.updated),
            },
            "added": self.added,
            "removed": self.removed,
            "updated": self.updated,
        }


class LockfileDiffer:
    """Compare two lockfile snapshots to detect suspicious changes."""

    def diff(
        self,
        old_packages: dict[str, str],
        new_packages: dict[str, str],
        lockfile_type: str = "unknown",
    ) -> LockfileDiff:
        """Diff two sets of {package: version}."""
        result = LockfileDiff(lockfile_type)

        old_set = set(old_packages.keys())
        new_set = set(new_packages.keys())

        for name in sorted(new_set - old_set):
            result.added.append(
                {
                    "package": name,
                    "new_version": new_packages[name],
                }
            )

        for name in sorted(old_set - new_set):
            result.removed.append(
                {
                    "package": name,
                    "old_version": old_packages[name],
                }
            )

        for name in sorted(old_set & new_set):
            old_ver = old_packages[name]
            new_ver = new_packages[name]
            if old_ver != new_ver:
                major_bump = self._is_major_bump(old_ver, new_ver)
                result.updated.append(
                    {
                        "package": name,
                        "old_version": old_ver,
                        "new_version": new_ver,
                        "major_bump": major_bump,
                    }
                )

        return result

    def diff_package_lock(
        self,
        old_path: str | Path,
        new_path: str | Path,
    ) -> LockfileDiff:
        """Diff two package-lock.json files."""
        old_pkgs = self._parse_package_lock(old_path)
        new_pkgs = self._parse_package_lock(new_path)
        return self.diff(old_pkgs, new_pkgs, "npm")

    def diff_poetry_lock(
        self,
        old_path: str | Path,
        new_path: str | Path,
    ) -> LockfileDiff:
        """Diff two poetry.lock files."""
        old_pkgs = self._parse_poetry_lock(old_path)
        new_pkgs = self._parse_poetry_lock(new_path)
        return self.diff(old_pkgs, new_pkgs, "poetry")

    def diff_requirements(
        self,
        old_path: str | Path,
        new_path: str | Path,
    ) -> LockfileDiff:
        """Diff two requirements.txt files."""
        old_pkgs = self._parse_requirements(old_path)
        new_pkgs = self._parse_requirements(new_path)
        return self.diff(old_pkgs, new_pkgs, "requirements")

    def _parse_package_lock(self, path: str | Path) -> dict[str, str]:
        """Parse package-lock.json and extract {name: version}."""
        try:
            with Path(path).open() as f:
                data = json.load(f)

            packages: dict[str, str] = {}
            lockfile_version = data.get("lockfileVersion", 1)

            if lockfile_version >= 2:
                for pkg_path, pkg_info in data.get("packages", {}).items():
                    name = pkg_path.replace("node_modules/", "")
                    if name:
                        packages[name] = pkg_info.get("version", "")
            else:
                for name, info in data.get("dependencies", {}).items():
                    packages[name] = info.get("version", "")

            return packages
        except Exception as e:
            raise ScannerError("lockfile", str(path), str(e)) from e

    def _parse_poetry_lock(self, path: str | Path) -> dict[str, str]:
        """Parse poetry.lock and extract {name: version}."""
        try:
            content = Path(path).read_text()
            packages: dict[str, str] = {}
            current_name = ""
            for line in content.splitlines():
                line = line.strip()
                if line.startswith("[[package]]"):
                    current_name = ""
                elif line.startswith("name = "):
                    current_name = line.split("=", 1)[1].strip().strip('"')
                elif line.startswith("version = ") and current_name:
                    version = line.split("=", 1)[1].strip().strip('"')
                    packages[current_name] = version
            return packages
        except Exception as e:
            raise ScannerError("lockfile", str(path), str(e)) from e

    def _parse_requirements(self, path: str | Path) -> dict[str, str]:
        """Parse requirements.txt."""
        import re

        packages: dict[str, str] = {}
        try:
            with Path(path).open() as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith(("#", "-")):
                        continue
                    match = re.match(r"^([a-zA-Z0-9_.-]+)\s*(.*)$", line)
                    if match:
                        packages[match.group(1)] = match.group(2).strip()
            return packages
        except Exception as e:
            raise ScannerError("lockfile", str(path), str(e)) from e

    @staticmethod
    def _is_major_bump(old_version: str, new_version: str) -> bool:
        """Check if version change is a major bump."""
        import re

        old_match = re.match(r"^(\d+)", old_version)
        new_match = re.match(r"^(\d+)", new_version)
        if old_match and new_match:
            return int(new_match.group(1)) > int(old_match.group(1))
        return False
