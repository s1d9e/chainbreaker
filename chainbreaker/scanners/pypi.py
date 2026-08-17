"""PyPI registry scanner for ChainBreaker."""

from __future__ import annotations

import logging
import re
import xmlrpc.client
from pathlib import Path
from typing import TYPE_CHECKING, Any

import toml

from chainbreaker.core.errors import ScannerError

if TYPE_CHECKING:
    from chainbreaker.core.cache import Cache
    from chainbreaker.core.http import HTTPClient
    from chainbreaker.core.ratelimit import RateLimitManager

logger = logging.getLogger(__name__)

PYPI_REGISTRY = "https://pypi.org"
PYPI_JSON_API = "https://pypi.org/pypi"


class PyPIScanner:
    """Scanner for Python packages via PyPI."""

    def __init__(
        self,
        http: HTTPClient,
        cache: Cache,
        rate_limit: RateLimitManager,
    ):
        self.http = http
        self.cache = cache
        self.rate_limit = rate_limit
        self._xmlrpc = xmlrpc.client.ServerProxy(f"{PYPI_REGISTRY}/pypi/")

    async def get_package(self, name: str) -> dict[str, Any]:
        """Fetch full package metadata from PyPI JSON API."""
        cache_key = f"pypi:pkg:{name}"
        cached = await self.cache.get(cache_key)
        if cached:
            logger.debug("Cache hit for PyPI package: %s", name)
            return cached

        await self.rate_limit.wait_and_acquire("pypi")
        url = f"{PYPI_JSON_API}/{name}/json"

        try:
            data = await self.http.get(url)
        except Exception as e:
            raise ScannerError("pypi", name, str(e)) from e

        if not data or not isinstance(data, dict) or "info" not in data:
            error_msg = (
                data.get("message", "Package not found")
                if isinstance(data, dict)
                else "Invalid response"
            )
            raise ScannerError("pypi", name, error_msg)

        await self.cache.set(cache_key, data, ttl=3600)
        return data

    async def get_package_version(self, name: str, version: str) -> dict[str, Any]:
        """Fetch specific version metadata."""
        cache_key = f"pypi:pkg:{name}:{version}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached

        await self.rate_limit.wait_and_acquire("pypi")
        url = f"{PYPI_JSON_API}/{name}/{version}/json"

        try:
            data = await self.http.get(url)
            if isinstance(data, dict) and "info" in data:
                await self.cache.set(cache_key, data, ttl=3600)
                return data
        except Exception:
            pass

        full_pkg = await self.get_package(name)
        urls = full_pkg.get("urls", [])
        for url_data in urls:
            if url_data.get("filename", "").endswith(f"{version}.tar.gz"):
                return url_data

        raise ScannerError("pypi", name, f"Version {version} not found")

    async def get_download_stats(self, name: str) -> dict[str, Any]:
        """Get download statistics from PyPI."""
        cache_key = f"pypi:dl:{name}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached

        await self.rate_limit.wait_and_acquire("pypi")
        url = f"https://pypistats.org/api/packages/{name}/recent"

        try:
            data = await self.http.get(url)
            result = data.get("data", {}) if isinstance(data, dict) else {}
            await self.cache.set(cache_key, result, ttl=3600)
            return result
        except Exception:
            return {}

    async def search_packages(self, query: str) -> list[dict[str, Any]]:
        """Search PyPI packages via XML-RPC."""
        try:
            results = self._xmlrpc.search({"name": query, "summary": query}, "or")
            return [
                {
                    "name": r.get("name", ""),
                    "version": r.get("version", ""),
                    "summary": r.get("summary", ""),
                }
                for r in (results or [])[:50]
            ]
        except Exception:
            return []

    async def get_project_urls(self, name: str) -> list[str]:
        """Extract all project URLs from package metadata."""
        pkg = await self.get_package(name)
        info = pkg.get("info", {})

        urls: list[str] = []
        project_urls = info.get("project_urls") or {}
        if isinstance(project_urls, dict):
            urls.extend(v for v in project_urls.values() if isinstance(v, str) and v)
        elif isinstance(project_urls, list):
            urls.extend(project_urls)

        home_page = info.get("home_page", "")
        if home_page:
            urls.append(home_page)

        return urls

    async def get_maintainers(self, name: str) -> list[dict[str, str]]:
        """Get package author/maintainer info."""
        pkg = await self.get_package(name)
        info = pkg.get("info", {})

        maintainers = []
        author = info.get("author", "")
        author_email = info.get("author_email", "")
        maintainer = info.get("maintainer", "")
        maintainer_email = info.get("maintainer_email", "")

        if author:
            maintainers.append({"name": author, "email": author_email, "role": "author"})
        if maintainer:
            maintainers.append(
                {"name": maintainer, "email": maintainer_email, "role": "maintainer"}
            )

        for m in info.get("maintainers", []):
            maintainers.append(
                {
                    "name": m.get("name", ""),
                    "email": m.get("email", ""),
                    "role": "maintainer",
                }
            )

        return maintainers

    async def get_version_history(self, name: str) -> dict[str, str]:
        """Get version history with dates from PyPI XML-RPC."""
        try:
            releases = self._xmlrpc.release_urls(name)
            self._xmlrpc.release_data(name, releases[0]["version"]) if releases else {}
            return {}
        except Exception:
            pkg = await self.get_package(name)
            releases = pkg.get("releases", {})
            return dict.fromkeys(releases.keys(), "")

    async def get_all_versions(self, name: str) -> list[str]:
        """Get all versions of a package."""
        cache_key = f"pypi:versions:{name}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached

        pkg = await self.get_package(name)
        versions = list(pkg.get("releases", {}).keys())
        await self.cache.set(cache_key, versions, ttl=3600)
        return versions

    def parse_pyproject_toml(self, file_path: str | Path) -> dict[str, Any]:
        """Parse a local pyproject.toml file."""
        path = Path(file_path)
        if not path.exists():
            raise ScannerError("pypi", str(path), "File not found")

        with path.open() as f:
            data = toml.load(f)

        project = data.get("project", {})
        dependencies = project.get("dependencies", [])
        optional_deps = project.get("optional-dependencies", {})

        all_deps: dict[str, str] = {}
        for dep in dependencies:
            name = re.split(r"[>=<!\[]", dep)[0].strip()
            version = dep[len(name) :].strip() if len(dep) > len(name) else ""
            all_deps[name] = version

        for group_deps in optional_deps.values():
            for dep in group_deps:
                name = re.split(r"[>=<!\[]", dep)[0].strip()
                version = dep[len(name) :].strip() if len(dep) > len(name) else ""
                all_deps[name] = version

        return {
            "name": project.get("name", data.get("tool", {}).get("poetry", {}).get("name", "")),
            "version": project.get(
                "version", data.get("tool", {}).get("poetry", {}).get("version", "")
            ),
            "dependencies": all_deps,
            "description": project.get("description", ""),
            "license": project.get("license", ""),
            "scripts": project.get("scripts", {}),
            "urls": project.get("urls", {}),
            "build_system": data.get("build-system", {}),
        }

    def parse_requirements(self, file_path: str | Path) -> dict[str, str]:
        """Parse a requirements.txt file."""
        path = Path(file_path)
        if not path.exists():
            raise ScannerError("pypi", str(path), "File not found")

        deps: dict[str, str] = {}
        with path.open() as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith(("#", "-")):
                    continue
                match = re.match(r"^([a-zA-Z0-9_-]+)\s*(.*)$", line)
                if match:
                    deps[match.group(1)] = match.group(2).strip()
        return deps

    def extract_scripts(self, data: dict[str, Any]) -> list[str]:
        """Extract entry points/scripts that could be attack vectors."""
        scripts = []
        project_info = data.get("info", {})
        for entry in project_info.get("provides_extras", []):
            scripts.append(f"extra: {entry}")
        return scripts
