"""NPM registry scanner for ChainBreaker."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any

from chainbreaker.core.errors import ScannerError

if TYPE_CHECKING:
    from chainbreaker.core.cache import Cache
    from chainbreaker.core.http import HTTPClient
    from chainbreaker.core.ratelimit import RateLimitManager

logger = logging.getLogger(__name__)

NPM_REGISTRY = "https://registry.npmjs.org"
NPM_API = "https://api.npmjs.org"


class NPMScanner:
    """Scanner for npm packages via the public registry API."""

    def __init__(
        self,
        http: HTTPClient,
        cache: Cache,
        rate_limit: RateLimitManager,
    ):
        self.http = http
        self.cache = cache
        self.rate_limit = rate_limit

    async def get_package(self, name: str) -> dict[str, Any]:
        """Fetch full package metadata from npm registry."""
        cache_key = f"npm:pkg:{name}"
        cached = await self.cache.get(cache_key)
        if cached:
            logger.debug("Cache hit for npm package: %s", name)
            return cached

        await self.rate_limit.wait_and_acquire("npm")
        url = f"{NPM_REGISTRY}/{name}"

        try:
            data = await self.http.get(url)
        except Exception as e:
            raise ScannerError("npm", name, str(e)) from e

        if not data or not isinstance(data, dict) or "error" in data:
            error_msg = (
                data.get("error", "Package not found")
                if isinstance(data, dict)
                else "Invalid response"
            )
            raise ScannerError("npm", name, error_msg)

        await self.cache.set(cache_key, data, ttl=3600)
        return data

    async def get_package_version(self, name: str, version: str) -> dict[str, Any]:
        """Fetch specific version metadata."""
        cache_key = f"npm:pkg:{name}:{version}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached

        full_pkg = await self.get_package(name)
        versions = full_pkg.get("versions", {})
        if version not in versions:
            raise ScannerError("npm", name, f"Version {version} not found")

        version_data = versions[version]
        await self.cache.set(cache_key, version_data, ttl=3600)
        return version_data

    async def get_download_count(self, name: str, period: str = "last-week") -> int:
        """Get package download count from npm API."""
        cache_key = f"npm:dl:{name}:{period}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached.get("downloads", 0)

        await self.rate_limit.wait_and_acquire("npm")
        url = f"{NPM_API}/downloads/point/{period}/{name}"

        try:
            data = await self.http.get(url)
            downloads = data.get("downloads", 0) if isinstance(data, dict) else 0
            await self.cache.set(cache_key, {"downloads": downloads}, ttl=3600)
            return downloads
        except Exception:
            return 0

    async def get_download_history(self, name: str, days: int = 90) -> list[dict[str, Any]]:
        """Get daily download history."""
        cache_key = f"npm:dl_history:{name}:{days}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached

        await self.rate_limit.wait_and_acquire("npm")
        url = f"{NPM_API}/downloads/range/last-{days}d/{name}"

        try:
            data = await self.http.get(url)
            downloads = data.get("downloads", []) if isinstance(data, dict) else []
            await self.cache.set(cache_key, downloads, ttl=3600)
            return downloads
        except Exception:
            return []

    async def search_packages(self, query: str, size: int = 20) -> list[dict[str, Any]]:
        """Search npm packages by name/description."""
        cache_key = f"npm:search:{query}:{size}"
        cached = await self.cache.get(cache_key)
        if cached:
            return cached

        await self.rate_limit.wait_and_acquire("npm")
        url = f"{NPM_REGISTRY}/-/v1/search"
        params = {"text": query, "size": min(size, 250)}

        try:
            data = await self.http.get(url, params=params)
            objects = data.get("objects", []) if isinstance(data, dict) else []
            results = [
                {
                    "name": obj.get("package", {}).get("name", ""),
                    "version": obj.get("package", {}).get("version", ""),
                    "description": obj.get("package", {}).get("description", ""),
                    "score": obj.get("score", {}),
                }
                for obj in objects
            ]
            await self.cache.set(cache_key, results, ttl=1800)
            return results
        except Exception:
            return []

    async def get_maintainers(self, name: str) -> list[dict[str, Any]]:
        """Get package maintainers."""
        pkg = await self.get_package(name)
        return pkg.get("maintainers", [])

    async def get_time_data(self, name: str) -> dict[str, str]:
        """Get package timing data (creation, modification, version dates)."""
        pkg = await self.get_package(name)
        return pkg.get("time", {})

    async def get_users(self, name: str) -> list[dict[str, Any]]:
        """Get package users/collaborators."""
        pkg = await self.get_package(name)
        return pkg.get("users", [])

    def parse_package_json(self, file_path: str | Path) -> dict[str, Any]:
        """Parse a local package.json file."""
        path = Path(file_path)
        if not path.exists():
            raise ScannerError("npm", str(path), "File not found")

        with path.open() as f:
            data = json.load(f)

        deps = {}
        for dep_type in [
            "dependencies",
            "devDependencies",
            "peerDependencies",
            "optionalDependencies",
        ]:
            deps.update(data.get(dep_type, {}))

        return {
            "name": data.get("name", ""),
            "version": data.get("version", ""),
            "dependencies": deps,
            "all_deps": {
                k: data.get(k, {})
                for k in [
                    "dependencies",
                    "devDependencies",
                    "peerDependencies",
                    "optionalDependencies",
                ]
                if data.get(k)
            },
            "description": data.get("description", ""),
            "repository": data.get("repository", {}),
            "license": data.get("license", ""),
            "scripts": data.get("scripts", {}),
        }

    def parse_package_lock(self, file_path: str | Path) -> dict[str, Any]:
        """Parse a package-lock.json file."""
        path = Path(file_path)
        if not path.exists():
            raise ScannerError("npm", str(path), "File not found")

        with path.open() as f:
            data = json.load(f)

        lockfile_version = data.get("lockfileVersion", 1)
        packages = {}

        if lockfile_version >= 2:
            for pkg_path, pkg_info in data.get("packages", {}).items():
                name = (
                    pkg_path.split("node_modules/")[-1] if "node_modules/" in pkg_path else pkg_path
                )
                if name:
                    packages[name] = {
                        "version": pkg_info.get("version", ""),
                        "resolved": pkg_info.get("resolved", ""),
                        "integrity": pkg_info.get("integrity", ""),
                        "dependencies": pkg_info.get("dependencies", {}),
                    }
        else:
            for pkg_name, pkg_info in data.get("dependencies", {}).items():
                packages[pkg_name] = {
                    "version": pkg_info.get("version", ""),
                    "resolved": pkg_info.get("resolved", ""),
                    "integrity": pkg_info.get("integrity", ""),
                    "dependencies": pkg_info.get("requires", {}),
                }

        return {
            "lockfile_version": lockfile_version,
            "packages": packages,
            "package_count": len(packages),
        }

    def extract_scripts(self, data: dict[str, Any]) -> list[str]:
        """Extract install/lifecycle scripts from package data (potential risk)."""
        scripts = data.get("scripts", {})
        suspicious_keys = ["preinstall", "postinstall", "install", "prepare", "prepublish"]
        return [f"{k}: {v}" for k, v in scripts.items() if k in suspicious_keys and v]

    def extract_urls(self, data: dict[str, Any]) -> list[str]:
        """Extract all URLs from package metadata (repos, homepage, etc.)."""
        urls: list[str] = []

        for field in ["homepage", "bugs"]:
            val = data.get(field)
            if isinstance(val, str):
                urls.append(val)
            elif isinstance(val, dict):
                url = val.get("url", "")
                if url:
                    urls.append(url)

        repo = data.get("repository", {})
        if isinstance(repo, dict):
            url = repo.get("url", "")
            if url:
                urls.append(url)
        elif isinstance(repo, str):
            urls.append(repo)

        return urls
