"""Async SQLite cache for package metadata and scan results."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any

import aiosqlite

from chainbreaker.core.errors import CacheError

logger = logging.getLogger(__name__)

DEFAULT_DB_PATH = Path.home() / ".chainbreaker" / "cache.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    created_at REAL NOT NULL,
    ttl INTEGER NOT NULL DEFAULT 3600
);

CREATE TABLE IF NOT EXISTS scan_results (
    package TEXT NOT NULL,
    registry TEXT NOT NULL,
    version TEXT NOT NULL,
    analyzer TEXT NOT NULL,
    severity TEXT NOT NULL,
    findings TEXT NOT NULL,
    scanned_at REAL NOT NULL,
    PRIMARY KEY (package, registry, version, analyzer)
);

CREATE INDEX IF NOT EXISTS idx_cache_ttl ON cache(created_at, ttl);
CREATE INDEX IF NOT EXISTS idx_scan_package ON scan_results(package, registry);
"""


class Cache:
    """Async SQLite-backed cache with TTL support."""

    def __init__(self, db_path: Path | str | None = None, default_ttl: int = 3600):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.default_ttl = default_ttl
        self._db: aiosqlite.Connection | None = None
        self._lock = asyncio.Lock()

    async def _get_db(self) -> aiosqlite.Connection:
        if self._db is None:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self._db = await aiosqlite.connect(str(self.db_path))
            self._db.row_factory = aiosqlite.Row
            await self._db.executescript(SCHEMA)
            await self._db.commit()
        return self._db

    async def get(self, key: str) -> dict[str, Any] | None:
        """Retrieve a cached value by key."""
        try:
            async with self._lock:
                db = await self._get_db()
                cursor = await db.execute(
                    "SELECT value, created_at, ttl FROM cache WHERE key = ?", (key,)
                )
                row = await cursor.fetchone()

                if row is None:
                    return None

                value, created_at, ttl = row["value"], row["created_at"], row["ttl"]

                if time.time() - created_at > ttl:
                    await db.execute("DELETE FROM cache WHERE key = ?", (key,))
                    await db.commit()
                    return None

                return json.loads(value)
        except Exception as e:
            raise CacheError("get", str(e)) from e

    async def set(
        self, key: str, value: dict[str, Any] | list[Any], ttl: int | None = None
    ) -> None:
        """Store a value in cache with optional TTL."""
        try:
            async with self._lock:
                db = await self._get_db()
                ttl = ttl or self.default_ttl
                await db.execute(
                    "INSERT OR REPLACE INTO cache "
                    "(key, value, created_at, ttl) "
                    "VALUES (?, ?, ?, ?)",
                    (key, json.dumps(value), time.time(), ttl),
                )
                await db.commit()
        except Exception as e:
            raise CacheError("set", str(e)) from e

    async def has(self, key: str) -> bool:
        """Check if key exists and is not expired."""
        result = await self.get(key)
        return result is not None

    async def delete(self, key: str) -> None:
        """Delete a cached key."""
        try:
            async with self._lock:
                db = await self._get_db()
                await db.execute("DELETE FROM cache WHERE key = ?", (key,))
                await db.commit()
        except Exception as e:
            raise CacheError("delete", str(e)) from e

    async def clear(self) -> None:
        """Clear all cached data."""
        try:
            async with self._lock:
                db = await self._get_db()
                await db.execute("DELETE FROM cache")
                await db.commit()
        except Exception as e:
            raise CacheError("clear", str(e)) from e

    async def save_scan_result(
        self,
        package: str,
        registry: str,
        version: str,
        analyzer: str,
        severity: str,
        findings: list[dict[str, Any]],
    ) -> None:
        """Save analyzer results for a package version."""
        try:
            async with self._lock:
                db = await self._get_db()
                await db.execute(
                    """INSERT OR REPLACE INTO scan_results
                       (package, registry, version, analyzer, severity, findings, scanned_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (
                        package,
                        registry,
                        version,
                        analyzer,
                        severity,
                        json.dumps(findings),
                        time.time(),
                    ),
                )
                await db.commit()
        except Exception as e:
            raise CacheError("save_scan_result", str(e)) from e

    async def get_scan_history(self, package: str, registry: str) -> list[dict[str, Any]]:
        """Get scan history for a package."""
        try:
            async with self._lock:
                db = await self._get_db()
                cursor = await db.execute(
                    """SELECT * FROM scan_results
                       WHERE package = ? AND registry = ?
                       ORDER BY scanned_at DESC LIMIT 50""",
                    (package, registry),
                )
                rows = await cursor.fetchall()
                return [dict(row) for row in rows]
        except Exception as e:
            raise CacheError("get_scan_history", str(e)) from e

    async def cleanup(self) -> int:
        """Remove expired entries. Returns count of deleted entries."""
        try:
            async with self._lock:
                db = await self._get_db()
                now = time.time()
                cursor = await db.execute("DELETE FROM cache WHERE (? - created_at) > ttl", (now,))
                await db.commit()
                return cursor.rowcount
        except Exception as e:
            raise CacheError("cleanup", str(e)) from e

    async def stats(self) -> dict[str, Any]:
        """Get cache statistics."""
        try:
            async with self._lock:
                db = await self._get_db()
                cursor = await db.execute("SELECT COUNT(*) as total FROM cache")
                row = await cursor.fetchone()
                total = row["total"] if row else 0

                now = time.time()
                cursor = await db.execute(
                    "SELECT COUNT(*) as expired FROM cache WHERE (? - created_at) > ttl",
                    (now,),
                )
                row = await cursor.fetchone()
                expired = row["expired"] if row else 0

                cursor = await db.execute(
                    "SELECT COUNT(*) as scans FROM scan_results"
                )
                row = await cursor.fetchone()
                scans = row["scans"] if row else 0

                return {
                    "total_entries": total,
                    "active_entries": total - expired,
                    "expired_entries": expired,
                    "scan_results": scans,
                    "db_path": str(self.db_path),
                    "db_size_bytes": (
                        self.db_path.stat().st_size
                        if self.db_path.exists()
                        else 0
                    ),
                }
        except Exception as e:
            raise CacheError("stats", str(e)) from e

    async def close(self) -> None:
        """Close the database connection."""
        if self._db:
            await self._db.close()
            self._db = None

    async def __aenter__(self) -> Cache:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()
