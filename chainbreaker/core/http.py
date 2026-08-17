"""Async HTTP client with rate limiting and caching support."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import aiohttp

from chainbreaker.core.errors import HTTPError

logger = logging.getLogger(__name__)

USER_AGENTS = [
    "ChainBreaker/1.0 (Security Research Tool)",
    "Mozilla/5.0 (compatible; ChainBreakerBot/1.0)",
]

DEFAULT_HEADERS = {
    "Accept": "application/json",
    "Accept-Language": "en-US,en;q=0.9",
}


class HTTPClient:
    """Async HTTP client with retry logic, rate limiting, and caching."""

    def __init__(
        self,
        timeout: int = 30,
        max_retries: int = 3,
        concurrent_limit: int = 20,
        proxy: str | None = None,
    ):
        self.timeout = aiohttp.ClientTimeout(total=timeout)
        self.max_retries = max_retries
        self.concurrent_limit = concurrent_limit
        self.proxy = proxy
        self._session: aiohttp.ClientSession | None = None
        self._semaphore = asyncio.Semaphore(concurrent_limit)

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(
                limit=self.concurrent_limit,
                ttl_dns_cache=300,
                ssl=False,
            )
            self._session = aiohttp.ClientSession(
                timeout=self.timeout,
                connector=connector,
                headers={**DEFAULT_HEADERS, "User-Agent": USER_AGENTS[0]},
            )
        return self._session

    async def get(
        self,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any] | list[Any] | str:
        """Send GET request with automatic retries."""
        return await self._request("GET", url, headers=headers, params=params)

    async def post(
        self,
        url: str,
        data: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any] | list[Any] | str:
        """Send POST request with automatic retries."""
        return await self._request("POST", url, data=data, headers=headers)

    async def head(self, url: str) -> int:
        """Send HEAD request, return status code."""
        session = await self._get_session()
        async with self._semaphore:
            for attempt in range(1, self.max_retries + 1):
                try:
                    async with session.head(url, proxy=self.proxy, allow_redirects=True) as resp:
                        return resp.status
                except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                    if attempt == self.max_retries:
                        raise HTTPError(url, 0, str(e)) from e
                    await asyncio.sleep(1.0 * attempt)

        return 0  # unreachable but satisfies type checker

    async def download_text(self, url: str) -> str:
        """Download raw text content from a URL."""
        session = await self._get_session()
        async with self._semaphore:
            for attempt in range(1, self.max_retries + 1):
                try:
                    async with session.get(url, proxy=self.proxy) as resp:
                        if resp.status == 200:
                            return await resp.text()
                        if resp.status == 404:
                            return ""
                        if attempt == self.max_retries:
                            raise HTTPError(url, resp.status)
                except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                    if attempt == self.max_retries:
                        raise HTTPError(url, 0, str(e)) from e
                    logger.debug("Retry %d for %s: %s", attempt, url, e)
                    await asyncio.sleep(1.0 * attempt)
        return ""

    async def _request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any] | list[Any] | str:
        """Execute HTTP request with retry logic."""
        session = await self._get_session()
        async with self._semaphore:
            for attempt in range(1, self.max_retries + 1):
                try:
                    async with session.request(
                        method,
                        url,
                        headers=headers,
                        params=params,
                        json=data if method == "POST" else None,
                        proxy=self.proxy,
                    ) as resp:
                        if resp.status == 200:
                            content_type = resp.headers.get("Content-Type", "")
                            if "application/json" in content_type:
                                return await resp.json()
                            return await resp.text()

                        if resp.status == 429:
                            retry_after = float(resp.headers.get("Retry-After", 5 * attempt))
                            logger.warning("Rate limited on %s, waiting %.1fs", url, retry_after)
                            await asyncio.sleep(retry_after)
                            continue

                        if resp.status == 404:
                            return {}

                        if attempt == self.max_retries:
                            raise HTTPError(url, resp.status)

                except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                    if attempt == self.max_retries:
                        raise HTTPError(url, 0, str(e)) from e
                    logger.debug("Retry %d/%d for %s: %s", attempt, self.max_retries, url, e)
                    await asyncio.sleep(1.0 * attempt)

        return {}

    async def close(self) -> None:
        """Close the HTTP session."""
        if self._session and not self._session.closed:
            await self._session.close()
            self._session = None

    async def __aenter__(self) -> HTTPClient:
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()
