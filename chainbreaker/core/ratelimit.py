"""Token bucket rate limiter for registry API calls."""

from __future__ import annotations

import asyncio
import time


class TokenBucket:
    """Async token bucket rate limiter.

    Allows controlled burst of requests to avoid hitting API rate limits.
    """

    def __init__(self, rate: float = 1.0, burst: int = 10):
        """
        Args:
            rate: Tokens added per second.
            burst: Maximum token capacity (max burst size).
        """
        self.rate = rate
        self.burst = burst
        self._tokens = float(burst)
        self._last_refill = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: int = 1) -> float:
        """Acquire tokens, waiting if necessary. Returns wait time in seconds."""
        async with self._lock:
            self._refill()

            if self._tokens >= tokens:
                self._tokens -= tokens
                return 0.0

            wait_time = (tokens - self._tokens) / self.rate
            self._tokens = 0.0
            return wait_time

    async def wait_and_acquire(self, tokens: int = 1) -> None:
        """Acquire tokens, sleeping if necessary."""
        wait_time = await self.acquire(tokens)
        if wait_time > 0:
            await asyncio.sleep(wait_time)

    def _refill(self) -> None:
        """Refill tokens based on elapsed time."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
        self._last_refill = now

    @property
    def available_tokens(self) -> float:
        """Current available tokens (approximate, no lock)."""
        elapsed = time.monotonic() - self._last_refill
        return min(self.burst, self._tokens + elapsed * self.rate)


class RateLimitManager:
    """Manages rate limiters for multiple registries."""

    def __init__(self, limits: dict[str, tuple[float, int]] | None = None):
        """
        Args:
            limits: Dict mapping registry name to (rate, burst) tuples.
                    Defaults: npm=60/min, pypi=30/min
        """
        self._buckets: dict[str, TokenBucket] = {}
        defaults = {
            "npm": (1.0, 15),
            "pypi": (0.5, 10),
            "github": (1.0, 20),
        }
        limits = limits or defaults
        for name, (rate, burst) in limits.items():
            self._buckets[name] = TokenBucket(rate=rate, burst=burst)

    def get(self, registry: str) -> TokenBucket:
        """Get the rate limiter for a specific registry."""
        if registry not in self._buckets:
            self._buckets[registry] = TokenBucket(rate=1.0, burst=10)
        return self._buckets[registry]

    async def acquire(self, registry: str, tokens: int = 1) -> float:
        """Acquire tokens for a specific registry."""
        return await self.get(registry).acquire(tokens)

    async def wait_and_acquire(self, registry: str, tokens: int = 1) -> None:
        """Wait and acquire tokens for a specific registry."""
        await self.get(registry).wait_and_acquire(tokens)
