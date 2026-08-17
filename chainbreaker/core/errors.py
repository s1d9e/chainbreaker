"""Custom exception hierarchy for ChainBreaker."""


class ChainBreakerError(Exception):
    """Base exception for all ChainBreaker errors."""

    def __init__(self, message: str = "", details: dict | None = None):
        super().__init__(message)
        self.message = message
        self.details = details or {}

    def __str__(self) -> str:
        if self.details:
            return f"{self.message} | {self.details}"
        return self.message


class HTTPError(ChainBreakerError):
    """Raised when an HTTP request fails."""

    def __init__(self, url: str, status: int, message: str = ""):
        self.url = url
        self.status = status
        super().__init__(
            f"HTTP {status} for {url}" + (f": {message}" if message else ""),
            details={"url": url, "status": status},
        )


class ScannerError(ChainBreakerError):
    """Raised when a registry scanner encounters an error."""

    def __init__(self, registry: str, package: str, message: str = ""):
        self.registry = registry
        self.package = package
        super().__init__(
            f"Scanner error on {registry} for '{package}'" + (f": {message}" if message else ""),
            details={"registry": registry, "package": package},
        )


class AnalyzerError(ChainBreakerError):
    """Raised when an analyzer module fails."""

    def __init__(self, analyzer: str, target: str, message: str = ""):
        self.analyzer = analyzer
        self.target = target
        super().__init__(
            f"Analyzer '{analyzer}' failed for '{target}'" + (f": {message}" if message else ""),
            details={"analyzer": analyzer, "target": target},
        )


class CacheError(ChainBreakerError):
    """Raised when cache operations fail."""

    def __init__(self, operation: str, message: str = ""):
        self.operation = operation
        super().__init__(
            f"Cache error during '{operation}'" + (f": {message}" if message else ""),
            details={"operation": operation},
        )


class ConfigError(ChainBreakerError):
    """Raised when configuration is invalid."""

    def __init__(self, field: str, message: str = ""):
        self.field = field
        super().__init__(
            f"Configuration error for '{field}'" + (f": {message}" if message else ""),
            details={"field": field},
        )


class RateLimitError(ChainBreakerError):
    """Raised when rate limit is exceeded."""

    def __init__(self, registry: str, retry_after: float = 0.0):
        self.registry = registry
        self.retry_after = retry_after
        super().__init__(
            f"Rate limit exceeded for {registry}, retry after {retry_after:.1f}s",
            details={"registry": registry, "retry_after": retry_after},
        )
