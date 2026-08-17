"""Analyzer registry and base class for ChainBreaker analyzers."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from chainbreaker.core.output import Finding

if TYPE_CHECKING:
    from chainbreaker.core.cache import Cache
    from chainbreaker.core.http import HTTPClient

logger = logging.getLogger(__name__)


class BaseAnalyzer(ABC):
    """Abstract base class for all ChainBreaker analyzers."""

    name: str = "base"
    description: str = "Base analyzer"
    supported_registries: list[str] = ["npm", "pypi"]

    def __init__(self, http: HTTPClient, cache: Cache, config: dict[str, Any] | None = None):
        self.http = http
        self.cache = cache
        self.config = config or {}

    @abstractmethod
    async def analyze(
        self,
        package_name: str,
        registry: str,
        package_data: dict[str, Any],
    ) -> list[Finding]:
        """Analyze a package and return findings."""
        ...

    async def analyze_version(
        self,
        package_name: str,
        registry: str,
        _version: str,
        version_data: dict[str, Any],
    ) -> list[Finding]:
        """Analyze a specific version. Override for version-specific analysis."""
        return await self.analyze(package_name, registry, version_data)

    def supports_registry(self, registry: str) -> bool:
        """Check if this analyzer supports the given registry."""
        return registry in self.supported_registries

    def _create_finding(
        self,
        severity: str,
        title: str,
        description: str,
        evidence: dict[str, Any] | None = None,
        recommendation: str = "",
        cwe: str = "",
    ) -> Finding:
        """Helper to create a Finding with the analyzer name."""
        return Finding(
            analyzer=self.name,
            severity=severity,
            title=title,
            description=description,
            evidence=evidence or {},
            recommendation=recommendation,
            cwe=cwe,
        )


class AnalyzerRegistry:
    """Registry for all analyzer modules."""

    def __init__(self):
        self._analyzers: dict[str, BaseAnalyzer] = {}

    def register(self, analyzer: BaseAnalyzer) -> None:
        """Register an analyzer instance."""
        self._analyzers[analyzer.name] = analyzer
        logger.debug("Registered analyzer: %s", analyzer.name)

    def get(self, name: str) -> BaseAnalyzer | None:
        """Get an analyzer by name."""
        return self._analyzers.get(name)

    def get_for_registry(self, registry: str) -> list[BaseAnalyzer]:
        """Get all analyzers that support a given registry."""
        return [a for a in self._analyzers.values() if a.supports_registry(registry)]

    def get_enabled(self, config: dict[str, Any] | None = None) -> list[BaseAnalyzer]:
        """Get all enabled analyzers based on config."""
        config = config or {}
        analyzers_config = config.get("analyzers", {})

        enabled = []
        for name, analyzer in self._analyzers.items():
            analyzer_config = analyzers_config.get(name, {})
            if isinstance(analyzer_config, dict) and analyzer_config.get("enabled", True):
                enabled.append(analyzer)
            elif name not in analyzers_config:
                enabled.append(analyzer)

        return enabled

    @property
    def all(self) -> list[BaseAnalyzer]:
        """Get all registered analyzers."""
        return list(self._analyzers.values())

    @property
    def names(self) -> list[str]:
        """Get all analyzer names."""
        return list(self._analyzers.keys())


analyzer_registry = AnalyzerRegistry()


def register_analyzer(cls: type[BaseAnalyzer]) -> type[BaseAnalyzer]:
    """Decorator to register an analyzer class.

    Usage:
        @register_analyzer
        class MyAnalyzer(BaseAnalyzer):
            name = "my_analyzer"
            ...
    """

    def _register_analyzer(
        http: HTTPClient, cache: Cache, config: dict[str, Any] | None = None
    ) -> BaseAnalyzer:
        instance = cls(http=http, cache=cache, config=config)
        analyzer_registry.register(instance)
        return instance

    cls._factory = _register_analyzer
    return cls
