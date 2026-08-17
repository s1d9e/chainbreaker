"""Configuration management for ChainBreaker."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

DEFAULT_CONFIG_PATH = Path.home() / ".chainbreaker" / "config.yaml"
BUILTIN_CONFIG_PATH = Path(__file__).parent.parent.parent / "config.default.yaml"


class CacheConfig(BaseModel):
    enabled: bool = True
    ttl: int = 3600
    db_path: str = "~/.chainbreaker/cache.db"


class RateLimitConfig(BaseModel):
    npm: int = 60
    pypi: int = 30


class ScanConfig(BaseModel):
    max_depth: int = 5
    timeout: int = 30
    workers: int = 10


class TyposquatConfig(BaseModel):
    enabled: bool = True
    similarity_threshold: float = 0.8


class MaliciousConfig(BaseModel):
    enabled: bool = True
    deep_scan: bool = False


class MaintainerConfig(BaseModel):
    enabled: bool = True
    min_account_age_days: int = 30


class VersionConfig(BaseModel):
    enabled: bool = True


class DependencyConfig(BaseModel):
    enabled: bool = True
    check_licenses: bool = True


class LicenseConfig(BaseModel):
    enabled: bool = True
    viral_licenses: list[str] = Field(
        default_factory=lambda: ["GPL-2.0", "GPL-3.0", "AGPL-3.0", "SSPL-1.0"]
    )


class AnalyzersConfig(BaseModel):
    typosquat: TyposquatConfig = Field(default_factory=TyposquatConfig)
    malicious: MaliciousConfig = Field(default_factory=MaliciousConfig)
    maintainer: MaintainerConfig = Field(default_factory=MaintainerConfig)
    version: VersionConfig = Field(default_factory=VersionConfig)
    dependency: DependencyConfig = Field(default_factory=DependencyConfig)
    license: LicenseConfig = Field(default_factory=LicenseConfig)


class OutputConfig(BaseModel):
    format: str = "rich"
    file: str | None = None


class ChainBreakerConfig(BaseModel):
    """Root configuration model."""

    cache: CacheConfig = Field(default_factory=CacheConfig)
    rate_limit: RateLimitConfig = Field(default_factory=RateLimitConfig)
    scan: ScanConfig = Field(default_factory=ScanConfig)
    severity_threshold: str = "low"
    analyzers: AnalyzersConfig = Field(default_factory=AnalyzersConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)


def load_config(config_path: str | Path | None = None) -> ChainBreakerConfig:
    """Load configuration from YAML file, falling back to defaults."""
    raw: dict[str, Any] = {}

    if config_path:
        path = Path(config_path)
        if path.exists():
            with path.open() as f:
                raw = yaml.safe_load(f) or {}
    elif DEFAULT_CONFIG_PATH.exists():
        with DEFAULT_CONFIG_PATH.open() as f:
            raw = yaml.safe_load(f) or {}
    elif BUILTIN_CONFIG_PATH.exists():
        with BUILTIN_CONFIG_PATH.open() as f:
            raw = yaml.safe_load(f) or {}

    cb_section = raw.get("chainbreaker", raw)
    return ChainBreakerConfig(**cb_section)


def save_config(config: ChainBreakerConfig, path: str | Path | None = None) -> None:
    """Save configuration to YAML file."""
    path = Path(path) if path else DEFAULT_CONFIG_PATH
    path.parent.mkdir(parents=True, exist_ok=True)

    data = {"chainbreaker": config.model_dump()}
    with path.open("w") as f:
        yaml.dump(data, f, default_flow_style=False, sort_keys=False)
