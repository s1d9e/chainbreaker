"""ChainBreaker - Supply Chain Attack Detection Tool.

Main CLI application powered by Typer + Rich.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
from rich.panel import Panel

from chainbreaker import __version__
from chainbreaker.analyzers.dependency.analyzer import DependencyAnalyzer
from chainbreaker.analyzers.license.analyzer import LicenseAnalyzer
from chainbreaker.analyzers.maintainer.analyzer import MaintainerAnalyzer
from chainbreaker.analyzers.malicious.analyzer import MaliciousCodeAnalyzer
from chainbreaker.analyzers.registry import BaseAnalyzer, analyzer_registry
from chainbreaker.analyzers.typosquat.analyzer import TyposquatAnalyzer
from chainbreaker.analyzers.version.analyzer import VersionAnalyzer
from chainbreaker.core.cache import Cache
from chainbreaker.core.config import ChainBreakerConfig, load_config
from chainbreaker.core.http import HTTPClient
from chainbreaker.core.output import (
    Finding,
    OutputFormat,
    ScanResult,
    print_results,
)
from chainbreaker.core.output import (
    console as default_console,
)
from chainbreaker.core.ratelimit import RateLimitManager
from chainbreaker.integrations.github_actions import GitHubActionsGenerator
from chainbreaker.integrations.gitlab_ci import GitLabCIGenerator
from chainbreaker.scanners.lockfile import LockfileDiffer
from chainbreaker.scanners.npm import NPMScanner
from chainbreaker.scanners.pypi import PyPIScanner
from chainbreaker.scanners.sbom import SBOMGenerator
from chainbreaker.ui.splash import show_splash
from chainbreaker.ui.theme import COLORS

if TYPE_CHECKING:
    from rich.console import Console

logger = logging.getLogger(__name__)

_config_path: str | None = None

app = typer.Typer(
    name="chainbreaker",
    help="[bold cyan]ChainBreaker[/bold cyan] - Supply Chain Attack Detection Tool",
    rich_markup_mode="rich",
    no_args_is_help=True,
    add_completion=False,
)


def version_callback(value: bool) -> None:
    if value:
        default_console.print(
            f"[bold {COLORS['neon_green']}]ChainBreaker[/bold "
            f"{COLORS['neon_green']}] v{__version__}"
        )
        raise typer.Exit


@app.callback()
def main(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-v",
            help="Show version and exit",
            is_eager=True,
            callback=version_callback,
        ),
    ] = False,
    _verbose: Annotated[
        bool,
        typer.Option("--verbose", "-V", help="Enable verbose logging"),
    ] = False,
    _config: Annotated[
        str | None,
        typer.Option("--config", "-c", help="Path to config file"),
    ] = None,
) -> None:
    """ChainBreaker - Detect supply chain attacks in npm and PyPI packages."""
    global _config_path
    _config_path = _config
    log_level = logging.DEBUG if _verbose else logging.WARNING
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


# ──────────────────────────────────────────────────────────────
# Core engine (shared across commands)
# ──────────────────────────────────────────────────────────────


class ChainBreakerEngine:
    """Core engine that orchestrates scanning and analysis."""

    def __init__(self, config: ChainBreakerConfig):
        self.config = config
        self.http = HTTPClient(timeout=config.scan.timeout)
        self.cache = Cache(db_path=config.cache.db_path if config.cache.enabled else ":memory:")
        self.rate_limit = RateLimitManager(
            limits={
                "npm": (config.rate_limit.npm / 60, 15),
                "pypi": (config.rate_limit.pypi / 60, 10),
            }
        )
        self.npm = NPMScanner(self.http, self.cache, self.rate_limit)
        self.pypi = PyPIScanner(self.http, self.cache, self.rate_limit)
        self.lockfile_differ = LockfileDiffer()
        self.sbom = SBOMGenerator()

        self._init_analyzers()

    def _init_analyzers(self) -> None:
        """Initialize and register all analyzer modules."""
        analyzers_config = self.config.analyzers

        a1 = TyposquatAnalyzer(
            http=self.http, cache=self.cache, config=analyzers_config.typosquat.model_dump()
        )
        analyzer_registry.register(a1)
        a2 = MaliciousCodeAnalyzer(
            http=self.http, cache=self.cache, config=analyzers_config.malicious.model_dump()
        )
        analyzer_registry.register(a2)
        a3 = MaintainerAnalyzer(
            http=self.http, cache=self.cache, config=analyzers_config.maintainer.model_dump()
        )
        analyzer_registry.register(a3)
        a4 = VersionAnalyzer(
            http=self.http, cache=self.cache, config=analyzers_config.version.model_dump()
        )
        analyzer_registry.register(a4)
        a5 = DependencyAnalyzer(
            http=self.http, cache=self.cache, config=analyzers_config.dependency.model_dump()
        )
        analyzer_registry.register(a5)
        a6 = LicenseAnalyzer(
            http=self.http, cache=self.cache, config=analyzers_config.license.model_dump()
        )
        analyzer_registry.register(a6)

    async def close(self) -> None:
        await self.http.close()
        await self.cache.close()


# ──────────────────────────────────────────────────────────────
# Commands
# ──────────────────────────────────────────────────────────────


@app.command()
def scan(
    path: Annotated[str, typer.Argument(help="Path to project directory or package name")],
    registry: Annotated[
        str | None,
        typer.Option(
            "--registry", "-r", help="Registry (npm/pypi). Auto-detected if not specified."
        ),
    ] = None,
    version: Annotated[
        str | None,
        typer.Option("--version", "-ver", help="Specific version to analyze"),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format (rich/json/csv/sarif)"),
    ] = "rich",
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Output file path"),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit with error if finding meets this severity (critical/high/medium/low)",
        ),
    ] = None,
    analyzers: Annotated[
        str | None,
        typer.Option("--analyzers", "-a", help="Comma-separated list of analyzers to run"),
    ] = None,
    _verbose: Annotated[bool, typer.Option("--verbose", "-V", help="Verbose output")] = False,
) -> None:
    """[bold green]Scan[/bold green] a project or package for supply chain attacks."""

    async def _scan() -> None:
        config = load_config(_config_path)
        engine = ChainBreakerEngine(config)

        try:
            console = default_console
            show_splash(console)

            start_time = time.time()
            detected_registry = registry
            is_local = Path(path).exists()

            if not detected_registry:
                if is_local:
                    detected_registry = _detect_registry(Path(path))
                else:
                    detected_registry = _guess_registry(path)

            if not detected_registry:
                console.print(
                    "[bold red]Error:[/] Could not detect registry. Use --registry to specify."
                )
                raise typer.Exit(1)

            console.print(f"[bold {COLORS['cyber_cyan']}]Registry:[/] {detected_registry}")
            console.print(f"[bold {COLORS['cyber_cyan']}]Target:[/] {path}")
            if is_local:
                console.print(f"[bold {COLORS['cyber_cyan']}]Mode:[/] Local project scan")
            else:
                console.print(f"[bold {COLORS['cyber_cyan']}]Mode:[/] Remote package scan")
            console.print()

            if is_local:
                results = await _scan_local_project(
                    engine, Path(path), detected_registry, analyzers
                )
            else:
                results = await _scan_package(engine, path, detected_registry, version, analyzers)

            elapsed = time.time() - start_time

            for result in results:
                result.scan_time = elapsed

            fmt = OutputFormat(output_format)
            print_results(results, fmt, output)

            total_findings = sum(len(r.findings) for r in results)
            if total_findings > 0:
                max_sev = max(r.max_severity for r in results)
                console.print()
                console.print(
                    f"[bold {COLORS['hot_pink']}]Scan complete in {elapsed:.1f}s "
                    f"| {total_findings} finding(s) | Max severity: {max_sev.upper()}[/]"
                )
            else:
                console.print()
                console.print(
                    f"[bold {COLORS['neon_green']}]Scan complete in "
                    f"{elapsed:.1f}s | No issues found[/]"
                )

            if fail_on and results:
                fail_severities = {
                    "critical": ["critical"],
                    "high": ["critical", "high"],
                    "medium": ["critical", "high", "medium"],
                    "low": ["critical", "high", "medium", "low"],
                }
                threshold = fail_severities.get(fail_on.lower(), [])
                for result in results:
                    for finding in result.findings:
                        if finding.severity in threshold:
                            raise typer.Exit(1)

        finally:
            await engine.close()

    asyncio.run(_scan())


@app.command()
def inspect(
    package: Annotated[str, typer.Argument(help="Package name to inspect")],
    registry: Annotated[
        str,
        typer.Option("--registry", "-r", help="Registry (npm/pypi)"),
    ] = "npm",
    version: Annotated[
        str | None,
        typer.Option("--version", "-ver", help="Specific version"),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format"),
    ] = "rich",
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Output file"),
    ] = None,
) -> None:
    """[bold green]Inspect[/bold green] a specific package from a registry."""

    async def _inspect() -> None:
        config = load_config(_config_path)
        engine = ChainBreakerEngine(config)

        try:
            console = default_console
            show_splash(console)

            results = await _scan_package(engine, package, registry, version, None)

            fmt = OutputFormat(output_format)
            print_results(results, fmt, output)
        finally:
            await engine.close()

    asyncio.run(_inspect())


@app.command()
def lockfile(
    path: Annotated[str, typer.Argument(help="Path to lockfile")],
    old: Annotated[
        str | None,
        typer.Option("--old", help="Path to old lockfile for diffing"),
    ] = None,
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format"),
    ] = "rich",
    _output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Output file"),
    ] = None,
) -> None:
    """[bold green]Analyze[/bold green] a lockfile or diff two lockfiles."""

    def _lockfile() -> None:
        console = default_console
        show_splash(console)

        lockfile_path = Path(path)
        if not lockfile_path.exists():
            console.print(f"[bold red]Error:[/] File not found: {path}")
            raise typer.Exit(1)

        differ = LockfileDiffer()

        if old:
            old_path = Path(old)
            if not old_path.exists():
                console.print(f"[bold red]Error:[/] Old lockfile not found: {old}")
                raise typer.Exit(1)

            lockfile_type = _detect_lockfile_type(lockfile_path)
            if lockfile_type == "npm":
                diff = differ.diff_package_lock(old_path, lockfile_path)
            elif lockfile_type == "poetry":
                diff = differ.diff_poetry_lock(old_path, lockfile_path)
            else:
                diff = differ.diff_requirements(old_path, lockfile_path)

            _display_lockfile_diff(diff, console)
        else:
            lockfile_type = _detect_lockfile_type(lockfile_path)
            console.print(f"[bold {COLORS['cyber_cyan']}]Lockfile type:[/] {lockfile_type}")
            console.print(f"[bold {COLORS['cyber_cyan']}]File:[/] {path}")

            if lockfile_type == "npm":
                packages = differ._parse_package_lock(lockfile_path)
            elif lockfile_type == "poetry":
                packages = differ._parse_poetry_lock(lockfile_path)
            else:
                packages = differ._parse_requirements(lockfile_path)

            console.print(f"[bold {COLORS['cyber_cyan']}]Packages:[/] {len(packages)}")

            result = ScanResult(str(lockfile_path), lockfile_type)
            result.metadata = {"package_count": len(packages)}

            risk_packages = []
            for name, ver in packages.items():
                if not ver or ver == "*":
                    risk_packages.append({"package": name, "issue": "unpinned version"})

            if risk_packages:
                for rp in risk_packages:
                    result.add_finding(
                        Finding(
                            analyzer="lockfile",
                            severity="low",
                            title=f"Unpinned version: {rp['package']}",
                            description=f"Package '{rp['package']}' has an unpinned version.",
                            evidence=rp,
                            recommendation="Pin exact versions in lockfiles for reproducibility.",
                        )
                    )

            if output_format == "json":
                print(json.dumps(result.to_dict(), indent=2))
            else:
                console.print(
                    Panel(
                        f"Lockfile contains {len(packages)} packages, "
                        f"{len(risk_packages)} potential issues",
                        title="[bold]Lockfile Analysis[/]",
                        border_style=COLORS["cyber_cyan"],
                    )
                )

    _lockfile()


@app.command()
def sbom(
    path: Annotated[str, typer.Argument(help="Path to project directory")],
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="SBOM format (spdx/cyclonedx)"),
    ] = "spdx",
    output: Annotated[
        str | None,
        typer.Option("--output", "-o", help="Output file"),
    ] = None,
    registry: Annotated[
        str | None,
        typer.Option("--registry", "-r", help="Registry"),
    ] = None,
) -> None:
    """[bold green]Generate[/bold green] a Software Bill of Materials (SBOM)."""

    def _sbom() -> None:
        console = default_console
        show_splash(console)

        project_path = Path(path)
        if not project_path.exists():
            console.print(f"[bold red]Error:[/] Path not found: {path}")
            raise typer.Exit(1)

        detected = registry or _detect_registry(project_path)
        deps = _extract_local_deps(project_path, detected)

        if not deps:
            console.print("[bold red]Error:[/] No dependencies found.")
            raise typer.Exit(1)

        project_name = project_path.name
        generator = SBOMGenerator()

        sbom_data = generator.generate_from_results(project_name, detected, deps, output_format)

        output_str = json.dumps(sbom_data, indent=2, default=str)

        if output:
            with Path(output).open("w") as f:
                f.write(output_str)
            console.print(f"[bold green]SBOM written to {output}[/]")
        else:
            console.print(output_str)

    _sbom()


@app.command()
def diff(
    old_lockfile: Annotated[str, typer.Argument(help="Path to old lockfile")],
    new_lockfile: Annotated[str, typer.Argument(help="Path to new lockfile")],
    _format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format (rich/json)"),
    ] = "rich",
) -> None:
    """[bold green]Diff[/bold green] two lockfiles to detect changes."""

    def _diff() -> None:
        console = default_console
        show_splash(console)

        old_path = Path(old_lockfile)
        new_path = Path(new_lockfile)

        if not old_path.exists():
            console.print(f"[bold red]Error:[/] Old lockfile not found: {old_lockfile}")
            raise typer.Exit(1)
        if not new_path.exists():
            console.print(f"[bold red]Error:[/] New lockfile not found: {new_lockfile}")
            raise typer.Exit(1)

        differ = LockfileDiffer()
        lockfile_type = _detect_lockfile_type(new_path)

        if lockfile_type == "npm":
            diff_result = differ.diff_package_lock(old_path, new_path)
        elif lockfile_type == "poetry":
            diff_result = differ.diff_poetry_lock(old_path, new_path)
        else:
            diff_result = differ.diff_requirements(old_path, new_path)

        _display_lockfile_diff(diff_result, console)

    _diff()


@app.command()
def init(
    path: Annotated[
        str | None,
        typer.Option("--path", "-p", help="Output path for CI config"),
    ] = None,
) -> None:
    """[bold green]Initialize[/bold green] ChainBreaker CI/CD configuration."""

    def _init() -> None:
        console = default_console
        show_splash(console)

        github_gen = GitHubActionsGenerator()
        gitlab_gen = GitLabCIGenerator()

        out_dir = Path(path) if path else Path()

        gh_path = out_dir / ".github" / "workflows" / "chainbreaker.yml"
        github_gen.generate_workflow(gh_path)
        console.print(f"[bold green]GitHub Actions workflow:[/] {gh_path}")

        gl_path = out_dir / ".gitlab-ci.yml"
        gitlab_gen.generate_config(gl_path)
        console.print(f"[bold green]GitLab CI config:[/] {gl_path}")

        console.print()
        console.print(
            "[bold]Setup complete![/] ChainBreaker will now scan "
            "your dependencies on every push/PR."
        )

    _init()


@app.command()
def cache(
    action: Annotated[str, typer.Argument(help="Cache action (stats/cleanup/clear)")],
) -> None:
    """[bold green]Manage[/bold green] the ChainBreaker cache."""

    async def _cache() -> None:
        config = load_config(_config_path)
        cache = Cache(db_path=config.cache.db_path)

        try:
            if action == "stats":
                stats = await cache.stats()
                console = default_console
                console.print(f"[bold]Cache location:[/] {stats['db_path']}")
                console.print(
                    f"[bold]DB size:[/] "
                    f"{stats['db_size_bytes'] / 1024:.1f} KB"
                )
                console.print(
                    f"[bold]Total entries:[/] {stats['total_entries']}"
                )
                console.print(
                    f"[bold]Active entries:[/] {stats['active_entries']}"
                )
                console.print(
                    f"[bold]Expired entries:[/] {stats['expired_entries']}"
                )
                console.print(
                    f"[bold]Scan results:[/] {stats['scan_results']}"
                )

            elif action == "cleanup":
                count = await cache.cleanup()
                console = default_console
                console.print(f"[bold green]Cleaned {count} expired entries[/]")

            elif action == "clear":
                await cache.clear()
                console = default_console
                console.print("[bold green]Cache cleared[/]")

            else:
                console = default_console
                console.print(f"[bold red]Unknown action:[/] {action}")
                console.print("Valid actions: stats, cleanup, clear")
                raise typer.Exit(1)
        finally:
            await cache.close()

    asyncio.run(_cache())


# ──────────────────────────────────────────────────────────────
# Helper functions
# ──────────────────────────────────────────────────────────────


def _detect_registry(path: Path) -> str | None:
    """Auto-detect registry from project files."""
    if (path / "package.json").exists() or (path / "package-lock.json").exists():
        return "npm"
    if (
        (path / "pyproject.toml").exists()
        or (path / "setup.py").exists()
        or (path / "requirements.txt").exists()
    ):
        return "pypi"
    if (path / "Pipfile").exists() or (path / "poetry.lock").exists():
        return "pypi"
    return None


def _guess_registry(package_name: str) -> str | None:
    """Guess registry from package name patterns."""
    if package_name.startswith("@") or "/" in package_name:
        return "npm"
    if "." in package_name and not package_name.startswith("."):
        return "pypi"
    return "npm"  # default to npm


def _detect_lockfile_type(path: Path) -> str:
    """Detect lockfile type from filename/content."""
    name = path.name.lower()
    if "package-lock" in name or "npm" in name:
        return "npm"
    if "poetry" in name:
        return "poetry"
    if "requirements" in name:
        return "requirements"
    if "yarn" in name:
        return "npm"

    try:
        with path.open() as f:
            content = f.read(500)
            if '"lockfileVersion"' in content:
                return "npm"
            if "[[package]]" in content:
                return "poetry"
    except Exception:
        pass

    return "unknown"


def _extract_local_deps(path: Path, registry: str) -> dict[str, str]:
    """Extract dependencies from local project files."""
    if registry == "npm":
        pkg_json = path / "package.json"
        if pkg_json.exists():
            with pkg_json.open() as f:
                data = json.load(f)
            deps = {}
            for dep_type in ["dependencies", "devDependencies"]:
                deps.update(data.get(dep_type, {}))
            return deps

    elif registry == "pypi":
        req_file = path / "requirements.txt"
        if req_file.exists():
            scanner = PyPIScanner.__new__(PyPIScanner)
            return scanner.parse_requirements(req_file)

        pyproject = path / "pyproject.toml"
        if pyproject.exists():
            scanner = PyPIScanner.__new__(PyPIScanner)
            return scanner.parse_pyproject_toml(pyproject).get("dependencies", {})

    return {}


async def _scan_package(
    engine: ChainBreakerEngine,
    package_name: str,
    registry: str,
    version: str | None,
    enabled_analyzers: str | None,
) -> list[ScanResult]:
    """Scan a remote package from a registry."""
    console = default_console
    result = ScanResult(package_name, registry, version or "latest")

    with console.status(f"[bold {COLORS['cyber_cyan']}]Fetching package data...", spinner="dots"):
        try:
            if registry == "npm":
                if version:
                    pkg_data = await engine.npm.get_package_version(package_name, version)
                else:
                    pkg_data = await engine.npm.get_package(package_name)
            elif registry == "pypi":
                if version:
                    pkg_data = await engine.pypi.get_package_version(package_name, version)
                else:
                    pkg_data = await engine.pypi.get_package(package_name)
            else:
                console.print(f"[bold red]Unsupported registry:[/] {registry}")
                return [result]
        except Exception as e:
            console.print(f"[bold red]Error fetching package:[/] {e}")
            return [result]

    result.metadata = {
        "name": package_name,
        "registry": registry,
        "version": version or "latest",
    }

    analyzers_to_run = _get_analyzers(enabled_analyzers)

    for analyzer in analyzers_to_run:
        if not analyzer.supports_registry(registry):
            continue
        try:
            findings = await analyzer.analyze(package_name, registry, pkg_data)
            for finding in findings:
                result.add_finding(finding)
        except Exception as e:
            logger.warning("Analyzer %s failed: %s", analyzer.name, e)

    return [result]


async def _scan_local_project(
    engine: ChainBreakerEngine,
    path: Path,
    registry: str,
    enabled_analyzers: str | None,
) -> list[ScanResult]:
    """Scan a local project directory."""
    console = default_console
    results: list[ScanResult] = []

    if registry == "npm":
        pkg_json = path / "package.json"
        if pkg_json.exists():
            parsed = engine.npm.parse_package_json(pkg_json)
            project_name = parsed.get("name", path.name)
            result = ScanResult(project_name, registry)

            with console.status(f"[bold {COLORS['cyber_cyan']}]Fetching remote package data..."):
                try:
                    remote_data = await engine.npm.get_package(project_name)
                except Exception:
                    remote_data = {}

            analyzers_to_run = _get_analyzers(enabled_analyzers)

            scan_data = dict(remote_data) if remote_data else dict(parsed)
            if parsed.get("scripts"):
                scan_data["scripts"] = parsed["scripts"]

            for analyzer in analyzers_to_run:
                if not analyzer.supports_registry(registry):
                    continue
                try:
                    findings = await analyzer.analyze(project_name, registry, scan_data)
                    for finding in findings:
                        result.add_finding(finding)
                except Exception as e:
                    logger.warning("Analyzer %s failed: %s", analyzer.name, e)

            dep_count = len(parsed.get("dependencies", {}))
            result.metadata = {
                "name": project_name,
                "local_deps": dep_count,
                "scripts": parsed.get("scripts", {}),
            }
            results.append(result)

    elif registry == "pypi":
        pyproject = path / "pyproject.toml"
        requirements = path / "requirements.txt"

        if pyproject.exists():
            parsed = engine.pypi.parse_pyproject_toml(pyproject)
        elif requirements.exists():
            deps = engine.pypi.parse_requirements(requirements)
            parsed = {"name": path.name, "dependencies": deps}
        else:
            return results

        project_name = parsed.get("name", path.name)
        result = ScanResult(project_name, registry)

        with console.status(f"[bold {COLORS['cyber_cyan']}]Fetching remote package data..."):
            try:
                remote_data = await engine.pypi.get_package(project_name)
            except Exception:
                remote_data = {}

        analyzers_to_run = _get_analyzers(enabled_analyzers)

        for analyzer in analyzers_to_run:
            if not analyzer.supports_registry(registry):
                continue
            try:
                findings = await analyzer.analyze(project_name, registry, remote_data or parsed)
                for finding in findings:
                    result.add_finding(finding)
            except Exception as e:
                logger.warning("Analyzer %s failed: %s", analyzer.name, e)

        result.metadata = {
            "name": project_name,
            "local_deps": len(parsed.get("dependencies", {})),
        }
        results.append(result)

    return results


def _get_analyzers(enabled: str | None) -> list[BaseAnalyzer]:
    """Get analyzer instances, optionally filtered by name."""
    all_analyzers = analyzer_registry.all
    if enabled:
        names = [n.strip() for n in enabled.split(",")]
        return [a for a in all_analyzers if a.name in names]
    return all_analyzers


def _display_lockfile_diff(diff: Any, console: Console) -> None:
    """Display lockfile diff results."""
    if not diff.has_changes:
        console.print(
            Panel(
                "[bold green]No changes detected in lockfile.[/]",
                title="[bold]Lockfile Diff[/]",
                border_style=COLORS["neon_green"],
            )
        )
        return

    risk_color = {
        "none": COLORS["neon_green"],
        "low": COLORS["cyber_cyan"],
        "medium": COLORS["warn_yellow"],
        "high": COLORS["alert_red"],
    }.get(diff.risk_score, COLORS["dim"])

    lines = []
    lines.append(f"[bold]Risk Score:[/] [bold {risk_color}]{diff.risk_score.upper()}[/]")
    lines.append(
        f"[bold]Added:[/] {len(diff.added)} | "
        f"[bold]Removed:[/] {len(diff.removed)} | "
        f"[bold]Updated:[/] {len(diff.updated)}"
    )

    if diff.added:
        lines.append("\n[bold cyan]New packages:[/]")
        for pkg in diff.added[:20]:
            lines.append(f"  + {pkg['package']}@{pkg['new_version']}")

    if diff.removed:
        lines.append("\n[bold yellow]Removed packages:[/]")
        for pkg in diff.removed[:20]:
            lines.append(f"  - {pkg['package']}@{pkg['old_version']}")

    if diff.updated:
        lines.append("\n[bold magenta]Updated packages:[/]")
        for pkg in diff.updated[:20]:
            bump = " [bold red]MAJOR[/]" if pkg.get("major_bump") else ""
            lines.append(
                f"  ~ {pkg['package']}: {pkg['old_version']} -> {pkg['new_version']}{bump}"
            )

    content = "\n".join(lines)
    console.print(Panel(content, title="[bold]Lockfile Diff[/]", border_style=risk_color))


if __name__ == "__main__":
    app()
