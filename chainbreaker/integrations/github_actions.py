"""GitHub Actions integration for ChainBreaker.

Generates GitHub Actions workflow files and SARIF output
for GitHub Security tab integration.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

GITHUB_ACTIONS_WORKFLOW = """\
name: ChainBreaker Security Scan

on:
  push:
    branches: [main, master]
  pull_request:
    branches: [main, master]
  schedule:
    - cron: '0 6 * * 1'

permissions:
  contents: read
  security-events: write

jobs:
  chainbreaker-scan:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Install ChainBreaker
        run: pip install chainbreaker

      - name: Detect ecosystem
        id: detect
        run: |
          if [ -f "package.json" ]; then
            echo "ecosystem=npm" >> $GITHUB_OUTPUT
            echo "manifest=package.json" >> $GITHUB_OUTPUT
            echo "lockfile=package-lock.json" >> $GITHUB_OUTPUT
          elif [ -f "pyproject.toml" ] || [ -f "setup.py" ] || [ -f "requirements.txt" ]; then
            echo "ecosystem=pypi" >> $GITHUB_OUTPUT
            echo "manifest=pyproject.toml" >> $GITHUB_OUTPUT
            echo "lockfile=" >> $GITHUB_OUTPUT
          else
            echo "ecosystem=unknown" >> $GITHUB_OUTPUT
          fi

      - name: Scan with ChainBreaker
        if: steps.detect.outputs.ecosystem != 'unknown'
        run: |
          chainbreaker scan . \\
            --format sarif \\
            --output chainbreaker-results.sarif \\
            --registry ${{ steps.detect.outputs.ecosystem }} \\
            --fail-on high

      - name: Upload SARIF to GitHub Security
        if: always() && steps.detect.outputs.ecosystem != 'unknown'
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: chainbreaker-results.sarif
          category: chainbreaker

      - name: Fail on critical findings
        if: steps.detect.outputs.ecosystem != 'unknown'
        run: |
          if chainbreaker scan . --format json --registry ${{ steps.detect.outputs.ecosystem }} | grep -q '"critical"'; then
            echo "CRITICAL vulnerabilities found!"
            exit 1
          fi
"""


class GitHubActionsGenerator:
    """Generate GitHub Actions workflow files for ChainBreaker."""

    def generate_workflow(self, output_path: str | Path | None = None) -> str:
        """Generate the GitHub Actions workflow YAML."""
        if output_path:
            path = Path(output_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w") as f:
                f.write(GITHUB_ACTIONS_WORKFLOW)
        return GITHUB_ACTIONS_WORKFLOW

    def generate_sarif_upload_config(self) -> dict[str, Any]:
        """Generate SARIF upload configuration for GitHub."""
        return {
            "uses": "github/codeql-action/upload-sarif@v3",
            "with": {
                "sarif_file": "chainbreaker-results.sarif",
                "category": "chainbreaker",
            },
        }

    def generate_security_policy_section(self) -> str:
        """Generate a security policy section mentioning ChainBreaker."""
        return """\
## Security Scanning

This project uses [ChainBreaker](https://github.com/s1d9e/chainbreaker) for automated
supply chain attack detection on dependencies.

### What we scan for:
- **Typosquatting**: Packages impersonating popular libraries
- **Malicious code**: Obfuscation, reverse shells, data exfiltration
- **Maintainer reputation**: Account age, email reputation, takeover patterns
- **Version anomalies**: Unusual version jumps, downgrade attacks
- **License compliance**: Viral licenses, license changes
- **Dependency risks**: Known vulnerabilities, dependency confusion

### Running locally:
```bash
pip install chainbreaker
chainbreaker scan .
```
"""
