"""GitLab CI integration for ChainBreaker."""

from __future__ import annotations

from pathlib import Path
from typing import Any

GITLAB_CI_TEMPLATE = """\
stages:
  - security

chainbreaker-scan:
  stage: security
  image: python:3.11-slim
  before_script:
    - pip install chainbreaker
  script:
    # Auto-detect ecosystem
    - |
      if [ -f "package.json" ]; then
        ECOSYSTEM="npm"
      elif [ -f "pyproject.toml" ] || [ -f "setup.py" ] || [ -f "requirements.txt" ]; then
        ECOSYSTEM="pypi"
      else
        echo "No supported ecosystem detected, skipping scan"
        exit 0
      fi
    - |
      chainbreaker scan . \\
        --format json \\
        --output chainbreaker-results.json \\
        --registry $ECOSYSTEM \\
        --fail-on high
  artifacts:
    when: always
    paths:
      - chainbreaker-results.json
    reports:
      container_scanning: chainbreaker-results.json
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
    - if: $CI_PIPELINE_SOURCE == "schedule"
  allow_failure: false
"""


class GitLabCIGenerator:
    """Generate GitLab CI configuration for ChainBreaker."""

    def generate_config(self, output_path: str | Path | None = None) -> str:
        """Generate the GitLab CI YAML."""
        if output_path:
            path = Path(output_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w") as f:
                f.write(GITLAB_CI_TEMPLATE)
        return GITLAB_CI_TEMPLATE

    def generate_security_report_config(self) -> dict[str, Any]:
        """Generate security report configuration."""
        return {
            "artifacts": {
                "when": "always",
                "paths": ["chainbreaker-results.json"],
                "reports": {
                    "container_scanning": "chainbreaker-results.json",
                },
            },
        }
