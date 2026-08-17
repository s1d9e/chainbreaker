# Contributing to ChainBreaker

Thanks for your interest in contributing! Here's how to get started.

## Development Setup

```bash
git clone https://github.com/s1d9e/chainbreaker.git
cd chainbreaker
pip install -e ".[dev]"
```

## Running Tests

```bash
make test
```

## Code Style

- Python 3.10+ required
- Type hints on all public functions
- Follow ruff linting rules
- No comments unless requested

## Adding a New Analyzer

1. Create a new directory under `chainbreaker/analyzers/`
2. Implement `BaseAnalyzer` from `chainbreaker/analyzers/registry.py`
3. Add the `@register_analyzer` decorator
4. Add tests under `tests/`
5. Register it in `chainbreaker/main.py`

## Pull Requests

1. Fork the repo
2. Create a feature branch
3. Make your changes
4. Run tests and lint
5. Submit a PR

## Security

If you find a vulnerability, please report it privately via GitHub Issues.
