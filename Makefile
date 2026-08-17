.PHONY: help install dev test lint format typecheck clean build docker

help:
	@echo ""
	@echo "  ChainBreaker - Supply Chain Attack Detection Tool"
	@echo "  ================================================"
	@echo ""
	@echo "  make install     Install the package"
	@echo "  make dev         Install in development mode"
	@echo "  make test        Run tests"
	@echo "  make lint        Run linter (ruff)"
	@echo "  make format      Format code (ruff)"
	@echo "  make typecheck   Run type checker (mypy)"
	@echo "  make clean       Remove build artifacts"
	@echo "  make build       Build distribution packages"
	@echo "  make docker      Build Docker image"
	@echo ""

install:
	pip install -e .

dev:
	pip install -e ".[dev,full]"

test:
	python -m pytest tests/ -v --tb=short

test-cov:
	python -m pytest tests/ -v --tb=short --cov=chainbreaker --cov-report=term-missing

lint:
	ruff check chainbreaker/ tests/

format:
	ruff format chainbreaker/ tests/

typecheck:
	mypy chainbreaker/ --ignore-missing-imports

clean:
	rm -rf build/ dist/ *.egg-info .pytest_cache .ruff_cache .mypy_cache
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true

build: clean
	python -m build

docker:
	docker build -t chainbreaker:latest .
