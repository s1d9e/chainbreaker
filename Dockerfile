FROM python:3.11-slim AS base

LABEL maintainer="s1d9e"
LABEL description="ChainBreaker - Supply Chain Attack Detection Tool"

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY . .
RUN pip install --no-cache-dir -e .

# Create cache directory
RUN mkdir -p ~/.chainbreaker

# Non-root user
RUN useradd -m -s /bin/bash chainbreaker
USER chainbreaker

ENTRYPOINT ["chainbreaker"]
CMD ["--help"]
