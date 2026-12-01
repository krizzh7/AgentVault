#!/usr/bin/env bash
# AgentVault development setup script

set -euo pipefail

echo "🛠️  Setting up AgentVault development environment..."

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies (including dev extras)
pip install --upgrade pip
pip install -e .[dev]

# Run tests to verify installation
pytest tests/ -v

echo "✅ Development environment ready!"