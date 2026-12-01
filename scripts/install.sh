#!/usr/bin/env bash
# AgentVault installation script

set -euo pipefail

echo "🔧 Installing AgentVault..."

# Create virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install --upgrade pip
pip install -e .

# Run initial setup
agentvault init

echo "✅ Installation complete!"
echo "To activate: source venv/bin/activate"
echo "Then run: agentvault status"