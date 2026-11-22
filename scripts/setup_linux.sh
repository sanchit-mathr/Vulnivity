#!/usr/bin/env bash
# Vulnivity Linux setup script
# Run from the project root: bash scripts/setup_linux.sh
set -e

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJECT_ROOT"

echo ""
echo "Vulnivity Linux Setup"
echo "====================="
echo ""

# Check Python
if ! command -v python3 &>/dev/null; then
    echo "ERROR: Python 3.12+ is required."
    exit 1
fi
echo "Python: $(python3 --version)"

# Check Node
if ! command -v node &>/dev/null; then
    echo "ERROR: Node.js 18+ is required."
    exit 1
fi
echo "Node: $(node --version)"

# Create venv
if [ ! -d ".venv" ]; then
    python3 -m venv .venv
fi

# Install backend deps
.venv/bin/pip install -r requirements.txt --quiet

# Install frontend deps
cd frontend
npm install --legacy-peer-deps --quiet
cd ..

# Initialize database
.venv/bin/python scripts/initialize_database.py

# Copy .env if not exists
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo "Created .env from .env.example"
fi

echo ""
echo "Setup complete!"
echo ""
echo "To start Vulnivity:"
echo "  Backend:  .venv/bin/python scripts/run_local.py --reload"
echo "  Frontend: cd frontend && npm run dev"
echo ""
echo "Open http://127.0.0.1:5173 in your browser."
