# Vulnivity Windows setup script
# Run from the project root: .\scripts\setup_windows.ps1

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path $PSScriptRoot -Parent

Write-Host ""
Write-Host "Vulnivity Windows Setup" -ForegroundColor Cyan
Write-Host "========================" -ForegroundColor Cyan
Write-Host ""

# Check Python
Write-Host "Checking Python..." -ForegroundColor Yellow
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Error "Python 3.12+ is required. Download from https://python.org"
    exit 1
}
$pyVersion = python --version
Write-Host "  Found: $pyVersion" -ForegroundColor Green

# Check Node
Write-Host "Checking Node.js..." -ForegroundColor Yellow
$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
    Write-Error "Node.js 18+ is required. Download from https://nodejs.org"
    exit 1
}
$nodeVersion = node --version
Write-Host "  Found: $nodeVersion" -ForegroundColor Green

# Create Python venv
Write-Host ""
Write-Host "Creating Python virtual environment..." -ForegroundColor Yellow
Set-Location $ProjectRoot
if (-not (Test-Path ".venv")) {
    python -m venv .venv
}

# Install backend deps
Write-Host "Installing backend dependencies..." -ForegroundColor Yellow
& ".venv\Scripts\pip.exe" install -r requirements.txt --quiet

# Install frontend deps
Write-Host "Installing frontend dependencies..." -ForegroundColor Yellow
Set-Location (Join-Path $ProjectRoot "frontend")
npm install --legacy-peer-deps --quiet
Set-Location $ProjectRoot

# Initialize database
Write-Host "Initializing database..." -ForegroundColor Yellow
& ".venv\Scripts\python.exe" scripts\initialize_database.py

# Copy .env if not exists
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example" -ForegroundColor Green
}

Write-Host ""
Write-Host "Setup complete!" -ForegroundColor Green
Write-Host ""
Write-Host "To start Vulnivity:" -ForegroundColor Cyan
Write-Host "  Backend:  .venv\Scripts\python.exe scripts\run_local.py --reload"
Write-Host "  Frontend: cd frontend && npm run dev"
Write-Host ""
Write-Host "Open http://127.0.0.1:5173 in your browser."
Write-Host ""
