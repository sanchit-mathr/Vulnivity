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
    Write-Error "Node.js 20+ is required. Download from https://nodejs.org"
    exit 1
}
$nodeVersion = node --version
Write-Host "  Found: $nodeVersion" -ForegroundColor Green

# Create or repair Python venv
Write-Host ""
Write-Host "Preparing Python virtual environment..." -ForegroundColor Yellow
Set-Location $ProjectRoot
$venvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$needNewVenv = -not (Test-Path $venvPython)
if (-not $needNewVenv) {
    # Recreate .venv if it was relocated/renamed and its home/pip paths broke
    try {
        & $venvPython -m pip --version | Out-Null
        if ($LASTEXITCODE -ne 0) { $needNewVenv = $true }
    } catch {
        $needNewVenv = $true
    }
}
if ($needNewVenv) {
    if (Test-Path ".venv") {
        Write-Host "  Rebuilding relocated or incomplete .venv..." -ForegroundColor Yellow
        python -m venv .venv --clear
    } else {
        python -m venv .venv
    }
}

# Install backend deps using `python -m pip` (avoids stale pip.exe launcher paths)
Write-Host "Installing backend dependencies..." -ForegroundColor Yellow
& $venvPython -m pip install -r requirements.txt --quiet

# Install frontend deps
Write-Host "Installing frontend dependencies..." -ForegroundColor Yellow
Set-Location (Join-Path $ProjectRoot "frontend")
npm install --legacy-peer-deps --quiet
Set-Location $ProjectRoot

# Initialize database
Write-Host "Initializing database..." -ForegroundColor Yellow
& $venvPython scripts\initialize_database.py

# Copy .env if not exists
if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example" -ForegroundColor Green
}

Write-Host ""
Write-Host "Setup complete!" -ForegroundColor Green
Write-Host ""
Write-Host "To start Vulnivity (recommended, single terminal):" -ForegroundColor Cyan
Write-Host "  .\start.ps1 -Check   # optional isolated startup check"
Write-Host "  .\start.ps1          # launches backend + frontend together"
Write-Host ""
Write-Host "Or start manually in two terminals (reload mode):" -ForegroundColor Gray
Write-Host "  Terminal 1: .\.venv\Scripts\python.exe scripts\run_local.py --reload"
Write-Host "  Terminal 2: cd frontend; npm run dev"
Write-Host ""
Write-Host "Open http://127.0.0.1:5173 in your browser."
Write-Host ""
