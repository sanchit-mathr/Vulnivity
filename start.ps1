[CmdletBinding()]
param([switch]$Check, [switch]$NoBrowser)

$ErrorActionPreference = 'Stop'
$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'STARTUP-PYTHON - Missing .venv. Follow docs\INSTALLATION.md first.'
}
$options = @()
if ($Check) { $options += '--check' }
if ($NoBrowser) { $options += '--no-browser' }
Push-Location -LiteralPath $PSScriptRoot
try {
    & $python -B -u scripts/start_local.py @options
    if ($LASTEXITCODE -ne 0) { throw "Vulnivity launcher exited with code $LASTEXITCODE. See the diagnostic above." }
} finally {
    Pop-Location
}
