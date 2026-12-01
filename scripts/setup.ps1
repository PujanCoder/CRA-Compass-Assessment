# CRA Compass — first-time setup on Windows 11 / PowerShell 7.
# Usage: pwsh -File scripts/setup.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$backend = Join-Path $root "backend"
$frontend = Join-Path $root "frontend"

Write-Host "== Python virtual environment =="
if (-not (Test-Path (Join-Path $backend ".venv"))) {
    python -m venv (Join-Path $backend ".venv")
}
$python = Join-Path $backend ".venv\Scripts\python.exe"
& $python -m pip install --upgrade pip
& $python -m pip install -r (Join-Path $backend "requirements.txt") -r (Join-Path $backend "requirements-dev.txt")

Write-Host "== Environment file =="
if (-not (Test-Path (Join-Path $root ".env"))) {
    Copy-Item (Join-Path $root ".env.example") (Join-Path $root ".env")
    $secret = & $python -c "import secrets;print(secrets.token_urlsafe(48))"
    (Get-Content (Join-Path $root ".env")) -replace "^SECRET_KEY=.*", "SECRET_KEY=$secret" |
        Set-Content (Join-Path $root ".env")
    Write-Host "Created .env with a generated SECRET_KEY"
}

Write-Host "== Database migrations =="
Push-Location $backend
& $python -m alembic upgrade head
Pop-Location

Write-Host "== Frontend dependencies =="
Push-Location $frontend
npm install
Pop-Location

Write-Host "Setup complete. Start the stack with: pwsh -File scripts/dev.ps1"
