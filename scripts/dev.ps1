# CRA Compass — run the API (port 8000) and the web app (port 3000).
# Usage: pwsh -File scripts/dev.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root "backend\.venv\Scripts\python.exe"

if (-not (Test-Path $python)) { throw "Run scripts/setup.ps1 first" }

Start-Process -FilePath $python -WorkingDirectory (Join-Path $root "backend") `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000", "--reload"

Start-Sleep -Seconds 3
Start-Process -FilePath "npm" -WorkingDirectory (Join-Path $root "frontend") -ArgumentList "run", "dev"

Write-Host "API      http://127.0.0.1:8000/api/docs"
Write-Host "Web app  http://localhost:3000"
