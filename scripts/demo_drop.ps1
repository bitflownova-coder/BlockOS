# Wrapper: runs scripts/demo_drop.py with the repo virtualenv (docs/11 DEMO-2...5).
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
& $py (Join-Path $PSScriptRoot "demo_drop.py") @args
exit $LASTEXITCODE
