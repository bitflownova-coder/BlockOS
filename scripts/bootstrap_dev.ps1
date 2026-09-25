# Wrapper: runs scripts/bootstrap_dev.py with the repo virtualenv (docs/14 section 9).
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
& $py (Join-Path $PSScriptRoot "bootstrap_dev.py") @args
exit $LASTEXITCODE
