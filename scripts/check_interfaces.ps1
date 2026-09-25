# Wrapper: runs scripts/check_interfaces.py with the repo virtualenv (docs/14 section 9).
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
& $py (Join-Path $PSScriptRoot "check_interfaces.py") @args
exit $LASTEXITCODE
