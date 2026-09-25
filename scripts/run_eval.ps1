# Wrapper: runs scripts/run_eval.py with the repo virtualenv (docs/12 section 2: run_eval.ps1 E1|E2|...|all).
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
& $py (Join-Path $PSScriptRoot "run_eval.py") @args
exit $LASTEXITCODE
