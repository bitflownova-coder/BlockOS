# chain_ctl (docs/17 FAIL-03): state-preserving chain pause through scripts/rpc_proxy.py (127.0.0.1:8546 -> 8545).
#   chain_ctl.ps1 start    start the proxy in the background (components under test use http://127.0.0.1:8546)
#   chain_ctl.ps1 pause    refuse connections on 8546 (the Hardhat node and its state are untouched)
#   chain_ctl.ps1 resume   accept connections again
#   chain_ctl.ps1 status
param([Parameter(Mandatory = $true)][ValidateSet("start", "pause", "resume", "status")][string]$Command)
$py = Join-Path $PSScriptRoot "..\.venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }
$proxy = Join-Path $PSScriptRoot "rpc_proxy.py"
if ($Command -eq "start") {
    Start-Process -FilePath $py -ArgumentList @($proxy, "serve") -WindowStyle Hidden
    Start-Sleep -Milliseconds 500
    & $py $proxy status
    exit $LASTEXITCODE
}
& $py $proxy $Command
exit $LASTEXITCODE
