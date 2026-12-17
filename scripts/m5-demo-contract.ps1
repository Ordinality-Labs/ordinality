param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ContractArgs
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$python = Get-Command python3 -ErrorAction SilentlyContinue
if ($null -eq $python) {
    $python = Get-Command python -ErrorAction SilentlyContinue
}
if ($null -eq $python) {
    Write-Error "Python 3 is required for the M5 demo contract"
    exit 1
}

& $python.Source docs/m5/demo_contract.py @ContractArgs
exit $LASTEXITCODE
