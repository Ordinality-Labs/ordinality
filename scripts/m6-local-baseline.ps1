param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$BaselineArgs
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
    Write-Error "Python 3 is required for the M6 local baseline"
    exit 1
}

$env:PYTHONPATH = if ($env:PYTHONPATH) { "$repoRoot$([IO.Path]::PathSeparator)$env:PYTHONPATH" } else { $repoRoot }
& $python.Source docs/m6/local_baseline.py @BaselineArgs
exit $LASTEXITCODE
