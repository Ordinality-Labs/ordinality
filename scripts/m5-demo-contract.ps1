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

$isWindowsHost = (
    [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [System.Runtime.InteropServices.OSPlatform]::Windows
    )
)

$hasOfflineRunnerArg = $false
if ($null -ne $ContractArgs) {
    foreach ($arg in $ContractArgs) {
        if ($arg -eq "--offline-runner" -or $arg.StartsWith("--offline-runner=")) {
            $hasOfflineRunnerArg = $true
            break
        }
    }
}

$setOfflineRunner = $false
if ($isWindowsHost -and -not $hasOfflineRunnerArg -and [string]::IsNullOrWhiteSpace($env:ORD_M5_OFFLINE_RUNNER)) {
    $offlineRunnerPath = Join-Path (Join-Path $repoRoot "scripts") "m7-offline.py"
    if (Test-Path -LiteralPath $offlineRunnerPath -PathType Leaf) {
        $env:ORD_M5_OFFLINE_RUNNER = '"{0}" "{1}" run' -f $python.Source, $offlineRunnerPath
        $setOfflineRunner = $true
    }
}

$previousPythonPath = $env:PYTHONPATH
$env:PYTHONPATH = if ($previousPythonPath) { "$repoRoot$([IO.Path]::PathSeparator)$previousPythonPath" } else { $repoRoot }

try {
    & $python.Source docs/m5/demo_contract.py @ContractArgs
    $exitCode = $LASTEXITCODE
} finally {
    if ($null -eq $previousPythonPath) {
        Remove-Item Env:PYTHONPATH -ErrorAction SilentlyContinue
    } else {
        $env:PYTHONPATH = $previousPythonPath
    }
    if ($setOfflineRunner) {
        Remove-Item Env:ORD_M5_OFFLINE_RUNNER -ErrorAction SilentlyContinue
    }
}
exit $exitCode
