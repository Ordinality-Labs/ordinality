#requires -Version 7
<#
.SYNOPSIS
  Installs Ordinality's ord without overwriting or shadowing an unrelated ord.

.DESCRIPTION
  The default builds target/release-dist/ord(.exe) and installs it as both
  <prefix>/ord(.exe) and <prefix>/ordinality(.exe). `ordinality` is the
  explicit, collision-free way to invoke Ordinality's CLI. If another ord
  already wins PATH resolution, the default mode refuses before writing
  anything; -AliasOnly installs only <prefix>/ordinality(.exe). Existing files
  are never overwritten unless -Upgrade is given and the existing file
  positively identifies itself as Ordinality's ord through `ord version --json`.

  Exit codes: 0 success, 1 install or collision failure, 2 usage error.

.PARAMETER Bin
  Install this already-built ord binary instead of building.

.PARAMETER Prefix
  Installation directory (default: $env:LOCALAPPDATA\Ordinality\bin on Windows,
  or ~/.local/bin on POSIX).

.PARAMETER AliasOnly
  Install only the explicit `ordinality` command, not `ord`.

.PARAMETER Upgrade
  Replace existing files only when they positively identify as Ordinality's ord.
  Never replaces an unrelated or unidentified file.

.PARAMETER Help
  Show usage help and exit.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Bin = "",
    [string]$Prefix = "",
    [switch]$AliasOnly,
    [switch]$Upgrade,
    [Alias('h')]
    [switch]$Help,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    @"
Usage: pwsh scripts/install-ord.ps1 [-Bin PATH] [-Prefix DIR] [-AliasOnly] [-Upgrade] [-Help]

Options:
  -Bin PATH      Install this already-built ord binary instead of building.
  -Prefix DIR    Installation directory (default: %LOCALAPPDATA%\Ordinality\bin on Windows, ~/.local/bin on POSIX).
  -AliasOnly     Install only the explicit ``ordinality`` command, not ``ord``.
  -Upgrade       Replace existing files only when they positively identify as
                 Ordinality's ord. Never replaces an unrelated or unidentified file.
  -Help, -h      Show this help.
"@
}

function Exit-InstallFailure([string]$Message) {
    [Console]::Error.WriteLine("install-ord: $Message")
    exit 1
}

function Exit-UsageError([string]$Message) {
    [Console]::Error.WriteLine("install-ord: $Message")
    [Console]::Error.WriteLine((Show-Usage))
    exit 2
}

if ($Help) {
    Write-Output (Show-Usage)
    exit 0
}

if ($ExtraArgs -and $ExtraArgs.Count -gt 0) {
    Exit-UsageError ("unknown argument: {0}" -f $ExtraArgs[0])
}

if ($PSBoundParameters.ContainsKey('Bin') -and [string]::IsNullOrWhiteSpace($Bin)) {
    Exit-UsageError '-Bin needs a path'
}

if ($PSBoundParameters.ContainsKey('Prefix') -and [string]::IsNullOrWhiteSpace($Prefix)) {
    Exit-UsageError '-Prefix needs a directory'
}

function Resolve-ExistingFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    try {
        return (Resolve-Path -LiteralPath $Path).ProviderPath
    } catch {
        return $null
    }
}

function Test-OrdJsonIsOrdinality([string]$JsonText) {
    if ([string]::IsNullOrWhiteSpace($JsonText)) {
        return $false
    }
    try {
        $parsed = $JsonText | ConvertFrom-Json -ErrorAction Stop
    } catch {
        return $false
    }
    if ($null -eq $parsed -or $null -eq $parsed.data) {
        return $false
    }
    return (
        ($parsed.schema -ceq 'ordinality.cli.v1') -and
        ($parsed.command -ceq 'version') -and
        ($parsed.ok -is [bool] -and $parsed.ok -eq $true) -and
        ($parsed.data.product -ceq 'Ordinality') -and
        ($parsed.data.binary -ceq 'ord')
    )
}

function Test-OrdBinary([string]$Candidate) {
    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        return $false
    }
    try {
        $output = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $Candidate version --json 2>$null
        }
        if ($LASTEXITCODE -ne 0) {
            return $false
        }
        $joined = ($output -join "`n").Trim()
        return (Test-OrdJsonIsOrdinality $joined)
    } catch {
        return $false
    }
}

function Test-FilesIdentical([string]$PathA, [string]$PathB) {
    try {
        if (-not (Test-Path -LiteralPath $PathA -PathType Leaf) -or -not (Test-Path -LiteralPath $PathB -PathType Leaf)) {
            return $false
        }
        $infoA = [IO.FileInfo]::new($PathA)
        $infoB = [IO.FileInfo]::new($PathB)
        if ($infoA.Length -ne $infoB.Length) {
            return $false
        }
        $hashA = (Get-FileHash -LiteralPath $PathA -Algorithm SHA256).Hash
        $hashB = (Get-FileHash -LiteralPath $PathB -Algorithm SHA256).Hash
        return ($hashA -eq $hashB)
    } catch {
        return $false
    }
}

function Test-PathEntryExists([string]$Path) {
    return ($null -ne (Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue))
}

$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

if ([string]::IsNullOrWhiteSpace($Prefix)) {
    if ($IsWindows -and -not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $Prefix = Join-Path $env:LOCALAPPDATA 'Ordinality\bin'
    } else {
        $Prefix = Join-Path $HOME '.local/bin'
    }
}

$sourceBin = $Bin
if ([string]::IsNullOrWhiteSpace($sourceBin)) {
    $hadBuildJobs = Test-Path Env:CARGO_BUILD_JOBS
    $originalBuildJobs = $env:CARGO_BUILD_JOBS
    Push-Location $repoRoot
    try {
        if (-not $hadBuildJobs -or [string]::IsNullOrWhiteSpace($env:CARGO_BUILD_JOBS)) {
            $env:CARGO_BUILD_JOBS = '3'
        }
        $targetDir = Join-Path $repoRoot 'target'
        & cargo build --profile release-dist --locked -p pqvcs-cli --target-dir $targetDir
        if ($LASTEXITCODE -ne 0) {
            Exit-InstallFailure "cargo build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
        if ($hadBuildJobs) {
            $env:CARGO_BUILD_JOBS = $originalBuildJobs
        } else {
            Remove-Item Env:CARGO_BUILD_JOBS -ErrorAction SilentlyContinue
        }
    }

    $releaseDir = Join-Path (Join-Path $repoRoot 'target') 'release-dist'
    $candidateExe = Join-Path $releaseDir 'ord.exe'
    $candidatePlain = Join-Path $releaseDir 'ord'
    if (Test-Path -LiteralPath $candidateExe -PathType Leaf) {
        $sourceBin = $candidateExe
    } elseif (Test-Path -LiteralPath $candidatePlain -PathType Leaf) {
        $sourceBin = $candidatePlain
    } else {
        Exit-InstallFailure "built ord binary not found under $releaseDir"
    }
}

$resolvedSource = Resolve-ExistingFile $sourceBin
if (-not $resolvedSource) {
    Exit-InstallFailure "ord binary does not exist or is not a file: $sourceBin"
}
$sourceBin = $resolvedSource

if (-not (Test-OrdBinary $sourceBin)) {
    Exit-InstallFailure "the selected binary does not identify as Ordinality's ord: $sourceBin"
}

$exeExt = if ([IO.Path]::GetExtension($sourceBin).Equals('.exe', [StringComparison]::OrdinalIgnoreCase)) { '.exe' } else { '' }
$ordTargetName = "ord$exeExt"
$aliasTargetName = "ordinality$exeExt"

try {
    if (-not (Test-PathEntryExists $Prefix)) {
        New-Item -ItemType Directory -Path $Prefix -Force | Out-Null
    }
} catch {
    Exit-InstallFailure "could not create installation directory: $Prefix"
}

$prefixItem = Get-Item -LiteralPath $Prefix -Force -ErrorAction SilentlyContinue
if ($null -eq $prefixItem -or -not $prefixItem.PSIsContainer -or ($prefixItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    Exit-InstallFailure "installation directory is not a real directory: $Prefix"
}
$resolvedPrefix = (Resolve-Path -LiteralPath $Prefix).ProviderPath
$ordTarget = Join-Path $resolvedPrefix $ordTargetName
$aliasTarget = Join-Path $resolvedPrefix $aliasTargetName

$pathOrdCmd = Get-Command ord -CommandType Application, ExternalScript -ErrorAction SilentlyContinue | Select-Object -First 1
$pathCollision = ""
if ($null -ne $pathOrdCmd -and -not [string]::IsNullOrWhiteSpace($pathOrdCmd.Source)) {
    $pathOrd = $pathOrdCmd.Source
    if (-not (Test-OrdBinary $pathOrd)) {
        $pathCollision = $pathOrd
    }
}

if (-not [string]::IsNullOrWhiteSpace($pathCollision) -and -not $AliasOnly) {
    [Console]::Error.WriteLine("install-ord: detected an unrelated ord on PATH at $pathCollision")
    [Console]::Error.WriteLine("install-ord: refusing to install over or shadow it; rerun with -AliasOnly and invoke Ordinality as 'ordinality'")
    exit 1
}
if (-not [string]::IsNullOrWhiteSpace($pathCollision)) {
    [Console]::Error.WriteLine("install-ord: detected an unrelated ord on PATH at $pathCollision; not installing an ord name")
}

function Test-InstallTarget([string]$Target) {
    if (-not (Test-PathEntryExists $Target)) {
        return
    }
    if (Test-FilesIdentical $sourceBin $Target) {
        return
    }
    if (Test-OrdBinary $Target) {
        if ($Upgrade) {
            return
        }
        Exit-InstallFailure "$Target is already an Ordinality ord; pass -Upgrade to replace it"
    }
    Exit-InstallFailure "refusing to overwrite unrelated or unidentified file: $Target"
}

function Install-TargetBinary([string]$Target) {
    $name = [IO.Path]::GetFileName($Target)
    $tmp = Join-Path $resolvedPrefix (".{0}.new.{1}.{2}" -f $name, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    $replace = $false

    if (Test-PathEntryExists $Target) {
        if (Test-FilesIdentical $sourceBin $Target) {
            Write-Output "install-ord: already installed: $Target"
            return
        }
        $replace = $true
    }

    try {
        [IO.File]::Copy($sourceBin, $tmp, $false)
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Exit-InstallFailure "could not create temporary install file: $tmp"
    }

    if (-not $IsWindows) {
        $chmodOk = $false
        try {
            & {
                $PSNativeCommandUseErrorActionPreference = $false
                & chmod 755 $tmp 2>$null
            }
            $chmodOk = ($LASTEXITCODE -eq 0)
        } catch {
            $chmodOk = $false
        }
        if (-not $chmodOk) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            Exit-InstallFailure "could not mark temporary install file executable: $tmp"
        }
    }

    if ($replace) {
        try {
            Move-Item -LiteralPath $tmp -Destination $Target -Force
            Write-Output "install-ord: upgraded Ordinality ord: $Target"
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            Exit-InstallFailure "could not replace $Target"
        }
    } else {
        try {
            if (Test-PathEntryExists $Target) {
                throw "target already exists"
            }
            [IO.File]::Copy($tmp, $Target, $false)
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            Write-Output "install-ord: installed: $Target"
        } catch {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
            Exit-InstallFailure "refusing to overwrite existing file: $Target"
        }
    }
}

# Preflight every target before writing either one, so a collision does not
# leave a half-completed install.
if (-not $AliasOnly) {
    Test-InstallTarget $ordTarget
}
Test-InstallTarget $aliasTarget

if (-not $AliasOnly) {
    Install-TargetBinary $ordTarget
}
Install-TargetBinary $aliasTarget

Write-Output "install-ord: explicit Ordinality invocation: $aliasTarget"
