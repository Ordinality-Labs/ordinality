#requires -Version 7
<#
.SYNOPSIS
  Installs Ordinality's ord without overwriting or shadowing an unrelated ord.

.DESCRIPTION
  By default, downloads the matching prebuilt GitHub Release archive, verifies
  its SHA-256 digest against SHA256SUMS and its GitHub build provenance
  attestation via `gh attestation verify`, checks `ord version --json`, and
  installs it as both <prefix>/ord(.exe) and <prefix>/ordinality(.exe). Pass
  -FromSource to build target/release-dist/ord(.exe) locally, or -Bin PATH to
  install an existing local binary. `ordinality` is the explicit,
  collision-free way to invoke Ordinality's CLI. If another ord already wins
  PATH resolution, the default mode refuses before writing anything;
  -AliasOnly installs only <prefix>/ordinality(.exe). Existing files are never
  overwritten unless -Upgrade is given and the existing file positively
  identifies itself as Ordinality's ord through `ord version --json`.

  Exit codes: 0 success, 1 install or collision failure, 2 usage error.

.PARAMETER Bin
  Install this already-built ord binary instead of downloading.

.PARAMETER FromSource
  Compile pqvcs-cli from the local repository instead of downloading a prebuilt
  GitHub Release archive.

.PARAMETER Version
  Release tag to download (default: latest).

.PARAMETER Prefix
  Installation directory (default: $env:LOCALAPPDATA\Ordinality\bin on Windows,
  or ~/.local/bin on POSIX).

.PARAMETER AliasOnly
  Install only the explicit `ordinality` command, not `ord`.

.PARAMETER Upgrade
  Replace existing files only when they positively identify as Ordinality's ord,
  pqvcs-sign, or ord-tui. Never replaces an unrelated or unidentified file.

.PARAMETER WithSign
  Also install `pqvcs-sign` alongside `ord`/`ordinality`.

.PARAMETER SignBin
  Install this already-built pqvcs-sign binary instead of building (implies -WithSign).

.PARAMETER WithTui
  Also install `ord-tui` alongside `ord`/`ordinality`.

.PARAMETER TuiBin
  Install this already-built ord-tui binary instead of building (implies -WithTui).

.PARAMETER NoAssets
  Install binaries only; skip bundled shell completions and man pages.

.PARAMETER SkipAttestation
  Bypass `gh attestation verify` build provenance checks for prebuilt downloads
  (SHA-256 verification still applies).

.PARAMETER Help
  Show usage help and exit.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Bin = "",
    [switch]$FromSource,
    [string]$Version = "latest",
    [string]$Prefix = "",
    [switch]$AliasOnly,
    [switch]$Upgrade,
    [switch]$WithSign,
    [string]$SignBin = "",
    [switch]$WithTui,
    [string]$TuiBin = "",
    [switch]$NoAssets,
    [switch]$SkipAttestation,
    [Alias('h')]
    [switch]$Help,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

function Show-Usage {
    @"
Usage: pwsh scripts/install-ord.ps1 [-Bin PATH | -FromSource] [-Version TAG] [-Prefix DIR] [-AliasOnly] [-Upgrade] [-WithSign] [-SignBin PATH] [-WithTui] [-TuiBin PATH] [-NoAssets] [-SkipAttestation] [-Help]

Options:
  -Bin PATH         Install this already-built ord binary instead of downloading.
  -FromSource       Compile pqvcs-cli (plus pqvcs-sign with -WithSign and ord-tui
                    with -WithTui) from the local repository instead of
                    downloading a prebuilt GitHub Release archive.
  -Version TAG      Release tag to download (default: latest).
  -Prefix DIR       Installation directory (default: %LOCALAPPDATA%\Ordinality\bin on Windows, ~/.local/bin on POSIX).
  -AliasOnly        Install only the explicit ``ordinality`` command, not ``ord``.
  -Upgrade          Replace existing files only when they positively identify as
                    Ordinality's ord, pqvcs-sign, or ord-tui. Never replaces an
                    unrelated or unidentified file.
  -WithSign         Also install ``pqvcs-sign`` alongside ``ord``/``ordinality``.
  -SignBin PATH     Install this already-built pqvcs-sign binary (implies -WithSign).
  -WithTui          Also install ``ord-tui`` alongside ``ord``/``ordinality``.
  -TuiBin PATH      Install this already-built ord-tui binary (implies -WithTui).
  -NoAssets         Install binaries only; skip bundled shell completions and man pages.
  -SkipAttestation  Bypass ``gh attestation verify`` build provenance checks for
                    prebuilt downloads (SHA-256 verification still applies).
  -Help, -h         Show this help.
"@
}

$downloadStage = $null

function Remove-DownloadStage {
    if (-not [string]::IsNullOrWhiteSpace($script:downloadStage)) {
        Remove-Item -LiteralPath $script:downloadStage -Recurse -Force -ErrorAction SilentlyContinue
        $script:downloadStage = $null
    }
}

function Exit-InstallFailure([string]$Message) {
    Remove-DownloadStage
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

if ($PSBoundParameters.ContainsKey('SignBin') -and [string]::IsNullOrWhiteSpace($SignBin)) {
    Exit-UsageError '-SignBin needs a path'
}

if ($PSBoundParameters.ContainsKey('TuiBin') -and [string]::IsNullOrWhiteSpace($TuiBin)) {
    Exit-UsageError '-TuiBin needs a path'
}

if ($FromSource -and -not [string]::IsNullOrWhiteSpace($Bin)) {
    Exit-UsageError '-Bin and -FromSource cannot be used together'
}

if ($PSBoundParameters.ContainsKey('Version') -and [string]::IsNullOrWhiteSpace($Version)) {
    Exit-UsageError '-Version needs a release tag'
}

$prefixExplicit = $PSBoundParameters.ContainsKey('Prefix')
if ($prefixExplicit -and [string]::IsNullOrWhiteSpace($Prefix)) {
    Exit-UsageError '-Prefix needs a directory'
}

$installSign = [bool]$WithSign -or (-not [string]::IsNullOrWhiteSpace($SignBin))
$installTui = [bool]$WithTui -or (-not [string]::IsNullOrWhiteSpace($TuiBin))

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

function Test-SignJsonIsOrdinality([string]$JsonText) {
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
        ($parsed.schema -ceq 'ordinality.sign.v1') -and
        ($parsed.command -ceq 'version') -and
        ($parsed.ok -is [bool] -and $parsed.ok -eq $true) -and
        ($parsed.data.product -ceq 'pqvcs-sign')
    )
}

function Test-SignBinary([string]$Candidate) {
    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        return $false
    }
    try {
        $output = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $Candidate --version --json 2>$null
        }
        if ($LASTEXITCODE -ne 0) {
            return $false
        }
        $joined = ($output -join "`n").Trim()
        return (Test-SignJsonIsOrdinality $joined)
    } catch {
        return $false
    }
}

function Test-TuiJsonIsOrdinality([string]$JsonText) {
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
        ($parsed.schema -ceq 'ordinality.tui.v1') -and
        ($parsed.command -ceq 'version') -and
        ($parsed.ok -is [bool] -and $parsed.ok -eq $true) -and
        ($parsed.data.product -ceq 'ord-tui')
    )
}

function Test-TuiBinary([string]$Candidate) {
    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $Candidate -PathType Leaf)) {
        return $false
    }
    try {
        $output = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $Candidate --version --json 2>$null
        }
        if ($LASTEXITCODE -ne 0) {
            return $false
        }
        $joined = ($output -join "`n").Trim()
        return (Test-TuiJsonIsOrdinality $joined)
    } catch {
        return $false
    }
}

function Test-BinaryMatchesKind([string]$Kind, [string]$Candidate) {
    switch ($Kind) {
        'ord' { return (Test-OrdBinary $Candidate) }
        'pqvcs-sign' { return (Test-SignBinary $Candidate) }
        'ord-tui' { return (Test-TuiBinary $Candidate) }
        default { return $false }
    }
}

function Test-DirOnPath([string]$WantDir) {
    $pathValue = $env:PATH
    if ([string]::IsNullOrWhiteSpace($pathValue)) {
        return $false
    }
    $comparison = if ($IsWindows) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    $normalizedWant = $WantDir.TrimEnd('\', '/')
    if ([string]::IsNullOrEmpty($normalizedWant)) {
        $normalizedWant = $WantDir
    }
    foreach ($entry in ($pathValue -split [IO.Path]::PathSeparator)) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        $candidate = $entry
        if (Test-Path -LiteralPath $entry -PathType Container) {
            try {
                $candidate = (Resolve-Path -LiteralPath $entry).ProviderPath
            } catch {
                $candidate = $entry
            }
        }
        $normalizedCandidate = $candidate.TrimEnd('\', '/')
        if ([string]::IsNullOrEmpty($normalizedCandidate)) {
            $normalizedCandidate = $candidate
        }
        if ($normalizedCandidate.Equals($normalizedWant, $comparison)) {
            return $true
        }
    }
    return $false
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

$releaseDownloadContext = $null

function Get-ReleaseTargetInfo {
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    if ($IsWindows) {
        if ($arch -eq 'X64') {
            return @{ Target = 'x86_64-pc-windows-msvc'; Ext = 'zip'; Exe = '.exe' }
        }
        if ($arch -eq 'Arm64') {
            return @{ Target = 'aarch64-pc-windows-msvc'; Ext = 'zip'; Exe = '.exe' }
        }
        Exit-InstallFailure "no prebuilt release for Windows/$arch; rerun with -FromSource or -Bin PATH"
    } elseif ($IsMacOS) {
        if ($arch -eq 'Arm64') {
            return @{ Target = 'aarch64-apple-darwin'; Ext = 'tar.gz'; Exe = '' }
        }
        if ($arch -eq 'X64') {
            return @{ Target = 'x86_64-apple-darwin'; Ext = 'tar.gz'; Exe = '' }
        }
        Exit-InstallFailure "no prebuilt release for macOS/$arch; rerun with -FromSource or -Bin PATH"
    } elseif ($IsLinux) {
        if ($arch -eq 'X64') {
            return @{ Target = 'x86_64-unknown-linux-gnu'; Ext = 'tar.gz'; Exe = '' }
        }
        if ($arch -eq 'Arm64') {
            return @{ Target = 'aarch64-unknown-linux-gnu'; Ext = 'tar.gz'; Exe = '' }
        }
        Exit-InstallFailure "no prebuilt release for Linux/$arch; rerun with -FromSource or -Bin PATH"
    }
    Exit-InstallFailure "unsupported platform; rerun with -FromSource or -Bin PATH"
}

function Resolve-LatestReleaseTag([string]$Repo) {
    try {
        $resp = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ 'User-Agent' = 'ordinality-install-ord' } -ErrorAction Stop
        if ($resp -and -not [string]::IsNullOrWhiteSpace($resp.tag_name)) {
            return $resp.tag_name
        }
    } catch {
        Exit-InstallFailure "could not resolve latest GitHub Release for ${Repo}: $($_.Exception.Message); rerun with -FromSource or -Bin PATH"
    }
    Exit-InstallFailure "no published GitHub Release found for ${Repo}; rerun with -FromSource or -Bin PATH"
}

function Initialize-ReleaseDownloadContext([string]$RequestedVersion) {
    if ($null -ne $script:releaseDownloadContext) {
        return $script:releaseDownloadContext
    }

    $info = Get-ReleaseTargetInfo
    $repo = if (-not [string]::IsNullOrWhiteSpace($env:ORD_RELEASE_REPO)) { $env:ORD_RELEASE_REPO } else { 'Ordinality-Labs/ordinality' }

    if (-not [string]::IsNullOrWhiteSpace($env:ORD_RELEASE_BASE_URL)) {
        if ([string]::IsNullOrWhiteSpace($RequestedVersion) -or $RequestedVersion -eq 'latest') {
            Exit-InstallFailure 'ORD_RELEASE_BASE_URL requires an explicit -Version TAG'
        }
        $tag = $RequestedVersion
        $baseUrl = $env:ORD_RELEASE_BASE_URL.TrimEnd('/')
    } else {
        $tag = if ([string]::IsNullOrWhiteSpace($RequestedVersion) -or $RequestedVersion -eq 'latest') {
            Resolve-LatestReleaseTag $repo
        } else {
            $RequestedVersion
        }
        $baseUrl = "https://github.com/$repo/releases/download/$tag"
    }

    $stagePath = Join-Path ([IO.Path]::GetTempPath()) ("install-ord-{0}" -f ([Guid]::NewGuid().ToString('N')))
    New-Item -ItemType Directory -Path $stagePath -Force | Out-Null
    $script:downloadStage = $stagePath

    $sumsPath = Join-Path $stagePath 'SHA256SUMS'
    try {
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -ErrorAction Stop
    } catch {
        Exit-InstallFailure "failed to download SHA256SUMS from $baseUrl/SHA256SUMS"
    }

    $script:releaseDownloadContext = @{
        Info      = $info
        Repo      = $repo
        Tag       = $tag
        BaseUrl   = $baseUrl
        StagePath = $stagePath
        SumsPath  = $sumsPath
    }
    return $script:releaseDownloadContext
}

function Test-ArchiveAttestation([string]$ArchivePath, [string]$ArchiveName, [string]$Repo) {
    if ($SkipAttestation) {
        return
    }
    $ghCmd = Get-Command gh -CommandType Application, ExternalScript -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $ghCmd -or [string]::IsNullOrWhiteSpace($ghCmd.Source)) {
        Exit-InstallFailure 'gh CLI is required for build provenance attestation verification; install gh (https://cli.github.com/), rerun with -FromSource, or pass -SkipAttestation to bypass provenance checks'
    }

    $savedEnv = @{}
    foreach ($varName in @('PQVCS_SIGNING_KEY', 'INPUT_KEY', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN')) {
        if (Test-Path "Env:$varName") {
            $savedEnv[$varName] = [Environment]::GetEnvironmentVariable($varName)
            Remove-Item -Path "Env:$varName" -ErrorAction SilentlyContinue
        }
    }

    $ghExit = 1
    try {
        $ghOutput = & {
            $ErrorActionPreference = 'Continue'
            $PSNativeCommandUseErrorActionPreference = $false
            & $ghCmd.Source attestation verify $ArchivePath --repo $Repo 2>&1
        }
        $ghExit = $LASTEXITCODE
        foreach ($line in $ghOutput) {
            if ($null -ne $line) {
                [Console]::Error.WriteLine($line.ToString())
            }
        }
    } finally {
        foreach ($varName in $savedEnv.Keys) {
            [Environment]::SetEnvironmentVariable($varName, $savedEnv[$varName])
        }
    }

    if ($ghExit -ne 0) {
        Exit-InstallFailure "GitHub build provenance attestation verification failed for $ArchiveName"
    }
}

function Get-PrebuiltReleaseBinary([string]$Tool, [string]$RequestedVersion) {
    $ctx = Initialize-ReleaseDownloadContext $RequestedVersion
    $info = $ctx.Info
    $repo = $ctx.Repo
    $tag = $ctx.Tag
    $baseUrl = $ctx.BaseUrl
    $stagePath = $ctx.StagePath
    $sumsPath = $ctx.SumsPath

    $archiveName = "$Tool-$tag-$($info.Target).$($info.Ext)"
    $archivePath = Join-Path $stagePath $archiveName

    try {
        Invoke-WebRequest -Uri "$baseUrl/$archiveName" -OutFile $archivePath -ErrorAction Stop
    } catch {
        Exit-InstallFailure "failed to download $archiveName from $baseUrl/$archiveName"
    }

    $expectedSha = $null
    foreach ($line in Get-Content -LiteralPath $sumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -ceq $archiveName) {
                $expectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($expectedSha)) {
        Exit-InstallFailure "SHA256SUMS does not contain a valid SHA-256 digest for $archiveName"
    }

    $actualSha = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualSha -cne $expectedSha) {
        Exit-InstallFailure "SHA-256 checksum mismatch for ${archiveName}: expected $expectedSha, got $actualSha"
    }

    Test-ArchiveAttestation $archivePath $archiveName $repo

    $extractDir = Join-Path $stagePath ("extract-$Tool")
    New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
    if ($info.Ext -eq 'zip') {
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force
    } else {
        & tar -xzf $archivePath -C $extractDir
        if ($LASTEXITCODE -ne 0) {
            Exit-InstallFailure "failed to extract $archiveName (tar exit code $LASTEXITCODE)"
        }
    }

    $binPath = Join-Path $extractDir ("$Tool$($info.Exe)")
    if (-not (Test-Path -LiteralPath $binPath -PathType Leaf)) {
        Exit-InstallFailure "archive $archiveName did not contain $Tool$($info.Exe)"
    }
    if (-not $IsWindows) {
        & chmod 755 $binPath
    }
    return $binPath
}

function Invoke-CargoBuild([string[]]$Packages, [string[]]$Features = @()) {
    $hadBuildJobs = Test-Path Env:CARGO_BUILD_JOBS
    $originalBuildJobs = $env:CARGO_BUILD_JOBS
    Push-Location $repoRoot
    try {
        if (-not $hadBuildJobs -or [string]::IsNullOrWhiteSpace($env:CARGO_BUILD_JOBS)) {
            $env:CARGO_BUILD_JOBS = '3'
        }
        $targetDir = Join-Path $repoRoot 'target'
        $cargoArgs = @('build', '--profile', 'release-dist', '--locked')
        foreach ($pkg in $Packages) {
            $cargoArgs += @('-p', $pkg)
        }
        if ($Features.Count -gt 0) {
            $cargoArgs += @('--features', ($Features -join ','))
        }
        $cargoArgs += @('--target-dir', $targetDir)
        & cargo @cargoArgs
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
}

function Invoke-TuiCargoBuild {
    $hadBuildJobs = Test-Path Env:CARGO_BUILD_JOBS
    $originalBuildJobs = $env:CARGO_BUILD_JOBS
    Push-Location $repoRoot
    try {
        if (-not $hadBuildJobs -or [string]::IsNullOrWhiteSpace($env:CARGO_BUILD_JOBS)) {
            $env:CARGO_BUILD_JOBS = '3'
        }
        $manifestPath = Join-Path (Join-Path (Join-Path $repoRoot 'sidecars') 'ord-tui') 'Cargo.toml'
        & cargo build --release --locked --manifest-path $manifestPath
        if ($LASTEXITCODE -ne 0) {
            Exit-InstallFailure "cargo build (ord-tui) failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
        if ($hadBuildJobs) {
            $env:CARGO_BUILD_JOBS = $originalBuildJobs
        } else {
            Remove-Item Env:CARGO_BUILD_JOBS -ErrorAction SilentlyContinue
        }
    }
}

$sourceBin = $Bin
$sourceSignBin = $SignBin
$sourceTuiBin = $TuiBin
if ($FromSource) {
    $buildPkgs = @('pqvcs-cli')
    $buildFeatures = @()
    if ($installSign -and [string]::IsNullOrWhiteSpace($sourceSignBin)) {
        $buildPkgs += 'pqvcs-sign'
        $buildFeatures += @('pqvcs-sign/https-transport', 'pqvcs-sign/pkcs11')
    }
    Invoke-CargoBuild -Packages $buildPkgs -Features $buildFeatures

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

    if ($installSign -and [string]::IsNullOrWhiteSpace($sourceSignBin)) {
        $signExe = Join-Path $releaseDir 'pqvcs-sign.exe'
        $signPlain = Join-Path $releaseDir 'pqvcs-sign'
        if (Test-Path -LiteralPath $signExe -PathType Leaf) {
            $sourceSignBin = $signExe
        } elseif (Test-Path -LiteralPath $signPlain -PathType Leaf) {
            $sourceSignBin = $signPlain
        } else {
            Exit-InstallFailure "built pqvcs-sign binary not found under $releaseDir"
        }
    }

    if ($installTui -and [string]::IsNullOrWhiteSpace($sourceTuiBin)) {
        Invoke-TuiCargoBuild
        $tuiReleaseDir = Join-Path (Join-Path (Join-Path (Join-Path $repoRoot 'sidecars') 'ord-tui') 'target') 'release'
        $tuiExe = Join-Path $tuiReleaseDir 'ord-tui.exe'
        $tuiPlain = Join-Path $tuiReleaseDir 'ord-tui'
        if (Test-Path -LiteralPath $tuiExe -PathType Leaf) {
            $sourceTuiBin = $tuiExe
        } elseif (Test-Path -LiteralPath $tuiPlain -PathType Leaf) {
            $sourceTuiBin = $tuiPlain
        } else {
            Exit-InstallFailure "built ord-tui binary not found under $tuiReleaseDir"
        }
    }
} elseif ([string]::IsNullOrWhiteSpace($sourceBin)) {
    $sourceBin = Get-PrebuiltReleaseBinary 'ord' $Version
    if ($installSign -and [string]::IsNullOrWhiteSpace($sourceSignBin)) {
        $sourceSignBin = Get-PrebuiltReleaseBinary 'pqvcs-sign' $Version
    }
    if ($installTui -and [string]::IsNullOrWhiteSpace($sourceTuiBin)) {
        $sourceTuiBin = Get-PrebuiltReleaseBinary 'ord-tui' $Version
    }
}

$resolvedSource = Resolve-ExistingFile $sourceBin
if (-not $resolvedSource) {
    Exit-InstallFailure "ord binary does not exist or is not a file: $sourceBin"
}
$sourceBin = $resolvedSource

if ($installSign -and [string]::IsNullOrWhiteSpace($sourceSignBin)) {
    $siblingDir = Split-Path -Parent $sourceBin
    $siblingExe = Join-Path $siblingDir 'pqvcs-sign.exe'
    $siblingPlain = Join-Path $siblingDir 'pqvcs-sign'
    if (Test-Path -LiteralPath $siblingExe -PathType Leaf) {
        $sourceSignBin = $siblingExe
    } elseif (Test-Path -LiteralPath $siblingPlain -PathType Leaf) {
        $sourceSignBin = $siblingPlain
    } else {
        $sourceSignBin = Get-PrebuiltReleaseBinary 'pqvcs-sign' $Version
    }
}

if ($installSign) {
    $resolvedSignSource = Resolve-ExistingFile $sourceSignBin
    if (-not $resolvedSignSource) {
        Exit-InstallFailure "pqvcs-sign binary does not exist or is not a file: $sourceSignBin"
    }
    $sourceSignBin = $resolvedSignSource
}

if ($installTui -and [string]::IsNullOrWhiteSpace($sourceTuiBin)) {
    $siblingDir = Split-Path -Parent $sourceBin
    $siblingExe = Join-Path $siblingDir 'ord-tui.exe'
    $siblingPlain = Join-Path $siblingDir 'ord-tui'
    if (Test-Path -LiteralPath $siblingExe -PathType Leaf) {
        $sourceTuiBin = $siblingExe
    } elseif (Test-Path -LiteralPath $siblingPlain -PathType Leaf) {
        $sourceTuiBin = $siblingPlain
    } else {
        $sourceTuiBin = Get-PrebuiltReleaseBinary 'ord-tui' $Version
    }
}

if ($installTui) {
    $resolvedTuiSource = Resolve-ExistingFile $sourceTuiBin
    if (-not $resolvedTuiSource) {
        Exit-InstallFailure "ord-tui binary does not exist or is not a file: $sourceTuiBin"
    }
    $sourceTuiBin = $resolvedTuiSource
}

if (-not (Test-OrdBinary $sourceBin)) {
    Exit-InstallFailure "the selected binary does not identify as Ordinality's ord: $sourceBin"
}
if ($installSign -and -not (Test-SignBinary $sourceSignBin)) {
    Exit-InstallFailure "the selected binary does not identify as Ordinality's pqvcs-sign: $sourceSignBin"
}
if ($installTui -and -not (Test-TuiBinary $sourceTuiBin)) {
    Exit-InstallFailure "the selected binary does not identify as Ordinality's ord-tui: $sourceTuiBin"
}

$exeExt = if ([IO.Path]::GetExtension($sourceBin).Equals('.exe', [StringComparison]::OrdinalIgnoreCase)) { '.exe' } else { '' }
$ordTargetName = "ord$exeExt"
$aliasTargetName = "ordinality$exeExt"
$signTargetName = ""
if ($installSign) {
    $signExeExt = if ([IO.Path]::GetExtension($sourceSignBin).Equals('.exe', [StringComparison]::OrdinalIgnoreCase)) { '.exe' } else { '' }
    $signTargetName = "pqvcs-sign$signExeExt"
}
$tuiTargetName = ""
if ($installTui) {
    $tuiExeExt = if ([IO.Path]::GetExtension($sourceTuiBin).Equals('.exe', [StringComparison]::OrdinalIgnoreCase)) { '.exe' } else { '' }
    $tuiTargetName = "ord-tui$tuiExeExt"
}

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
$signTarget = if ($installSign) { Join-Path $resolvedPrefix $signTargetName } else { "" }
$tuiTarget = if ($installTui) { Join-Path $resolvedPrefix $tuiTargetName } else { "" }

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

function Test-InstallTarget([string]$Source, [string]$Target, [string]$Kind) {
    if (-not (Test-PathEntryExists $Target)) {
        return
    }
    if (Test-FilesIdentical $Source $Target) {
        return
    }
    if (Test-BinaryMatchesKind $Kind $Target) {
        if ($Upgrade) {
            return
        }
        Exit-InstallFailure "$Target is already an Ordinality $Kind; pass -Upgrade to replace it"
    }
    Exit-InstallFailure "refusing to overwrite unrelated or unidentified file: $Target"
}

function Install-TargetBinary([string]$Source, [string]$Target, [string]$Kind) {
    $name = [IO.Path]::GetFileName($Target)
    $tmp = Join-Path $resolvedPrefix (".{0}.new.{1}.{2}" -f $name, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    $replace = $false

    if (Test-PathEntryExists $Target) {
        if (Test-FilesIdentical $Source $Target) {
            Write-Output "install-ord: already installed: $Target"
            return
        }
        $replace = $true
    }

    try {
        [IO.File]::Copy($Source, $tmp, $false)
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
            Write-Output "install-ord: upgraded Ordinality ${Kind}: $Target"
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

# Preflight every target before writing any of them, so a collision does not
# leave a half-completed install.
if (-not $AliasOnly) {
    Test-InstallTarget $sourceBin $ordTarget 'ord'
}
Test-InstallTarget $sourceBin $aliasTarget 'ord'
if ($installSign) {
    Test-InstallTarget $sourceSignBin $signTarget 'pqvcs-sign'
}
if ($installTui) {
    Test-InstallTarget $sourceTuiBin $tuiTarget 'ord-tui'
}

if (-not $AliasOnly) {
    Install-TargetBinary $sourceBin $ordTarget 'ord'
}
Install-TargetBinary $sourceBin $aliasTarget 'ord'
if ($installSign) {
    Install-TargetBinary $sourceSignBin $signTarget 'pqvcs-sign'
}
if ($installTui) {
    Install-TargetBinary $sourceTuiBin $tuiTarget 'ord-tui'
}

function Resolve-ShareDir {
    if (-not $prefixExplicit) {
        if ($IsWindows) {
            return (Join-Path (Split-Path -Parent $resolvedPrefix) 'share')
        }
        if (-not [string]::IsNullOrWhiteSpace($env:XDG_DATA_HOME)) {
            return $env:XDG_DATA_HOME
        }
        return (Join-Path $HOME '.local/share')
    }
    if ([IO.Path]::GetFileName($resolvedPrefix).Equals('bin', [StringComparison]::OrdinalIgnoreCase)) {
        return (Join-Path (Split-Path -Parent $resolvedPrefix) 'share')
    }
    return (Join-Path $resolvedPrefix 'share')
}

function Install-AssetFile([string]$Source, [string]$Target) {
    if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
        return
    }
    $targetDir = Split-Path -Parent $Target
    New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
    $replace = $false
    if (Test-PathEntryExists $Target) {
        if (Test-FilesIdentical $Source $Target) {
            return
        }
        if (-not $Upgrade) {
            [Console]::Error.WriteLine("install-ord: skipping existing asset (pass -Upgrade to replace): $Target")
            return
        }
        $replace = $true
    }
    $name = [IO.Path]::GetFileName($Target)
    $tmp = Join-Path $targetDir (".{0}.new.{1}.{2}" -f $name, $PID, ([Guid]::NewGuid().ToString('N').Substring(0, 8)))
    try {
        [IO.File]::Copy($Source, $tmp, $false)
        if ($replace) {
            Move-Item -LiteralPath $tmp -Destination $Target -Force
        } else {
            [IO.File]::Copy($tmp, $Target, $false)
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
    } catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        Exit-InstallFailure "could not install asset file: $Target"
    }
}

function Install-BundledAssetsForName([string]$AssetsRoot, [string]$CmdName, [string]$ShareDir) {
    $compDir = Join-Path $AssetsRoot 'completions'
    if (Test-Path -LiteralPath $compDir -PathType Container) {
        Install-AssetFile (Join-Path $compDir "$CmdName.bash") (Join-Path $ShareDir "bash-completion/completions/$CmdName")
        Install-AssetFile (Join-Path $compDir "_$CmdName") (Join-Path $ShareDir "zsh/site-functions/_$CmdName")
        Install-AssetFile (Join-Path $compDir "$CmdName.fish") (Join-Path $ShareDir "fish/vendor_completions.d/$CmdName.fish")
        Install-AssetFile (Join-Path $compDir "_$CmdName.ps1") (Join-Path $ShareDir "powershell/completions/_$CmdName.ps1")
    }
    $manSrc = Join-Path $AssetsRoot 'share/man/man1'
    if (Test-Path -LiteralPath $manSrc -PathType Container) {
        Install-AssetFile (Join-Path $manSrc "$CmdName.1") (Join-Path $ShareDir "man/man1/$CmdName.1")
        foreach ($page in (Get-ChildItem -LiteralPath $manSrc -Filter "$CmdName-*.1" -File -ErrorAction SilentlyContinue)) {
            Install-AssetFile $page.FullName (Join-Path $ShareDir ("man/man1/{0}" -f $page.Name))
        }
    }
}

if (-not $NoAssets) {
    $shareDir = Resolve-ShareDir
    $ordAssetsDir = Split-Path -Parent $sourceBin
    if ((Test-Path -LiteralPath (Join-Path $ordAssetsDir 'completions') -PathType Container) -or
        (Test-Path -LiteralPath (Join-Path $ordAssetsDir 'share/man/man1') -PathType Container)) {
        if (-not $AliasOnly) {
            Install-BundledAssetsForName $ordAssetsDir 'ord' $shareDir
        }
        Install-BundledAssetsForName $ordAssetsDir 'ordinality' $shareDir
    }
    if ($installSign) {
        $signAssetsDir = Split-Path -Parent $sourceSignBin
        if ((Test-Path -LiteralPath (Join-Path $signAssetsDir 'completions') -PathType Container) -or
            (Test-Path -LiteralPath (Join-Path $signAssetsDir 'share/man/man1') -PathType Container)) {
            Install-BundledAssetsForName $signAssetsDir 'pqvcs-sign' $shareDir
        }
    }
}

Remove-DownloadStage
Write-Output "install-ord: explicit Ordinality invocation: $aliasTarget"
if (-not (Test-DirOnPath $resolvedPrefix)) {
    [Console]::Error.WriteLine("install-ord: warning: $resolvedPrefix is not on PATH; add it to PATH or invoke $aliasTarget directly")
}
