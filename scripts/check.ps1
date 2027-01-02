# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Usage (from anywhere):
#   pwsh scripts/check.ps1 [-Features <list>] [-Quick] [-WithDebugInfo] [-RealFsync] [-Worker <nextest args...>] [-CiBuild] [-ScopeE5 <true|false>] [-CiStatic] [-ScopeFault <true|false>] [-ScopeNoDefault <true|false>] [-ScopeSignHttps <true|false>] [-ScopeFirewallProvenance <true|false>] [-ScopeClippyPackages <workspace|csv>] [-CiDoctests] [-CiPrCore] [-CiLane <FaultTests|NoDefaultTests|E5>] [-CiShard <1-N>] [-CiShardCount <N>] [-ArchiveFile <path>] [-TestListJson <path>] [-FirewallGraphJson <path>] [-ActiveUnitsFile <path>] [-JunitOutput <path>]
#
#   -Features     extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   -Quick        skip the no-default-features test runs (they still compile and
#                 lint) and the Python runtime conformance/corpus suites. The
#                 interim backend is platform-independent and Linux runs those
#                 tests on every check; checkpoint tasks use the full run.
#                 Also runs at most 16 cases per property test (PROPTEST_CASES),
#                 since Linux CI runs the full counts on every PR.
#   -WithDebugInfo opt back into line-tables-only debuginfo and unstripped symbols
#                 (overrides default debug=0/strip=symbols)
#   -RealFsync    force real OS fsync across all tests (sets ORD_TEST_NO_FSYNC=0)
#   -Worker       local static checks plus targeted nextest runs with
#                 PROPTEST_CASES=16, not full CI (counterpart of check.sh --worker).
#   -CiBuild      build the workspace nextest archive at -ArchiveFile for Windows CI shards
#                 (or FaultTests / NoDefaultTests / E5 / PR core archive with -CiLane or -CiPrCore).
#   -ScopeE5      whether to build pqvcs-e5-test-adapter in -CiBuild
#                 (default "true"; fails closed on omitted or invalid values).
#   -CiStatic     run the Windows CI static checks (default workspace Clippy
#                 and scoped secondary Clippy passes; OS-independent
#                 formatting, cargo-deny, firewall, and Python checks are
#                 owned by linux_static).
#   -ScopeFault   whether to run cargo clippy (fault-injection) in -CiStatic
#                 (default "true"; fails closed on omitted or invalid values).
#   -ScopeNoDefault whether to run cargo clippy (no default features) in
#                 -CiStatic (default "true"; fails closed on omitted or invalid
#                 values).
#   -ScopeFirewallProvenance whether to run pqvcs-build-firewall provenance
#                 Clippy and integration tests in -CiStatic (default "true";
#                 fails closed on omitted or invalid values).
#   -CiDoctests   run workspace doctests (cargo test --doc) for doctest-enabled
#                 crates.
#   -CiPrCore     build/run core Windows runtime tests for standard PRs (kernel, keystore,
#                 sign, cli-core, cli-wc, cli-git, cli, proof-verifier, test-git-shim) with
#                 PROPTEST_CASES=32. Combine with -CiBuild/-ArchiveFile/-TestListJson to
#                 build a shared archive + list, or -CiShard/-CiShardCount/-ArchiveFile/
#                 -TestListJson to run a weighted bin-packed archive shard.
#   -CiLane       run a single Windows CI secondary test suite (FaultTests,
#                 NoDefaultTests, or E5). Combine with -CiBuild and -ArchiveFile
#                 to build a lane archive, or (FaultTests/NoDefaultTests) with
#                 -CiShard, -CiShardCount, and optional -ArchiveFile for shards.
#   -CiShard      run this Windows CI shard's balanced partition of the main
#                 nextest suite (plus EvidenceGate on shard 1 when configured),
#                 or of FaultTests / NoDefaultTests when combined with -CiLane.
#                 The default 0 runs everything locally.
#   -CiShardCount total number of Windows CI shards (default 4, minimum 1).
#   -ArchiveFile  path to the nextest .tar.zst archive to write (-CiBuild) or run via
#                 --archive-file/--workspace-remap (-CiShard, with -CiPrCore or -CiLane).
#   -TestListJson optional path to the precomputed nextest list JSON to write
#                 (with -CiBuild) or read (with -CiShard) so shards skip
#                 re-running `cargo-nextest nextest list`.
#   -FirewallGraphJson optional path to the precomputed Cargo.lock-bound
#                 firewall graph JSON to write (with -CiBuild) or pass via
#                 PQVCS_FIREWALL_PRECOMPUTED_GRAPH (with -CiShard).
#   -ActiveUnitsFile optional path to append Cargo JSON artifact messages for
#                 active-unit target cache pruning (`scripts/prune-target-cache.py --active-units`).
#   -JunitOutput  optional path to copy the nextest JUnit XML report to after
#                 running a Windows CI shard (`-CiShard`).

param(
    [string]$Features = "",
    [switch]$Quick,
    [switch]$WithDebugInfo,
    [switch]$RealFsync,
    [switch]$Worker,
    [switch]$CiBuild,
    [switch]$CiStatic,
    [switch]$CiDoctests,
    [switch]$CiPrCore,
    [string]$ScopeE5 = "true",
    [string]$ScopeFault = "true",
    [string]$ScopeNoDefault = "true",
    [string]$ScopeSignHttps = "true",
    [string]$ScopeFirewallProvenance = "true",
    [string]$ScopeClippyPackages = "workspace",
    [string]$ScopePrCorePackages = "all",
    [ValidateSet("", "FaultTests", "NoDefaultTests", "E5")]
    [string]$CiLane = "",
    [ValidateRange(0, [int]::MaxValue)]
    [int]$CiShard = 0,
    [ValidateRange(1, [int]::MaxValue)]
    [int]$CiShardCount = 4,
    [string]$ArchiveFile = "",
    [string]$BinariesMetadataJson = "",
    [string]$CargoMetadataJson = "",
    [string]$TestListJson = "",
    [string]$FirewallGraphJson = "",
    [string]$ActiveUnitsFile = "",
    [string]$JunitOutput = "",
    [string]$ShardPlanJson = "",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$WorkerArgs = @()
)

$isArchiveCapableLane = ($CiLane -eq "FaultTests" -or $CiLane -eq "NoDefaultTests")
$isLaneArchiveBuild = ($CiBuild -and ($isArchiveCapableLane -or $CiLane -eq "E5"))
$isPrCoreArchiveBuild = ($CiBuild -and $CiPrCore -and $CiLane -eq "")
$isShardedLane = (($isArchiveCapableLane -or $CiPrCore) -and $CiShard -ne 0)
if ($CiBuild -and $CiShard -ne 0) { throw "-CiBuild cannot be combined with -CiShard." }
$ciModeCount = 0
if ($CiBuild) { $ciModeCount++ }
if ($CiStatic) { $ciModeCount++ }
if ($CiDoctests) { $ciModeCount++ }
if ($CiPrCore -and -not $isPrCoreArchiveBuild) { $ciModeCount++ }
if ($CiLane -ne "" -and -not $isLaneArchiveBuild) { $ciModeCount++ }
if ($CiShard -ne 0 -and -not $isShardedLane) { $ciModeCount++ }
if ($ciModeCount -gt 1) { throw "-CiBuild, -CiStatic, -CiDoctests, -CiPrCore, -CiLane, and -CiShard cannot be combined (except -CiPrCore or -CiLane FaultTests/NoDefaultTests with -CiBuild or -CiShard, or -CiLane E5 with -CiBuild)." }
if ($CiShard -ne 0 -and $CiShard -gt $CiShardCount) { throw "-CiShard ($CiShard) cannot exceed -CiShardCount ($CiShardCount)." }
if ($Quick -and ($CiBuild -or $CiStatic -or $CiDoctests -or $CiPrCore -or $CiLane -ne "")) { throw "-Quick cannot be used with -CiBuild, -CiStatic, -CiDoctests, -CiPrCore, or -CiLane." }
if ($Worker -and ($Quick -or $CiBuild -or $CiStatic -or $CiDoctests -or $CiPrCore -or $CiLane -ne "" -or $CiShard -ne 0)) { throw "-Worker cannot be combined with other mode flags." }
if (($PSBoundParameters.ContainsKey("ScopeFault") -or $PSBoundParameters.ContainsKey("ScopeNoDefault") -or $PSBoundParameters.ContainsKey("ScopeSignHttps") -or $PSBoundParameters.ContainsKey("ScopeFirewallProvenance") -or $PSBoundParameters.ContainsKey("ScopeClippyPackages")) -and -not $CiStatic) { throw "-ScopeFault, -ScopeNoDefault, -ScopeSignHttps, -ScopeFirewallProvenance, and -ScopeClippyPackages require -CiStatic." }
if ($PSBoundParameters.ContainsKey("ScopePrCorePackages") -and -not $CiPrCore) { throw "-ScopePrCorePackages requires -CiPrCore." }
if ($PSBoundParameters.ContainsKey("ScopeE5") -and -not $CiBuild) { throw "-ScopeE5 requires -CiBuild." }
if ($Worker -and ($WorkerArgs.Count -eq 0 -or -not (Get-Command cargo-nextest -ErrorAction SilentlyContinue))) {
    [Console]::Error.WriteLine("Worker checks require cargo-nextest and explicit test arguments (e.g. -p pqvcs-cli -E 'test(prop_verify)').")
    exit 2
}
if ($ArchiveFile -ne "" -and -not $CiBuild -and $CiShard -eq 0 -and $CiLane -ne "E5") {
    throw "-ArchiveFile requires -CiBuild (optionally with -CiPrCore or -CiLane FaultTests, NoDefaultTests, or E5), -CiLane E5, or -CiShard <1-N> (optionally with -CiPrCore or -CiLane FaultTests or NoDefaultTests and -CiShardCount <N>)."
}
if ($ArchiveFile -ne "" -and $CiLane -ne "" -and -not $isArchiveCapableLane -and $CiLane -ne "E5") {
    throw "-ArchiveFile cannot be combined with -CiLane $CiLane."
}
if ($BinariesMetadataJson -ne "" -or $CargoMetadataJson -ne "") {
    if (-not $CiBuild -or $CiLane -ne "") { throw "-BinariesMetadataJson and -CargoMetadataJson require -CiBuild (without -CiLane)." }
    if ($BinariesMetadataJson -eq "" -or $CargoMetadataJson -eq "") { throw "-BinariesMetadataJson and -CargoMetadataJson must be specified together." }
    if ($ArchiveFile -ne "") { throw "-ArchiveFile cannot be combined with -BinariesMetadataJson / -CargoMetadataJson." }
}
if ($CiBuild -and $ArchiveFile -eq "" -and $BinariesMetadataJson -eq "") { throw "-CiBuild requires -ArchiveFile <path> or -BinariesMetadataJson <path> and -CargoMetadataJson <path>." }
if ($BinariesMetadataJson -ne "" -and -not [IO.Path]::IsPathRooted($BinariesMetadataJson)) { $BinariesMetadataJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $BinariesMetadataJson)) }
if ($CargoMetadataJson -ne "" -and -not [IO.Path]::IsPathRooted($CargoMetadataJson)) { $CargoMetadataJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $CargoMetadataJson)) }
if ($ArchiveFile -ne "" -and $CiShard -ne 0 -and $Features -ne "") {
    throw "-Features cannot be combined with -ArchiveFile when running a shard; pass -Features to -CiBuild instead."
}
if ($ArchiveFile -ne "" -and -not [IO.Path]::IsPathRooted($ArchiveFile)) {
    $ArchiveFile = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ArchiveFile))
}
if ($TestListJson -ne "" -and -not $CiBuild -and $CiShard -eq 0) {
    throw "-TestListJson requires -CiBuild or -CiShard <1-N>."
}
if ($TestListJson -ne "" -and $CiLane -ne "") {
    throw "-TestListJson cannot be combined with -CiLane $CiLane."
}
if ($TestListJson -ne "" -and -not [IO.Path]::IsPathRooted($TestListJson)) {
    $TestListJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $TestListJson))
}
if ($FirewallGraphJson -ne "" -and -not $CiBuild -and $CiShard -eq 0) {
    throw "-FirewallGraphJson requires -CiBuild or -CiShard <1-N>."
}
if ($FirewallGraphJson -ne "" -and $CiLane -ne "") {
    throw "-FirewallGraphJson cannot be combined with -CiLane $CiLane."
}
if ($FirewallGraphJson -ne "" -and $CiPrCore) { throw "-FirewallGraphJson cannot be combined with -CiPrCore." }
if ($FirewallGraphJson -ne "" -and -not [IO.Path]::IsPathRooted($FirewallGraphJson)) {
    $FirewallGraphJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $FirewallGraphJson))
}
if ($ActiveUnitsFile -ne "" -and -not [IO.Path]::IsPathRooted($ActiveUnitsFile)) { $ActiveUnitsFile = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ActiveUnitsFile)) }
if ($JunitOutput -ne "" -and $CiShard -eq 0) { throw "-JunitOutput requires -CiShard <1-N>." }
if ($JunitOutput -ne "" -and -not [IO.Path]::IsPathRooted($JunitOutput)) { $JunitOutput = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $JunitOutput)) }
if ($ShardPlanJson -ne "" -and (-not $CiBuild -or $CiLane -ne "" -or $TestListJson -eq "")) { throw "-ShardPlanJson requires -CiBuild and -TestListJson." }
if ($ShardPlanJson -ne "" -and -not [IO.Path]::IsPathRooted($ShardPlanJson)) { $ShardPlanJson = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $ShardPlanJson)) }

$workerChangedFilesFile = ""
if (-not [string]::IsNullOrEmpty($env:ORD_WORKER_CHANGED_FILES_FILE)) {
    if ([IO.Path]::IsPathRooted($env:ORD_WORKER_CHANGED_FILES_FILE)) {
        $workerChangedFilesFile = $env:ORD_WORKER_CHANGED_FILES_FILE
    } else {
        $workerChangedFilesFile = [IO.Path]::GetFullPath((Join-Path (Get-Location).Path $env:ORD_WORKER_CHANGED_FILES_FILE))
    }
}

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

# Keep check-specific environment changes local to this run.
$originalPath = $env:PATH
$originalCases = $env:PROPTEST_CASES
$originalLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER
$hadMsvcRustflags = Test-Path Env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
$originalMsvcRustflags = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS
$hadWrapper = Test-Path Env:RUSTC_WRAPPER
$originalWrapper = $env:RUSTC_WRAPPER
$hadBuildWrapper = Test-Path Env:CARGO_BUILD_RUSTC_WRAPPER
$originalBuildWrapper = $env:CARGO_BUILD_RUSTC_WRAPPER
$hadCc = Test-Path Env:CC; $originalCc = $env:CC
$hadAwsLcSysCc = Test-Path Env:AWS_LC_SYS_CC; $originalAwsLcSysCc = $env:AWS_LC_SYS_CC
$originalIncremental = $env:CARGO_INCREMENTAL
$hadCargoProfileDevDebug = Test-Path Env:CARGO_PROFILE_DEV_DEBUG
$originalCargoProfileDevDebug = $env:CARGO_PROFILE_DEV_DEBUG
$hadCargoProfileTestDebug = Test-Path Env:CARGO_PROFILE_TEST_DEBUG
$originalCargoProfileTestDebug = $env:CARGO_PROFILE_TEST_DEBUG
$hadCargoProfileDevStrip = Test-Path Env:CARGO_PROFILE_DEV_STRIP
$originalCargoProfileDevStrip = $env:CARGO_PROFILE_DEV_STRIP
$hadCargoProfileTestStrip = Test-Path Env:CARGO_PROFILE_TEST_STRIP
$originalCargoProfileTestStrip = $env:CARGO_PROFILE_TEST_STRIP
$hadM5OfflineRunner = Test-Path Env:ORD_M5_OFFLINE_RUNNER
$originalM5OfflineRunner = $env:ORD_M5_OFFLINE_RUNNER
$hadM6OfflineRunner = Test-Path Env:ORD_M6_OFFLINE_RUNNER
$originalM6OfflineRunner = $env:ORD_M6_OFFLINE_RUNNER
$hadM7OfflineProbeReceipt = Test-Path Env:ORD_M7_OFFLINE_PROBE_RECEIPT
$originalM7OfflineProbeReceipt = $env:ORD_M7_OFFLINE_PROBE_RECEIPT
$hadM7OfflineProbeNonce = Test-Path Env:ORD_M7_OFFLINE_PROBE_NONCE
$originalM7OfflineProbeNonce = $env:ORD_M7_OFFLINE_PROBE_NONCE
$hadPrecomputedFirewallGraph = Test-Path Env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH
$originalPrecomputedFirewallGraph = $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH
$hadPythonDontWriteBytecode = Test-Path Env:PYTHONDONTWRITEBYTECODE; $originalPythonDontWriteBytecode = $env:PYTHONDONTWRITEBYTECODE
$hadOrdCargoMetadataPath = Test-Path Env:ORD_CARGO_METADATA_PATH; $originalOrdCargoMetadataPath = $env:ORD_CARGO_METADATA_PATH
$hadOrdFmtParityReceipt = Test-Path Env:ORD_FMT_PARITY_RECEIPT; $originalOrdFmtParityReceipt = $env:ORD_FMT_PARITY_RECEIPT
$hadOrdFmtParityRcPath = Test-Path Env:ORD_FMT_PARITY_RC_PATH; $originalOrdFmtParityRcPath = $env:ORD_FMT_PARITY_RC_PATH
$hadOrdWildcardReexportsReceipt = Test-Path Env:ORD_WILDCARD_REEXPORTS_RECEIPT; $originalOrdWildcardReexportsReceipt = $env:ORD_WILDCARD_REEXPORTS_RECEIPT
$hadOrdWildcardReexportsRcPath = Test-Path Env:ORD_WILDCARD_REEXPORTS_RC_PATH; $originalOrdWildcardReexportsRcPath = $env:ORD_WILDCARD_REEXPORTS_RC_PATH
$hadOrdPythonImportsReceipt = Test-Path Env:ORD_PYTHON_IMPORTS_RECEIPT; $originalOrdPythonImportsReceipt = $env:ORD_PYTHON_IMPORTS_RECEIPT
$hadOrdPythonImportsRcPath = Test-Path Env:ORD_PYTHON_IMPORTS_RC_PATH; $originalOrdPythonImportsRcPath = $env:ORD_PYTHON_IMPORTS_RC_PATH
$hadOrdTestNoFsyncTop = Test-Path Env:ORD_TEST_NO_FSYNC; $originalOrdTestNoFsyncTop = $env:ORD_TEST_NO_FSYNC
$offlineProbeReceiptPath = $null
$startedSccache = $false
$staticTmpDir = $null
$workerPool = $null
$workerHandles = $null
$workerMetadataPool = $null
$workerMetadataHandles = $null
$localMetadataPool = $null
$localMetadataHandles = $null
$localPreClippyPool = $null
$localPreClippyHandles = $null
$localPreClippyTmpDir = $null
$localBgTmpDir = $null
$script:lastStepExitCode = 0

function Resolve-OrdTestWorkers {
    param(
        [string]$DefaultWorkers,
        [string]$CurrentValue
    )
    $parsed = 0
    if (-not [string]::IsNullOrWhiteSpace($CurrentValue) -and [int]::TryParse($CurrentValue.Trim(), [ref]$parsed) -and $parsed -gt 0) {
        return $CurrentValue.Trim()
    }
    return $DefaultWorkers
}

function Read-CargoConfigRustcWrapper([string]$ConfigPath) {
    try {
        $lines = [IO.File]::ReadAllLines($ConfigPath)
    } catch {
        return @{ State = "unknown"; Value = $null }
    }

    $section = ""
    $hasInclude = $false
    $found = $false
    $foundValue = $null

    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ($line -eq "" -or $line.StartsWith("#")) { continue }

        if ($line -match '^\[\[') {
            $section = "__array__"
            continue
        }
        if ($line -match '^\[\s*([^\[\]]+?)\s*\]\s*(?:#.*)?$') {
            $section = $Matches[1].Trim()
            continue
        }

        if ($section -eq "" -and $line -match '^(?:include|"include"|''include'')\s*=') {
            $hasInclude = $true
            continue
        }

        if ($section -eq "" -and $line -match '^(?:build|"build"|''build'')\s*=') {
            return @{ State = "unknown"; Value = $null }
        }

        $rhs = $null
        if (($section -eq "build" -or $section -eq '"build"' -or $section -eq "'build'") -and
            $line -match '^(?:rustc-wrapper|"rustc-wrapper"|''rustc-wrapper'')\s*=\s*(.+)$') {
            $rhs = $Matches[1].Trim()
        } elseif ($section -eq "" -and
            $line -match '^(?:build|"build"|''build'')\s*\.\s*(?:rustc-wrapper|"rustc-wrapper"|''rustc-wrapper'')\s*=\s*(.+)$') {
            $rhs = $Matches[1].Trim()
        }

        if ($null -ne $rhs) {
            if ($rhs -match '^"""' -or $rhs -match "^'''") {
                return @{ State = "unknown"; Value = $null }
            }
            if ($rhs -match '^"((?:[^"\\]|\\.)*)"\s*(?:#.*)?$') {
                $foundValue = [regex]::Replace($Matches[1], '\\(["\\trn])', {
                    param($m)
                    switch ($m.Groups[1].Value) {
                        '\' { '\' }
                        '"' { '"' }
                        't' { "`t" }
                        'r' { "`r" }
                        'n' { "`n" }
                    }
                })
                $found = $true
            } elseif ($rhs -match "^'([^']*)'\s*(?:#.*)?$") {
                $foundValue = $Matches[1]
                $found = $true
            } else {
                return @{ State = "unknown"; Value = $null }
            }
        }
    }

    if ($found) { return @{ State = "set"; Value = $foundValue } }
    if ($hasInclude) { return @{ State = "unknown"; Value = $null } }
    return @{ State = "none"; Value = $null }
}

function Get-CargoConfiguredRustcWrapper {
    $dirs = New-Object System.Collections.Generic.List[string]
    $seen = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)

    $dir = (Get-Location).Path
    while ($dir) {
        $cargoDir = Join-Path $dir ".cargo"
        $fullCargoDir = [IO.Path]::GetFullPath($cargoDir).TrimEnd('\', '/')
        if ($seen.Add($fullCargoDir)) { $dirs.Add($cargoDir) }
        $parent = Split-Path -Parent $dir
        if (-not $parent -or $parent -eq $dir) { break }
        $dir = $parent
    }

    $cargoHome = if ($env:CARGO_HOME) {
        $env:CARGO_HOME
    } elseif ($env:USERPROFILE) {
        Join-Path $env:USERPROFILE ".cargo"
    } else {
        Join-Path $HOME ".cargo"
    }
    if ($cargoHome) {
        if (-not [IO.Path]::IsPathRooted($cargoHome)) {
            $cargoHome = Join-Path (Get-Location).Path $cargoHome
        }
        $fullCargoHome = [IO.Path]::GetFullPath($cargoHome).TrimEnd('\', '/')
        if ($seen.Add($fullCargoHome)) { $dirs.Add($cargoHome) }
    }

    foreach ($cargoDir in $dirs) {
        $configFile = $null
        $legacyPath = Join-Path $cargoDir "config"
        $tomlPath = Join-Path $cargoDir "config.toml"
        # Cargo prefers extensionless `config` over `config.toml` when both exist.
        if (Test-Path -LiteralPath $legacyPath -PathType Leaf) {
            $configFile = $legacyPath
        } elseif (Test-Path -LiteralPath $tomlPath -PathType Leaf) {
            $configFile = $tomlPath
        }
        if ($null -eq $configFile) { continue }

        $result = Read-CargoConfigRustcWrapper $configFile
        if ($result.State -ne "none") {
            # Cargo resolves relative config paths against the parent of .cargo / CARGO_HOME.
            $baseDir = Split-Path -Parent $cargoDir
            if (-not $baseDir) { $baseDir = $cargoDir }
            $result["BaseDir"] = $baseDir
            return $result
        }
    }

    return @{ State = "none"; Value = $null; BaseDir = $null }
}

function Test-SccacheLive([string]$ExePath) {
    try {
        $statsOutput = & {
            $PSNativeCommandUseErrorActionPreference = $false
            & $ExePath --show-stats --stats-format=json 2>$null
        }
        if ($LASTEXITCODE -ne 0 -or -not $statsOutput) {
            return $false
        }
        $statsJson = ($statsOutput -join "`n") | ConvertFrom-Json -ErrorAction Stop
        return ($statsJson.effective_cache_mode -is [string] -and -not [string]::IsNullOrEmpty($statsJson.effective_cache_mode))
    } catch {
        return $false
    }
}

try {
    if ($RealFsync) { $env:ORD_TEST_NO_FSYNC = "0" }
    if (($Quick -or $Worker) -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "16" }
    if ($CiPrCore -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "32" }
    if ($env:CI -and $null -eq $originalIncremental) { $env:CARGO_INCREMENTAL = "0" }
    if ($WithDebugInfo) {
        $env:CARGO_PROFILE_DEV_DEBUG = "line-tables-only"
        $env:CARGO_PROFILE_TEST_DEBUG = "line-tables-only"
        $env:CARGO_PROFILE_DEV_STRIP = "none"
        $env:CARGO_PROFILE_TEST_STRIP = "none"
    } elseif ($env:CI) {
        if ([string]::IsNullOrEmpty($env:CARGO_PROFILE_DEV_DEBUG)) { $env:CARGO_PROFILE_DEV_DEBUG = "0" }
        if ([string]::IsNullOrEmpty($env:CARGO_PROFILE_TEST_DEBUG)) { $env:CARGO_PROFILE_TEST_DEBUG = "0" }
    }

    # Put Git's real binary first on PATH. The Git\cmd launcher starts a second
    # process for every call, and the tests start tens of thousands of Git
    # processes; skipping it measured 27% faster on the Windows laptop.
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $gitBin = Join-Path (Split-Path (Split-Path (git --exec-path))) "bin"
        if (Test-Path (Join-Path $gitBin "git.exe")) { $env:PATH = "$gitBin;$env:PATH" }
    }

    $isPrebuiltArchiveRun = ($ArchiveFile -ne "" -and -not $CiBuild)
    if (-not $originalLinker -and -not $isPrebuiltArchiveRun) {
        $linkerPath = $null
        if (Get-Command lld-link -CommandType Application -ErrorAction SilentlyContinue) {
            $linkerPath = "lld-link"
        } elseif (Get-Command rustc -CommandType Application -ErrorAction SilentlyContinue) {
            $sysroot = $null
            try {
                $sysrootOutput = & { $PSNativeCommandUseErrorActionPreference = $false; & rustc --print sysroot 2>$null }
                if ($LASTEXITCODE -eq 0 -and $sysrootOutput) {
                    $sysroot = ($sysrootOutput -join "`n").Trim()
                }
            } catch {
                $sysroot = $null
            }
            if ($sysroot) {
                $sysrootBin = Join-Path $sysroot "lib\rustlib\x86_64-pc-windows-msvc\bin"
                foreach ($candidate in @((Join-Path $sysrootBin "gcc-ld\lld-link.exe"), (Join-Path $sysrootBin "rust-lld.exe"))) {
                    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
                        $linkerPath = $candidate
                        break
                    }
                }
            }
        }
        if ($linkerPath) {
            $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $linkerPath
            Write-Host "==> using $linkerPath" -ForegroundColor Cyan
        }
    }

    if (-not $WithDebugInfo -and -not $isPrebuiltArchiveRun -and ($env:CARGO_PROFILE_DEV_DEBUG -eq "0" -or $env:CARGO_PROFILE_TEST_DEBUG -eq "0")) {
        $existingRustflags = if ($null -ne $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS) { $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS.Trim() } else { "" }
        if (-not ($existingRustflags -match '(?i)(?:^|\s|=)/DEBUG(?::|\s|$)')) {
            $extraRustflags = if ($existingRustflags -match '(?i)(?:^|\s|=)/OPT(?::|\s|$)') { "-C link-arg=/DEBUG:NONE" } else { "-C link-arg=/DEBUG:NONE -C link-arg=/OPT:NOREF -C link-arg=/OPT:NOICF" }; $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = if ($existingRustflags) { "$existingRustflags $extraRustflags" } else { $extraRustflags }
        }
    }

    # ord-check: detects-rustc-wrapper (scripts/windows-check.sh keeps the SSH
    # account's wrapper only for check scripts that carry this marker).
    # Preserve a caller-selected wrapper or explicit empty opt-out (env or Cargo config).
    # Otherwise use sccache from PATH when available.
    $wrapperSource = "path"
    $wrapper = $null
    $wrapperBaseDir = $null
    $skipAutoSccache = $false
    $cargoWrapperArgs = @()
    $denyMetadata = $null

    if ($hadWrapper) {
        if ([string]::IsNullOrEmpty($originalWrapper)) {
            $skipAutoSccache = $true
        } else {
            $wrapperSource = "env"
            $wrapper = $originalWrapper
        }
    } elseif ($hadBuildWrapper) {
        if ([string]::IsNullOrEmpty($originalBuildWrapper)) {
            $skipAutoSccache = $true
        } else {
            $wrapperSource = "env"
            $wrapper = $originalBuildWrapper
        }
    } else {
        $configWrapper = Get-CargoConfiguredRustcWrapper
        if ($configWrapper.State -eq "set") {
            if ([string]::IsNullOrEmpty($configWrapper.Value)) {
                $skipAutoSccache = $true
            } else {
                $wrapperSource = "config"
                $wrapper = $configWrapper.Value
                $wrapperBaseDir = $configWrapper.BaseDir
            }
        } elseif ($configWrapper.State -eq "unknown") {
            $skipAutoSccache = $true
        }
    }

    if (-not $skipAutoSccache) {
        $sccacheCommand = $wrapper
        if (-not $sccacheCommand) { $sccacheCommand = "sccache" }
        if ($wrapperSource -eq "config" -and $wrapperBaseDir -and
            ($sccacheCommand.Contains("/") -or $sccacheCommand.Contains("\")) -and
            -not [IO.Path]::IsPathRooted($sccacheCommand)) {
            $sccacheCommand = [IO.Path]::GetFullPath((Join-Path $wrapperBaseDir $sccacheCommand))
        }
        if ([IO.Path]::GetFileNameWithoutExtension($sccacheCommand) -eq "sccache") {
            $sccache = @(Get-Command $sccacheCommand -CommandType Application -ErrorAction SilentlyContinue)[0]
            $sccacheExe = $null
            if ($sccache) {
                $sccacheExe = $sccache.Source
                $item = Get-Item -LiteralPath $sccacheExe -ErrorAction SilentlyContinue
                if ($item.ResolvedTarget) { $sccacheExe = $item.ResolvedTarget }
                elseif ($item.Target) { $sccacheExe = @($item.Target)[0] }
            }
            $sccacheReady = $false
            if ($sccacheExe) {
                if (Test-SccacheLive $sccacheExe) {
                    $sccacheReady = $true
                } else {
                    $startExit = $null
                    try {
                        $null = & {
                            $PSNativeCommandUseErrorActionPreference = $false
                            & $sccacheExe --start-server 2>&1
                        }
                        $startExit = $LASTEXITCODE
                    } catch {
                        # Windows PowerShell can throw on stderr, and SSH can refuse to launch a resolved exe.
                        $startExit = 1
                    }
                    if (Test-SccacheLive $sccacheExe) {
                        $sccacheReady = $true
                        $startedSccache = ($startExit -eq 0)
                    }
                }
            }
            if ($sccacheReady) {
                $env:RUSTC_WRAPPER = $sccacheExe
                if (($env:SCCACHE_GHA_ENABLED -ne "true") -and (-not $hadCc -or -not $hadAwsLcSysCc)) {
                    $sccacheToken = if ($sccacheExe -match '\s') {
                        if (Get-Command sccache -CommandType Application -ErrorAction SilentlyContinue) { "sccache" } else { $null }
                    } else { $sccacheExe }
                    if ($sccacheToken) {
                        $defaultCc = $null
                        if (-not $hadCc -or [string]::IsNullOrWhiteSpace($env:CC)) {
                            foreach ($ccCandidate in @("cl.exe", "clang-cl", "cc", "clang", "gcc")) {
                                if (Get-Command $ccCandidate -CommandType Application -ErrorAction SilentlyContinue) { $defaultCc = $ccCandidate; break }
                            }
                        }
                        if (-not $hadCc -and $defaultCc) { $env:CC = "$sccacheToken $defaultCc" }
                        if (-not $hadAwsLcSysCc) {
                            if (-not [string]::IsNullOrWhiteSpace($env:CC)) {
                                $ccFirst = ($env:CC.Trim() -split '\s+', 2)[0]
                                $env:AWS_LC_SYS_CC = if ([IO.Path]::GetFileNameWithoutExtension($ccFirst) -ieq "sccache") { $env:CC.Trim() } else { "$sccacheToken $($env:CC.Trim())" }
                            } elseif ($defaultCc) {
                                $env:AWS_LC_SYS_CC = "$sccacheToken $defaultCc"
                            }
                        }
                    }
                }
                Write-Host "==> using sccache" -ForegroundColor Cyan
            } elseif ($sccache -or $wrapper) {
                Write-Warning "sccache is unavailable. Running checks without a compiler cache."
                if ($wrapperSource -ne "path") {
                    $env:RUSTC_WRAPPER = ""
                    $env:CARGO_BUILD_RUSTC_WRAPPER = ""
                }
                foreach ($ccEntry in @(@($hadCc, $originalCc, "CC"), @($hadAwsLcSysCc, $originalAwsLcSysCc, "AWS_LC_SYS_CC"))) {
                    if ($ccEntry[0] -and -not [string]::IsNullOrWhiteSpace($ccEntry[1])) {
                        $ccFirst = ($ccEntry[1].Trim() -split '\s+', 2)[0]
                        if ([IO.Path]::GetFileNameWithoutExtension($ccFirst) -ieq "sccache") {
                            Remove-Item "Env:$($ccEntry[2])" -ErrorAction SilentlyContinue
                        }
                    }
                }
                if ($wrapperSource -eq "config") {
                    # PowerShell < 7.5 drops empty env vars, so also pass a Cargo
                    # --config override to disable build.rustc-wrapper from config files.
                    $cargoWrapperArgs = @("--config", "build.rustc-wrapper=''")
                }
            }
        }
    }

    $featureArgs = @()
    if ($Features -ne "") { $featureArgs = @("--features", "pqvcs-kernel/$Features") }
    $nextestProfileArgs = @()
    if ($env:CI) { $nextestProfileArgs = @("--profile", "ci") }
    $nextestShardPartitionArgs = @()
    $nextestShardSuffix = ""
    if ($CiShard -ne 0) {
        # Combine all tests for this shard into a single cargo nextest run so
        # fast workspace tests can backfill idle cores during long property
        # tails. When CiShardCount is 8:
        # 1. List all workspace tests without `--partition`.
        # 2. Pre-load each shard with its configured overhead (such as
        #    EvidenceGate on shard 1).
        # 3. Assign all workspace tests (including *_shard_0..7 property tests)
        #    via deterministic concurrency-aware Longest Processing Time (LPT)
        #    bin-packing using `.config/windows-shard-weights.json` and the
        #    nextest test-group `max-threads` limits from `.config/nextest.toml`
        #    (with deterministic hash tie-breaking for unlisted tests), and emit
        #    the exact per-shard `default-filter` so the union across all 8
        #    shards covers 100% of workspace tests with zero overlap or
        #    omissions.
        # When CiShardCount is not 8, run a single hash-partitioned pass.
        if ($CiShardCount -ne 8) {
            $nextestShardPartitionArgs = @("--partition", "hash:${CiShard}/${CiShardCount}")
        }
        $nextestShardSuffix = " (shard $CiShard/$CiShardCount)"
    }

    # Single-owner Windows CI step assignments:
    # - windows_static (-CiStatic) runs static checks (and -CiDoctests runs workspace doctests when scoped).
    # - windows_secondary (-CiLane <lane>) runs NoDefaultTests, FaultTests, and E5.
    # - windows_shard (-CiShard <1-N> -CiShardCount <N> -ArchiveFile <path>) runs archive partitions (and EvidenceGate on shard 1).
    $ciStepOwner = @{
        Format = "static"
        LegacyNames = "static"
        NoPathAttrs = "static"
        WildcardReexports = "static"
        PythonImports = "static"
        CliMldsaCfg = "static"
        ArchiveBinAllowlist = "static"
        TestTargetHygiene = "static"
        FileSizeRatchet = "static"
        VisibilityRatchet = "static"
        BuildFirewall = "static"; FeatureParity = "static"; ThirdPartyNotice = "linux_static"
        ClippyDefault = "static"
        ClippyFaultHostedClient = "static"
        ClippyNoDefault = "static"
        WireTables = "static"
        ConformanceStatic = "static"
        ConformanceBinary = "lane:E5"
        CliDocsCoverage = "static"
        M8Lab = "static"
        M9Corpus = "static"
        SnapshotTests = "static"
        SnapshotDrift = "static"
        ArtifactSchemas = "static"
        CheckFmtTests = "static"
        StaticGuardTests = "static"
        DocHonesty = "static"
        CliContractAudit = "static"
        PrototypeAudit = "static"
        PrototypeAuditTests = "static"
        PrototypeCssAuditTests = "static"
        PrototypeJsonEnvelopeAuditTests = "static"
        DocTests = "doctests"
        AdapterTests = "static"
        CargoDeny = "static"
        FaultTests = "lane:FaultTests"
        NoDefaultTests = "lane:NoDefaultTests"
        E5 = "lane:E5"
        EvidenceGate = 1
    }
    $isCiMode = $CiBuild -or $CiStatic -or $CiDoctests -or $CiPrCore -or $CiLane -ne "" -or $CiShard -ne 0
    $checkPs1Dir = Join-Path $PSScriptRoot "check_ps1"
    . (Join-Path $checkPs1Dir "helpers.ps1")
    if ($isCiMode) {
        . (Join-Path $checkPs1Dir "sharding.ps1")
    }
    if ($isCiMode -or $env:CI) {
        Restore-SparseRegistryConfig
    }

    # Active interim-backend crates (7 total: 5 --lib, 4 integration), split into lib and integration sets.
    $interimLib = @("-p", "pqvcs-sign", "-p", "pqvcs-keystore", "-p", "pqvcs-cli-core", "-p", "pqvcs-cli-agent", "-p", "pqvcs-cli-engine", "--no-default-features")
    $interimTests = @("-p", "pqvcs-kernel", "-p", "pqvcs-sign", "-p", "pqvcs-keystore", "-p", "pqvcs-cli", "--no-default-features")
    function Get-NoDefaultLibArchivePath([string]$archivePath) { if ($archivePath -match '(?i)-archive\.tar\.zst$') { return ($archivePath -replace '(?i)-archive\.tar\.zst$', '-lib-archive.tar.zst') }; if ($archivePath -match '(?i)\.tar\.zst$') { return ($archivePath -replace '(?i)\.tar\.zst$', '-lib.tar.zst') }; return "$archivePath.lib" }
    function Get-NoDefaultLibJunitPath([string]$junitPath) { if ($junitPath -eq "") { return "" }; if ($junitPath -match '(?i)-junit\.xml$') { return ($junitPath -replace '(?i)-junit\.xml$', '-lib-junit.xml') }; if ($junitPath -match '(?i)\.xml$') { return ($junitPath -replace '(?i)\.xml$', '-lib.xml') }; return "$junitPath.lib" }
    # Pass 3 Clippy only lints the three crates with mldsa-context cfg gates; CLI crates
    # are guarded by scripts/check-cli-mldsa-cfg.py and still built/tested via $interimLib/$interimTests.
    $interimClippy = @("-p", "pqvcs-kernel", "-p", "pqvcs-sign", "-p", "pqvcs-keystore", "--no-default-features")
    $clippyMessageFormatArgs = @()
    if (-not [string]::IsNullOrEmpty($ActiveUnitsFile)) {
        $clippyMessageFormatArgs = @("--message-format=json-render-diagnostics")
    }

    . (Join-Path $checkPs1Dir "worker_and_static.ps1")
    . Invoke-CheckWorkerAndStatic
    $prCorePackages = @("-p", "pqvcs-kernel", "-p", "pqvcs-kernel-store", "-p", "pqvcs-keystore", "-p", "pqvcs-sign-cli-schema", "-p", "pqvcs-sign", "-p", "pqvcs-cli-core", "-p", "pqvcs-cli-wc", "-p", "pqvcs-cli-git", "-p", "pqvcs-cli", "-p", "pqvcs-proof-verifier", "-p", "pqvcs-test-git-shim")
    $activePrCorePackages = $prCorePackages
    if ($CiPrCore) {
        $allowedPrCoreSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        foreach ($tok in $prCorePackages) { if ($tok -ne "-p") { [void]$allowedPrCoreSet.Add($tok) } }
        $rawPrCoreScope = $ScopePrCorePackages.Trim()
        if ($rawPrCoreScope -eq "") {
            throw "-ScopePrCorePackages must be 'all' or a comma-separated list of PR-core packages, got empty string."
        } elseif ($rawPrCoreScope -ne "all") {
            $resolvedPrCore = @()
            $seenPrCore = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($rawPkg in ($rawPrCoreScope -split ",")) {
                $pkg = $rawPkg.Trim()
                if ($pkg -eq "" -or $pkg -notmatch '^[a-z0-9][a-z0-9_-]*$') {
                    throw "-ScopePrCorePackages contains invalid package name '$rawPkg'."
                }
                if (-not $allowedPrCoreSet.Contains($pkg)) {
                    throw "-ScopePrCorePackages contains package '$pkg' outside canonical PR-core packages."
                }
                if ($seenPrCore.Add($pkg)) {
                    $resolvedPrCore += @("-p", $pkg)
                }
            }
            if ($resolvedPrCore.Count -eq 0) {
                throw "-ScopePrCorePackages resolved to an empty package list."
            }
            $activePrCorePackages = $resolvedPrCore
        }
    }
    $e5Packages = @("-p", "pqvcs-server-admission", "-p", "pqvcs-server-concealment", "-p", "pqvcs-server-foundation", "-p", "pqvcs-server-governance", "-p", "pqvcs-server-hosted-lifecycle", "-p", "pqvcs-server-hosted-ops", "-p", "pqvcs-server-hosted-runtime", "-p", "pqvcs-server-identity", "-p", "pqvcs-server-ops-core", "-p", "pqvcs-server-ops-workflows", "-p", "pqvcs-server-proofs-aux", "-p", "pqvcs-server-proofs-change", "-p", "pqvcs-server-proofs-core", "-p", "pqvcs-server-proofs-custody", "-p", "pqvcs-server-proofs-witness", "-p", "pqvcs-server-qualification")
    $ciArchiveExcludeArgs = @("--exclude", "pqvcs-e5-test-adapter", "--exclude", "pqvcs-feature-qualification-adapter")
    $e5ExcludeArgs = @("--exclude", "pqvcs-server-admission", "--exclude", "pqvcs-server-concealment", "--exclude", "pqvcs-server-foundation", "--exclude", "pqvcs-server-governance", "--exclude", "pqvcs-server-hosted", "--exclude", "pqvcs-server-hosted-lifecycle", "--exclude", "pqvcs-server-hosted-ops", "--exclude", "pqvcs-server-hosted-runtime", "--exclude", "pqvcs-server-identity", "--exclude", "pqvcs-server-ops", "--exclude", "pqvcs-server-ops-core", "--exclude", "pqvcs-server-ops-workflows", "--exclude", "pqvcs-server-proofs", "--exclude", "pqvcs-server-proofs-aux", "--exclude", "pqvcs-server-proofs-change", "--exclude", "pqvcs-server-proofs-core", "--exclude", "pqvcs-server-proofs-custody", "--exclude", "pqvcs-server-proofs-witness", "--exclude", "pqvcs-server-qualification") + $ciArchiveExcludeArgs
    . (Join-Path $checkPs1Dir "ci_modes.ps1")
    . Invoke-CheckCiModes
    if ($CiBuild) {
        Write-Host "Windows CI build checks passed." -ForegroundColor Green
    } elseif ($CiStatic) {
        Write-Host "Windows CI static checks passed." -ForegroundColor Green
    } elseif ($CiDoctests) {
        Write-Host "Windows CI doctests passed." -ForegroundColor Green
    } elseif ($CiPrCore) {
        Write-Host "Windows CI PR core checks passed." -ForegroundColor Green
    } elseif ($CiLane -ne "") {
        Write-Host "Windows CI lane $CiLane$nextestShardSuffix checks passed." -ForegroundColor Green
    } elseif ($CiShard -eq 0) {
        Write-Host "All checks passed." -ForegroundColor Green
    } else {
        Write-Host "Windows CI shard $CiShard/$CiShardCount checks passed." -ForegroundColor Green
    }
    exit 0
} finally {
    if ($startedSccache -and ($env:CI -eq "true" -or $env:ORD_STOP_SCCACHE -eq "1")) {
        try {
            & $sccacheExe --stop-server *> $null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Could not stop the sccache server started by this check."
            }
        } catch {
            Write-Warning "Could not stop the sccache server started by this check."
        }
    }
    Stop-RunspacePoolHandles $workerPool $workerHandles
    Stop-RunspacePoolHandles $workerMetadataPool $workerMetadataHandles
    Stop-RunspacePoolHandles $localMetadataPool $localMetadataHandles
    Stop-RunspacePoolHandles $localPreClippyPool $localPreClippyHandles
    if ($staticTmpDir) { Remove-Item -LiteralPath $staticTmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($localPreClippyTmpDir) { Remove-Item -LiteralPath $localPreClippyTmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($localBgTmpDir) { Remove-Item -LiteralPath $localBgTmpDir -Recurse -Force -ErrorAction SilentlyContinue }
    if ($denyMetadata) { Remove-Item -LiteralPath $denyMetadata -ErrorAction SilentlyContinue }
    if ($offlineProbeReceiptPath) { Remove-Item -LiteralPath $offlineProbeReceiptPath -Force -ErrorAction SilentlyContinue }
    $env:PATH = $originalPath
    $env:PROPTEST_CASES = $originalCases
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $originalLinker
    if ($hadMsvcRustflags) { $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS = $originalMsvcRustflags } else { Remove-Item Env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS -ErrorAction SilentlyContinue }
    if ($hadWrapper) { $env:RUSTC_WRAPPER = $originalWrapper } else { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    if ($hadBuildWrapper) { $env:CARGO_BUILD_RUSTC_WRAPPER = $originalBuildWrapper } else { Remove-Item Env:CARGO_BUILD_RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    if ($hadCc) { $env:CC = $originalCc } else { Remove-Item Env:CC -ErrorAction SilentlyContinue }; if ($hadAwsLcSysCc) { $env:AWS_LC_SYS_CC = $originalAwsLcSysCc } else { Remove-Item Env:AWS_LC_SYS_CC -ErrorAction SilentlyContinue }
    $env:CARGO_INCREMENTAL = $originalIncremental
    if ($hadCargoProfileDevDebug) { $env:CARGO_PROFILE_DEV_DEBUG = $originalCargoProfileDevDebug } else { Remove-Item Env:CARGO_PROFILE_DEV_DEBUG -ErrorAction SilentlyContinue }
    if ($hadCargoProfileTestDebug) { $env:CARGO_PROFILE_TEST_DEBUG = $originalCargoProfileTestDebug } else { Remove-Item Env:CARGO_PROFILE_TEST_DEBUG -ErrorAction SilentlyContinue }
    if ($hadCargoProfileDevStrip) { $env:CARGO_PROFILE_DEV_STRIP = $originalCargoProfileDevStrip } else { Remove-Item Env:CARGO_PROFILE_DEV_STRIP -ErrorAction SilentlyContinue }
    if ($hadCargoProfileTestStrip) { $env:CARGO_PROFILE_TEST_STRIP = $originalCargoProfileTestStrip } else { Remove-Item Env:CARGO_PROFILE_TEST_STRIP -ErrorAction SilentlyContinue }
    if ($hadM5OfflineRunner) { $env:ORD_M5_OFFLINE_RUNNER = $originalM5OfflineRunner } else { Remove-Item Env:ORD_M5_OFFLINE_RUNNER -ErrorAction SilentlyContinue }
    if ($hadM6OfflineRunner) { $env:ORD_M6_OFFLINE_RUNNER = $originalM6OfflineRunner } else { Remove-Item Env:ORD_M6_OFFLINE_RUNNER -ErrorAction SilentlyContinue }
    if ($hadM7OfflineProbeReceipt) { $env:ORD_M7_OFFLINE_PROBE_RECEIPT = $originalM7OfflineProbeReceipt } else { Remove-Item Env:ORD_M7_OFFLINE_PROBE_RECEIPT -ErrorAction SilentlyContinue }
    if ($hadM7OfflineProbeNonce) { $env:ORD_M7_OFFLINE_PROBE_NONCE = $originalM7OfflineProbeNonce } else { Remove-Item Env:ORD_M7_OFFLINE_PROBE_NONCE -ErrorAction SilentlyContinue }
    if ($hadPrecomputedFirewallGraph) { $env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH = $originalPrecomputedFirewallGraph } else { Remove-Item Env:PQVCS_FIREWALL_PRECOMPUTED_GRAPH -ErrorAction SilentlyContinue }
    if ($hadPythonDontWriteBytecode) { $env:PYTHONDONTWRITEBYTECODE = $originalPythonDontWriteBytecode } else { Remove-Item Env:PYTHONDONTWRITEBYTECODE -ErrorAction SilentlyContinue }
    if ($hadOrdCargoMetadataPath) { $env:ORD_CARGO_METADATA_PATH = $originalOrdCargoMetadataPath } else { Remove-Item Env:ORD_CARGO_METADATA_PATH -ErrorAction SilentlyContinue }
    if ($hadOrdFmtParityReceipt) { $env:ORD_FMT_PARITY_RECEIPT = $originalOrdFmtParityReceipt } else { Remove-Item Env:ORD_FMT_PARITY_RECEIPT -ErrorAction SilentlyContinue }; if ($hadOrdFmtParityRcPath) { $env:ORD_FMT_PARITY_RC_PATH = $originalOrdFmtParityRcPath } else { Remove-Item Env:ORD_FMT_PARITY_RC_PATH -ErrorAction SilentlyContinue }
    if ($hadOrdWildcardReexportsReceipt) { $env:ORD_WILDCARD_REEXPORTS_RECEIPT = $originalOrdWildcardReexportsReceipt } else { Remove-Item Env:ORD_WILDCARD_REEXPORTS_RECEIPT -ErrorAction SilentlyContinue }; if ($hadOrdWildcardReexportsRcPath) { $env:ORD_WILDCARD_REEXPORTS_RC_PATH = $originalOrdWildcardReexportsRcPath } else { Remove-Item Env:ORD_WILDCARD_REEXPORTS_RC_PATH -ErrorAction SilentlyContinue }
    if ($hadOrdPythonImportsReceipt) { $env:ORD_PYTHON_IMPORTS_RECEIPT = $originalOrdPythonImportsReceipt } else { Remove-Item Env:ORD_PYTHON_IMPORTS_RECEIPT -ErrorAction SilentlyContinue }; if ($hadOrdPythonImportsRcPath) { $env:ORD_PYTHON_IMPORTS_RC_PATH = $originalOrdPythonImportsRcPath } else { Remove-Item Env:ORD_PYTHON_IMPORTS_RC_PATH -ErrorAction SilentlyContinue }
    if ($hadOrdTestNoFsyncTop) { $env:ORD_TEST_NO_FSYNC = $originalOrdTestNoFsyncTop } else { Remove-Item Env:ORD_TEST_NO_FSYNC -ErrorAction SilentlyContinue }
}
