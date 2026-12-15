# Runs every static check and test for the workspace. Exits non-zero on the
# first failure. Usage (from anywhere):  pwsh scripts/check.ps1 [-Features <list>] [-Quick] [-CiShard <1-4>]
#
#   -Features   extra Cargo features for pqvcs-kernel (for example "mldsa-context")
#   -Quick      skip the no-default-features test runs (they still compile and
#               lint). The interim backend is platform-independent and Linux
#               runs those tests on every check; checkpoint tasks use the full run.
#               Also runs at most 16 cases per property test (PROPTEST_CASES),
#               since Linux CI runs the full counts on every PR.
#   -CiShard    run this Windows CI shard's assigned checks plus its hash-partitioned
#               quarter of the main nextest suite. The default 0 runs everything.

param(
    [string]$Features = "",
    [switch]$Quick,
    [ValidateRange(0, 4)]
    [int]$CiShard = 0
)

$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")

# Keep check-specific environment changes local to this run.
$originalPath = $env:PATH
$originalCases = $env:PROPTEST_CASES
$originalLinker = $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER
$hadWrapper = Test-Path Env:RUSTC_WRAPPER
$originalWrapper = $env:RUSTC_WRAPPER
$hadBuildWrapper = Test-Path Env:CARGO_BUILD_RUSTC_WRAPPER
$originalBuildWrapper = $env:CARGO_BUILD_RUSTC_WRAPPER
$originalIncremental = $env:CARGO_INCREMENTAL
$startedSccache = $false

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
    if ($Quick -and -not $env:PROPTEST_CASES) { $env:PROPTEST_CASES = "16" }
    if ($env:CI -and $null -eq $originalIncremental) { $env:CARGO_INCREMENTAL = "0" }

    # Put Git's real binary first on PATH. The Git\cmd launcher starts a second
    # process for every call, and the tests start tens of thousands of Git
    # processes; skipping it measured 27% faster on the Windows laptop.
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $gitBin = Join-Path (Split-Path (Split-Path (git --exec-path))) "bin"
        if (Test-Path (Join-Path $gitBin "git.exe")) { $env:PATH = "$gitBin;$env:PATH" }
    }

    if (-not $originalLinker -and (Get-Command lld-link -CommandType Application -ErrorAction SilentlyContinue)) {
        $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = "lld-link"
        Write-Host "==> using lld-link" -ForegroundColor Cyan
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
                Write-Host "==> using sccache" -ForegroundColor Cyan
            } elseif ($sccache -or $wrapper) {
                Write-Warning "sccache is unavailable. Running checks without a compiler cache."
                if ($wrapperSource -ne "path") {
                    $env:RUSTC_WRAPPER = ""
                    $env:CARGO_BUILD_RUSTC_WRAPPER = ""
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
    $nextestPartitionArgs = @()
    $nextestShardSuffix = ""
    if ($CiShard -ne 0) {
        $nextestPartitionArgs = @("--partition", "hash:${CiShard}/4")
        $nextestShardSuffix = " (shard $CiShard/4)"
    }

    # Hash buckets 1 and 4 currently hold the heaviest property tests, so most
    # specialized work belongs to buckets 2 and 3. Every keyed step must have an
    # explicit owner; otherwise it could silently run nowhere in CI.
    $ciStepShard = @{
        Format = 1
        BuildFirewall = 2
        CheckDefault = 4
        CheckNoDefault = 3
        ClippyDefault = 4
        ClippyFault = 2
        ClippyNoDefault = 3
        E5 = 3
        EvidenceGate = 1
        DocTests = 3
        NoDefaultTests = 3
        FaultTests = 2
        CargoDeny = 1
    }
    function Test-StepInShard([string]$name) {
        if ($CiShard -eq 0) { return $true }
        if (-not $ciStepShard.ContainsKey($name)) {
            throw "No Windows CI shard assignment for check step '$name'."
        }
        return ($ciStepShard[$name] -eq $CiShard)
    }

    function Step([string]$name, [scriptblock]$cmd) {
        Write-Host "==> $name" -ForegroundColor Cyan
        & $cmd
        if ($LASTEXITCODE -ne 0) {
            Write-Host "FAILED: $name" -ForegroundColor Red
            exit $LASTEXITCODE
        }
    }

    # Runs a test command while proving at least one test passed. `cargo test`
    # exits zero for a mistyped filter that matches nothing, and older nextest
    # configurations could be told to pass empty selections; neither may become
    # silent check-script success. Output still streams live through Tee-Object.
    function Step-TestRun([string]$name, [scriptblock]$cmd) {
        Write-Host "==> $name" -ForegroundColor Cyan
        $log = Join-Path ([IO.Path]::GetTempPath()) ("ord-check-tests-{0}.log" -f [guid]::NewGuid())
        $commandFailed = $false
        try {
            & $cmd 2>&1 | Tee-Object -FilePath $log
        } catch {
            Write-Host $_ -ForegroundColor Red
            $commandFailed = $true
        }
        $exitCode = $LASTEXITCODE
        if ($commandFailed) { $exitCode = 1 }

        $passed = 0
        if (Test-Path -LiteralPath $log -PathType Leaf) {
            $ansiPattern = [string][char]27 + "\[[0-9;?]*[A-Za-z]"
            foreach ($rawLine in [IO.File]::ReadLines($log)) {
                $line = [regex]::Replace("$rawLine", $ansiPattern, "")
                foreach ($passedMatch in [regex]::Matches($line, '(?i)(\d+)\s+passed')) {
                    $passed += [int]$passedMatch.Groups[1].Value
                }
            }
        }
        Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue

        if ($exitCode -ne 0) {
            Write-Host "FAILED: $name" -ForegroundColor Red
            exit $exitCode
        }
        if ($passed -eq 0) {
            Write-Host "FAILED: $name (no tests passed; empty filter or skipped run)" -ForegroundColor Red
            exit 1
        }
    }

    if (Test-StepInShard "Format") {
        Step "cargo fmt --check" { cargo fmt --all -- --check }
    }
    if (Test-StepInShard "BuildFirewall") {
        Step "locked dependency qualification and build firewall" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-build-firewall -- . }
    }
    if (Test-StepInShard "CheckDefault") {
        Step "cargo check (default features)" { cargo check @cargoWrapperArgs --locked --workspace @featureArgs }
    }
    # Check all four interim-backend packages in one invocation to unify dependencies.
    $interim = @("-p", "pqvcs-kernel", "-p", "pqvcs-sign", "-p", "pqvcs-cli", "-p", "pqvcs-keystore", "--no-default-features")
    if (Test-StepInShard "CheckNoDefault") {
        Step "cargo check (no default features)" { cargo check @cargoWrapperArgs --locked @interim }
    }
    if (Test-StepInShard "ClippyDefault") {
        Step "cargo clippy" { cargo clippy @cargoWrapperArgs --locked --workspace --all-targets @featureArgs -- -D warnings }
    }
    if (Test-StepInShard "ClippyFault") {
        Step "cargo clippy (fault injection)" { cargo clippy @cargoWrapperArgs --locked -p pqvcs-cli --all-targets --features fault-injection -- -D warnings }
    }
    if (Test-StepInShard "ClippyNoDefault") {
        Step "cargo clippy (no default features)" { cargo clippy @cargoWrapperArgs --locked @interim --all-targets -- -D warnings }
    }
    # The interim build reruns only the tests whose behavior depends on the active
    # signature build (issue #20, .kiro/steering/rust-kernel.md): those under a
    # module named `backend_tests` (unit tests) or `backend_*` (modules of
    # tests/integration/main.rs). Both runners match `backend_` anywhere in the
    # test's path.
    $hasNextest = [bool](Get-Command cargo-nextest -ErrorAction SilentlyContinue)
    if ($CiShard -ne 0 -and -not $hasNextest) {
        throw "cargo-nextest is required to run Windows CI shard $CiShard."
    }
    if ($hasNextest) {
        # Extra caller-selected features are outside the canonical qualification
        # matrix. Quick mode and Windows CI shards also keep a direct workspace
        # lane: Quick skips the feature-qualification adapter below, and shards
        # hash-partition that lane instead of running the unpartitioned adapter.
        if ($CiShard -ne 0 -or $Quick -or $featureArgs.Count -gt 0) {
            Step-TestRun "cargo nextest run$nextestShardSuffix" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @nextestPartitionArgs --workspace --exclude pqvcs-server-core @featureArgs }
        }
        if (Test-StepInShard "E5") {
            Step "E5 qualified-test execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-e5-test-adapter -- @cargoWrapperArgs @featureArgs }
        }
        if (Test-StepInShard "DocTests") {
            Step "cargo test --doc" { cargo test @cargoWrapperArgs --locked --doc --workspace @featureArgs }
        }
    } else {
        Write-Host "==> cargo-nextest not found; falling back to cargo test" -ForegroundColor Yellow
        Step-TestRun "cargo test" { cargo test @cargoWrapperArgs --locked --workspace @featureArgs }
    }
    if ($Quick) {
        Write-Host "==> skipping the no-default-features and checkout crash-safety test runs (-Quick)" -ForegroundColor Yellow
    } elseif ($hasNextest) {
        if ($CiShard -eq 0) {
            # The adapter is the execution lane for the canonical default, backend,
            # fault-injection and production-refusal selectors; running those lanes
            # separately would duplicate the full test matrix.
            Step "feature qualification exact-selector execution comparison" { cargo run @cargoWrapperArgs -q --locked -p pqvcs-feature-qualification-adapter -- @cargoWrapperArgs }
        } else {
            if (Test-StepInShard "NoDefaultTests") {
                Step-TestRun "cargo nextest run (no default features, backend_ tests)" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs @interim -E 'test(backend_)' }
            }
            if (Test-StepInShard "FaultTests") {
                Step-TestRun "cargo nextest run (checkout, bridge and export fault injection)" { cargo nextest run --locked @nextestProfileArgs @cargoWrapperArgs -p pqvcs-cli --features fault-injection -E 'test(prop_checkout_safety) | test(backend_prop_git_crash) | test(export_fault_env) | test(fault::process)' }
            }
        }
        if ($env:EVIDENCE_GATE_ARTIFACTS -and (Test-StepInShard "EvidenceGate")) {
            Step "evidence-only gate artifact validation" { ./scripts/evidence-gate.ps1 -ArtifactDir $env:EVIDENCE_GATE_ARTIFACTS }
        }
    } else {
        Step-TestRun "cargo test (no default features, backend_ tests)" { cargo test @cargoWrapperArgs --locked @interim backend_ }
        Step-TestRun "cargo test (checkout crash safety)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test integration prop_checkout_safety }
        Step-TestRun "cargo test (bridge crash safety)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test integration backend_prop_git_crash }
        Step-TestRun "cargo test (export fault injection)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --test integration export_fault_env }
        Step-TestRun "cargo test (export fault points)" { cargo test @cargoWrapperArgs --locked -p pqvcs-cli --features fault-injection --lib fault::process }
    }
    if (Test-StepInShard "CargoDeny") {
        if ($cargoWrapperArgs.Count -gt 0) {
            # cargo-deny runs its own `cargo metadata`, which would still use the
            # unavailable config wrapper (PowerShell < 7.5 drops the empty env vars).
            # Generate the metadata with the --config override and hand it over.
            # --all-features matches [graph] all-features = true in deny.toml.
            $denyMetadata = Join-Path ([IO.Path]::GetTempPath()) ("ord-check-deny-metadata-{0}.json" -f [guid]::NewGuid())
            Step "cargo metadata (for cargo deny)" {
                $metadata = cargo metadata @cargoWrapperArgs --locked --format-version 1 --all-features
                [IO.File]::WriteAllText($denyMetadata, ($metadata -join "`n"), (New-Object Text.UTF8Encoding $false))
            }
            Step "cargo deny check" { cargo deny --metadata-path $denyMetadata --locked --all-features check }
        } else {
            Step "cargo deny check" { cargo deny --locked --all-features check }
        }
    }

    if ($CiShard -eq 0) {
        Write-Host "All checks passed." -ForegroundColor Green
    } else {
        Write-Host "Windows CI shard $CiShard/4 checks passed." -ForegroundColor Green
    }
    exit 0
} finally {
    if ($startedSccache) {
        try {
            & $sccacheExe --stop-server *> $null
            if ($LASTEXITCODE -ne 0) {
                Write-Warning "Could not stop the sccache server started by this check."
            }
        } catch {
            Write-Warning "Could not stop the sccache server started by this check."
        }
    }
    if ($denyMetadata) { Remove-Item -LiteralPath $denyMetadata -ErrorAction SilentlyContinue }
    $env:PATH = $originalPath
    $env:PROPTEST_CASES = $originalCases
    $env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER = $originalLinker
    if ($hadWrapper) { $env:RUSTC_WRAPPER = $originalWrapper } else { Remove-Item Env:RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    if ($hadBuildWrapper) { $env:CARGO_BUILD_RUSTC_WRAPPER = $originalBuildWrapper } else { Remove-Item Env:CARGO_BUILD_RUSTC_WRAPPER -ErrorAction SilentlyContinue }
    $env:CARGO_INCREMENTAL = $originalIncremental
}
